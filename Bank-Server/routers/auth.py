from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from pydantic import ValidationError
import base64
import json

from database import get_db
from models import SecureMessageRequest, AuthPayload

from repositories.user_repository import UserRepository
from repositories.account_repository import AccountRepository
from services.auth_service import AuthService
from crypto_utils import AbstractSymmetricCipher, build_aad, build_encrypted_response
from exceptions import UserAlreadyExistsError, InvalidCredentialsError, AccountNotFoundError, BankException
from dependencies import get_cipher_service, get_session_manager
from session_manager import ISessionManager
import binascii
from cryptography.exceptions import InvalidTag

router = APIRouter(tags=["Authentication"])

# ==========================================
# DEPENDENCY INJECTION FACTORY
# ==========================================
def get_auth_service(db: Session = Depends(get_db)) -> AuthService:
    user_repo = UserRepository(db)
    account_repo = AccountRepository(db)
    return AuthService(
        user_reader=user_repo,
        user_writer=user_repo,
        account_reader=account_repo,
        account_writer=account_repo
    )

# ==========================================
# ROUTES
# ==========================================
@router.post("/register")
def register_user(
    request: SecureMessageRequest,
    http_request: Request,
    auth_service: AuthService = Depends(get_auth_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    session_mgr: ISessionManager = Depends(get_session_manager)
):
    # 1. הגבלת קצב לפי IP (חוסם הצפת הרשמות גם עם פתיחת /handshake חדש)
    client_ip = http_request.client.host if http_request.client else "unknown"
    session_mgr.check_rate_limit(f"register:ip:{client_ip}", max_attempts=10, window_seconds=300)

    aes_session_key = session_mgr.get_aes_key(request.session_id)
    session_mgr.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_mgr.check_rate_limit(f"register:session:{request.session_id}", max_attempts=5, window_seconds=300)

    # 2. פענוח ממוקד + בדיקת אורך nonce (401/400 במקום 403 גורף)
    try:
        nonce_bytes = base64.b64decode(request.nonce, validate=True)
        ciphertext_bytes = base64.b64decode(request.ciphertext, validate=True)
        if len(nonce_bytes) != 12:
            raise ValueError("Invalid nonce length.")

        req_aad = build_aad(
            direction="req",
            session_id=request.session_id,
            method="POST",
            path="/register",
            timestamp=int(request.timestamp),
        )
        decrypted_bytes = cipher.decrypt_message(
            aes_session_key,
            nonce_bytes,
            ciphertext_bytes,
            associated_data=req_aad,
        )
    except (InvalidTag, binascii.Error, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or tampered encrypted request.")

    try:
        user_data = json.loads(decrypted_bytes.decode("utf-8"))
        if not isinstance(user_data, dict):
            raise ValueError("Payload must be a JSON object.")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid request payload format.")

    try:
        validated_data = AuthPayload(**user_data)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    # הפעלת השירות מבלי שהראוטר יכיר את מסד הנתונים או הצפנת המעטפת
    try:
        account_number = auth_service.register(validated_data.username, validated_data.password)
    except UserAlreadyExistsError:
        raise HTTPException(status_code=400, detail="Unable to register with the provided username.")
    except BankException as e:
        raise HTTPException(status_code=400, detail=str(e))

    response_data = {
        "status": "success",
        "message": f"User '{validated_data.username}' registered successfully!",
        "account_number": account_number
    }
    auth_context = {
        "session_id": request.session_id,
        "aes_session_key": aes_session_key,
        "request_method": "POST",
        "request_path": "/register",
        "request_nonce": base64.b64encode(nonce_bytes).decode("utf-8"),
    }
    return build_encrypted_response(response_data, auth_context, cipher)


@router.post("/login")
def login(
    request: SecureMessageRequest,
    http_request: Request,  # הוזרק אוטומטית ע"י FastAPI (לא משנה את גוף הבקשה)
    auth_service: AuthService = Depends(get_auth_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    session_mgr: ISessionManager = Depends(get_session_manager)
):
    # --- 1. הגבלת קצב לפי IP לפני פעולות יקרות / פתיחת סשן ---
    client_ip = http_request.client.host if http_request.client else "unknown"
    session_mgr.check_rate_limit(f"login:ip:{client_ip}", max_attempts=20, window_seconds=300)

    aes_session_key = session_mgr.get_aes_key(request.session_id)
    session_mgr.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    # --- קידומת נפרדת מונעת התנגשות מפתחות מול IP / username ---
    session_mgr.check_rate_limit(f"login:session:{request.session_id}", max_attempts=5, window_seconds=300)

    try:
        nonce_bytes = base64.b64decode(request.nonce, validate=True)
        ciphertext_bytes = base64.b64decode(request.ciphertext, validate=True)
        if len(nonce_bytes) != 12:
            raise ValueError("Invalid nonce length.")

        req_aad = build_aad(
            direction="req",
            session_id=request.session_id,
            method="POST",
            path="/login",
            timestamp=int(request.timestamp),
        )
        decrypted_bytes = cipher.decrypt_message(
            aes_session_key,
            nonce_bytes,
            ciphertext_bytes,
            associated_data=req_aad,
        )
    except (InvalidTag, binascii.Error, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or tampered encrypted request.")

    try:
        user_data = json.loads(decrypted_bytes.decode("utf-8"))
        if not isinstance(user_data, dict):
            raise ValueError("Payload must be a JSON object.")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid request payload format.")

    try:
        validated_data = AuthPayload(**user_data)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    # --- 2. הגבלת קצב לפי username מנורמל (חוסם פתיחת /handshake חדש בכל 5 ניסיונות) ---
    normalized_username = validated_data.username.strip().lower()
    session_mgr.check_rate_limit(f"login:user:{normalized_username}", max_attempts=5, window_seconds=300)

    # הפעלת הלוגיקה העסקית החוצה
    try:
        user_id, account_number, decrypted_balance = auth_service.login(
            validated_data.username,
            validated_data.password,
        )
    # --- 3. מניעת User Enumeration: תשובה וסטטוס זהים לשני המקרים ---
    except (InvalidCredentialsError, AccountNotFoundError):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    except BankException as e:
        raise HTTPException(status_code=400, detail=str(e))

    old_session_id = session_mgr.get_old_session_for_user(user_id)
    if old_session_id:
        old_session_id_str = old_session_id.decode('utf-8')
        session_mgr.terminate_auth_session(old_session_id_str)
        print(f"[*] Terminated previous session for user '{validated_data.username}'.")

    session_mgr.set_user_authenticated(request.session_id, user_id, expiry=1800)
    session_mgr.update_user_active_session(user_id, request.session_id, expiry=1800)

    response_data = {
        "message": "Login successful",
        "account_number": account_number,
        "balance": decrypted_balance
    }

    auth_context = {
        "session_id": request.session_id,
        "aes_session_key": aes_session_key,
        "request_method": "POST",
        "request_path": "/login",
        "request_nonce": base64.b64encode(nonce_bytes).decode("utf-8"),
    }
    return build_encrypted_response(response_data, auth_context, cipher)