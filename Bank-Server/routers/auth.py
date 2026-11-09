from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from pydantic import ValidationError
import base64
import json
import time

from database import get_db
from models import SecureMessageRequest, AuthPayload

from repositories.user_repository import UserRepository
from repositories.account_repository import AccountRepository
from services.auth_service import AuthService
from crypto_utils import AbstractSymmetricCipher
from exceptions import UserAlreadyExistsError, InvalidCredentialsError, AccountNotFoundError, BankException
from dependencies import get_cipher_service, get_session_manager
from session_manager import ISessionManager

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
    auth_service: AuthService = Depends(get_auth_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    session_mgr: ISessionManager = Depends(get_session_manager)
):
    aes_session_key = session_mgr.get_aes_key(request.session_id)
    session_mgr.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_mgr.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    try:
        decrypted_bytes = cipher.decrypt_message(
            aes_session_key,
            base64.b64decode(request.nonce),
            base64.b64decode(request.ciphertext)
        )
        user_data = json.loads(decrypted_bytes.decode('utf-8'))

        try:
            validated_data = AuthPayload(**user_data)
        except ValidationError as e:
            error_messages = [err.get("msg") for err in e.errors()]
            raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

        # הפעלת השירות מבלי שהראוטר יכיר את מסד הנתונים או הצפנת המעטפת
        try:
            account_number = auth_service.register(validated_data.username, validated_data.password)
        except UserAlreadyExistsError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except BankException as e:
            raise HTTPException(status_code=400, detail=str(e))


        res_text = json.dumps({
            "status": "success",
            "message": f"User '{validated_data.username}' registered successfully!",
            "account_number": account_number
        })

        res_nonce, res_ciphertext = cipher.encrypt_message(aes_session_key, res_text.encode('utf-8'))

        return {
            "status": "success",
            "timestamp": time.time(),
            "nonce": base64.b64encode(res_nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
        }

    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=403, detail="Registration failed due to decryption or DB error.")


@router.post("/login")
def login(
    request: SecureMessageRequest,
    auth_service: AuthService = Depends(get_auth_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    session_mgr: ISessionManager = Depends(get_session_manager)
):
    aes_session_key = session_mgr.get_aes_key(request.session_id)
    session_mgr.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_mgr.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    decrypted_bytes = cipher.decrypt_message(
        aes_session_key,
        base64.b64decode(request.nonce),
        base64.b64decode(request.ciphertext)
    )
    user_data = json.loads(decrypted_bytes.decode('utf-8'))

    try:
        validated_data = AuthPayload(**user_data)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    # הפעלת הלוגיקה העסקית החוצה
    try:
        user_id, account_number, decrypted_balance = auth_service.login(validated_data.username,
                                                                        validated_data.password)
    except InvalidCredentialsError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except AccountNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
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

    response_json = json.dumps(response_data).encode('utf-8')
    res_nonce, res_ciphertext = cipher.encrypt_message(aes_session_key, response_json)

    return {
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }