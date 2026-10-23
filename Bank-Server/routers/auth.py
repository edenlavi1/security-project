from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from pydantic import ValidationError
import base64
import json
import time

from database import get_db
from models import SecureMessageRequest, AuthPayload
from session_manager import session_manager

# ייבוא ה-Repositories החדשים
from repositories.user_repository import UserRepository
from repositories.account_repository import AccountRepository

from crypto_utils import (
    symmetric_cipher_service,
    envelope_crypto_service,
    hash_password,
    verify_password
)

router = APIRouter(tags=["Authentication"])


@router.post("/register")
def register_user(request: SecureMessageRequest, db: Session = Depends(get_db)):
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_manager.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    try:
        decrypted_bytes = symmetric_cipher_service.decrypt_message(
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

        username = validated_data.username
        password = validated_data.password

        # הפעלת ה-Repositories
        user_repo = UserRepository(db)
        account_repo = AccountRepository(db)

        # בדיקה אם המשתמש קיים
        if user_repo.get_by_username(username):
            raise HTTPException(status_code=400, detail="Username already registered")

        hashed_pwd = hash_password(password)

        # יצירת משתמש דרך Repository
        new_user = user_repo.create(username, hashed_pwd)

        raw_dek, wrapped_dek_b64 = envelope_crypto_service.generate_and_wrap_dek()
        encrypted_balance_b64 = envelope_crypto_service.encrypt_db_field(raw_dek, "0.00")
        del raw_dek

        # יצירת חשבון דרך Repository
        new_account = account_repo.create(
            account_number=f"ACC-{new_user.id:06d}",
            user_id=new_user.id,
            wrapped_dek=wrapped_dek_b64,
            encrypted_balance=encrypted_balance_b64
        )

        print(f"[V] DB: Registered new user '{username}' (ID: {new_user.id}).")

        res_text = json.dumps({
            "status": "success",
            "message": f"User '{username}' registered successfully!",
            "account_number": new_account.account_number
        })

        res_nonce, res_ciphertext = symmetric_cipher_service.encrypt_message(aes_session_key, res_text.encode('utf-8'))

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
def login(request: SecureMessageRequest, db: Session = Depends(get_db)):
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_manager.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    decrypted_bytes = symmetric_cipher_service.decrypt_message(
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

    username = validated_data.username
    password = validated_data.password

    # הפעלת ה-Repositories
    user_repo = UserRepository(db)
    account_repo = AccountRepository(db)

    user = user_repo.get_by_username(username)

    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    account = account_repo.get_by_user_id(user.id)
    if not account:
        raise HTTPException(status_code=404, detail="Account not found.")

    raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
    decrypted_balance = envelope_crypto_service.decrypt_db_field(raw_dek, account.encrypted_balance)
    del raw_dek

    old_session_key = f"active_user:{user.id}"
    old_session_id = session_manager.get_old_session_for_user(user.id)

    if old_session_id:
        old_session_id_str = old_session_id.decode('utf-8')
        session_manager.terminate_auth_session(old_session_id_str)
        print(f"[*] Terminated previous session for user '{username}'.")

    # רישום הסשן החדש כמחובר
    session_manager.set_user_authenticated(request.session_id, user.id, expiry=1800)
    # עדכון אינדקס הסשן הפעיל באמצעות המתודה החדשה והנקייה
    session_manager.update_user_active_session(user.id, request.session_id, expiry=1800)

    response_data = {
        "message": "Login successful",
        "account_number": account.account_number,
        "balance": decrypted_balance
    }

    response_json = json.dumps(response_data).encode('utf-8')
    res_nonce, res_ciphertext = symmetric_cipher_service.encrypt_message(aes_session_key, response_json)

    return {
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }