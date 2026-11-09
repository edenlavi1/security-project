from fastapi import HTTPException
import base64
import json
from models import SecureMessageRequest
from session_manager import session_manager, ISessionManager
from crypto_utils import symmetric_cipher_service, AbstractSymmetricCipher

def get_session_manager() -> ISessionManager:
    """
    מפעל להזרקת מנהל הסשנים.
    בזמן Unit Tests ניתן להחליף אותו ב-MockSessionManager (למשל In-Memory במקום Redis).
    """
    return session_manager

def get_cipher_service() -> AbstractSymmetricCipher:
    """
    מפעל שמחזיר את מימוש ההצפנה.
    בזמן ריצת טסטים, אפשר לדרוס את זה (app.dependency_overrides) ולהחזיר MockCipher.
    """
    return symmetric_cipher_service

def get_authenticated_payload(request: SecureMessageRequest):
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_manager.check_rate_limit(request.session_id, max_attempts=10, window_seconds=60)

    user_id_bytes = session_manager.get_auth_user_id(request.session_id)
    if not user_id_bytes:
        raise HTTPException(status_code=401, detail="Session expired or invalid. Please login again.")

    decrypted_bytes = symmetric_cipher_service.decrypt_message(
        aes_session_key,
        base64.b64decode(request.nonce),
        base64.b64decode(request.ciphertext)
    )

    return {
        "user_id": int(user_id_bytes.decode('utf-8')),
        "aes_session_key": aes_session_key,
        "payload_data": json.loads(decrypted_bytes.decode('utf-8'))
    }