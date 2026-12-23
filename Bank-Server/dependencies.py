from session_manager import session_manager, ISessionManager
from crypto_utils import symmetric_cipher_service, AbstractSymmetricCipher, build_aad
import base64
import json
import time
from fastapi import Depends, HTTPException, Request
from cryptography.exceptions import InvalidTag
from models import SecureMessageRequest
from replay_guard import (
    INonceReplayGuard,
    MAX_CLOCK_SKEW_SECONDS,
    replay_guard,
)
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

def get_replay_guard() -> INonceReplayGuard:
    return replay_guard


def get_authenticated_payload(
    request: Request,
    envelope: SecureMessageRequest,
    session_manager=Depends(get_session_manager),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    nonce_guard: INonceReplayGuard = Depends(get_replay_guard),
) -> dict:
    # 1. שליפת הסשן (שמרי על בדיקות האימות/הרשאה שכבר קיימות אצלך!)
    aes_session_key = session_manager.get_aes_key(envelope.session_id)

    auth_user_id_bytes = session_manager.get_auth_user_id(envelope.session_id)
    if not auth_user_id_bytes:
        raise HTTPException(status_code=401, detail="User is not authenticated. Please login first.")
    user_id = int(auth_user_id_bytes.decode("utf-8"))

    # 2. בדיקת חלון זמן של ה-timestamp
    now = int(time.time())
    if abs(now - int(envelope.timestamp)) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Request timestamp out of allowed window.")

    # 3. בדיקת פורמט ואורך ה-nonce (12 בתים ב-AES-GCM)
    try:
        nonce_bytes = base64.b64decode(envelope.nonce, validate=True)
        ciphertext_bytes = base64.b64decode(envelope.ciphertext, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 encoding.")

    if len(nonce_bytes) != 12:
        raise HTTPException(status_code=400, detail="Invalid nonce length.")

    # סינון מהיר של Replay ידוע לפני עבודה קריפטוגרפית
    if nonce_guard.is_replayed(envelope.session_id, nonce_bytes):
        raise HTTPException(status_code=401, detail="Replay detected.")

    # 4. בניית AAD ופענוח — InvalidTag ייזרק אם הנתיב, השיטה, ה-session או ה-timestamp שונו
    aad = build_aad(
        direction="req",
        session_id=envelope.session_id,
        method=request.method,
        path=request.url.path,
        timestamp=int(envelope.timestamp),
    )

    try:
        plaintext_bytes = cipher.decrypt_message(
            aes_session_key,  # התאימי אם זה אובייקט ולא dict
            nonce_bytes,
            ciphertext_bytes,
            associated_data=aad,
        )
    except InvalidTag:
        raise HTTPException(status_code=401, detail="Message authentication failed.")

    # 5. רישום אטומי של ה-nonce רק אחרי שהאימות הצליח (מונע גם Race Condition של Replay מקבילי)
    if not nonce_guard.register_nonce(envelope.session_id, nonce_bytes, int(envelope.timestamp)):
        raise HTTPException(status_code=401, detail="Replay detected.")

    canonical_req_nonce = base64.b64encode(nonce_bytes).decode("utf-8")

    return {
        "session_id": envelope.session_id,
        "user_id": user_id,
        "aes_session_key": aes_session_key,
        "payload_data": json.loads(plaintext_bytes.decode("utf-8")),
        "request_nonce": canonical_req_nonce,
        "request_method": request.method,
        "request_path": request.url.path,
    }