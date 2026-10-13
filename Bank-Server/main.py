from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import base64
import uuid
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from crypto_utils import crypto_engine

app = FastAPI(title="Secure Bank API - mTLS")

# אחסון זמני בזיכרון (יוחלף בהמשך במסד נתונים ו-Redis)
pending_handshakes = {}
active_sessions = {}


class ClientExchangeRequest(BaseModel):
    handshake_id: str
    client_rsa_public_key_pem: str
    client_ec_public_key_pem: str
    signature: str


def _verify_client_signature(rsa_pub_pem: str, ec_pub_bytes: bytes, signature_b64: str) -> None:
    """מוודא את החתימה הדיגיטלית של הלקוח למניעת התחזות"""
    try:
        client_rsa_pub = serialization.load_pem_public_key(rsa_pub_pem.encode('utf-8'))
        signature_bytes = base64.b64decode(signature_b64)

        client_rsa_pub.verify(
            signature_bytes,
            ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
    except Exception as e:
        raise HTTPException(status_code=403, detail=f"Invalid client signature: {str(e)}")


def _derive_shared_aes_key(server_ec_private, client_ec_pub_bytes: bytes) -> bytes:
    """מבצע חישוב דיפי-הלמן וגוזר מפתח AES-256 תקני"""
    client_ec_pub = serialization.load_pem_public_key(client_ec_pub_bytes)
    shared_secret = server_ec_private.exchange(ec.ECDH(), client_ec_pub)

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'bank_secure_handshake'
    ).derive(shared_secret)


@app.get("/")
def read_root():
    return {"status": "Bank Server is running securely"}


@app.get("/public-key")
def get_public_key():
    return {"public_key": crypto_engine.get_rsa_public_key_pem().decode('utf-8')}


@app.get("/ecdhe-handshake")
def start_ecdhe_handshake():
    """שלב ראשון: יצירת מפתח אליפטי זמני וחתימה עליו"""
    ec_private, ec_public_bytes = crypto_engine.generate_ephemeral_ec_key()
    signature = crypto_engine.sign_data(ec_public_bytes)

    handshake_id = str(uuid.uuid4())
    pending_handshakes[handshake_id] = ec_private

    return {
        "handshake_id": handshake_id,
        "ec_public_key": ec_public_bytes.decode('utf-8'),
        "signature": base64.b64encode(signature).decode('utf-8')
    }


@app.post("/ecdhe-exchange")
def complete_ecdhe_exchange(request: ClientExchangeRequest):
    """שלב שני: אימות הלקוח, חישוב מפתח משותף ויצירת סשן"""
    if request.handshake_id not in pending_handshakes:
        raise HTTPException(status_code=400, detail="Invalid or expired handshake_id")

    server_ec_private = pending_handshakes.pop(request.handshake_id)
    client_ec_pub_bytes = request.client_ec_public_key_pem.encode('utf-8')

    # 1. אימות חתימת הלקוח
    _verify_client_signature(request.client_rsa_public_key_pem, client_ec_pub_bytes, request.signature)

    # 2. גזירת מפתח AES משותף
    aes_session_key = _derive_shared_aes_key(server_ec_private, client_ec_pub_bytes)

    # 3. שמירת סשן פעיל
    session_id = str(uuid.uuid4())
    active_sessions[session_id] = aes_session_key
    print(f"[!] Secure session established successfully. Session ID: {session_id}")

    return {"status": "success", "session_id": session_id}