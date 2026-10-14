from fastapi import FastAPI, HTTPException
import base64
import uuid
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from crypto_utils import crypto_engine
from session_manager import session_manager
from models import ClientExchangeRequest, SecureMessageRequest
import time

app = FastAPI(title="Secure Bank API - Clean Architecture")


@app.get("/")
def read_root():
    return {"status": "Bank Server is running securely"}


@app.get("/public-key")
def get_public_key():
    return {"public_key": crypto_engine.get_rsa_public_key_pem().decode('utf-8')}


@app.get("/ecdhe-handshake")
def start_ecdhe_handshake():
    ec_private, ec_public_bytes = crypto_engine.generate_ephemeral_ec_key()
    signature = crypto_engine.sign_data(ec_public_bytes)

    handshake_id = str(uuid.uuid4())
    session_manager.add_pending(handshake_id, ec_private)

    return {
        "handshake_id": handshake_id,
        "ec_public_key": ec_public_bytes.decode('utf-8'),
        "signature": base64.b64encode(signature).decode('utf-8')
    }


@app.post("/ecdhe-exchange")
def complete_ecdhe_exchange(request: ClientExchangeRequest):
    server_ec_private = session_manager.pop_pending(request.handshake_id)
    client_ec_pub_bytes = request.client_ec_public_key_pem.encode('utf-8')

    # 1. אימות חתימת הלקוח
    try:
        client_rsa_pub = serialization.load_pem_public_key(request.client_rsa_public_key_pem.encode('utf-8'))
        client_rsa_pub.verify(
            base64.b64decode(request.signature),
            client_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
    except Exception as e:
        raise HTTPException(status_code=403, detail=f"Invalid client signature: {str(e)}")

    # 2. גזירת מפתח AES משותף ויצירת סשן
    aes_session_key = crypto_engine.derive_aes_key(server_ec_private, client_ec_pub_bytes)
    session_id = str(uuid.uuid4())
    session_manager.create_session(session_id, aes_session_key)

    print(f"[!] Secure session established: {session_id}")
    return {"status": "success", "session_id": session_id}


@app.post("/secure-message")
def handle_secure_message(request: SecureMessageRequest):
    # 1. אימות סשן וזמן
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp(request.timestamp)

    try:
        # 2. פענוח הודעה
        decrypted_message = crypto_engine.decrypt_message(
            aes_session_key,
            base64.b64decode(request.nonce),
            base64.b64decode(request.ciphertext)
        )
        print(f"[!] Received secure message: {decrypted_message.decode('utf-8')}")

        # 3. תגובה מוצפנת
        response_text = f"Server acknowledges: '{decrypted_message.decode('utf-8')}'"
        res_nonce, res_ciphertext = crypto_engine.encrypt_message(aes_session_key, response_text.encode('utf-8'))

        return {
            "status": "success",
            "timestamp": time.time(),
            "nonce": base64.b64encode(res_nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
        }
    except Exception as e:
        raise HTTPException(status_code=403, detail="Message integrity verification failed.")