from fastapi import APIRouter, HTTPException
import base64
import uuid
import time
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from session_manager import session_manager
from models import ClientExchangeRequest, SecureMessageRequest
from crypto_utils import (
    asymmetric_crypto_service,
    symmetric_cipher_service,
)

router = APIRouter(tags=["Handshake & Security"])

@router.get("/public-key")
def get_public_key():
    return {"public_key": asymmetric_crypto_service.get_rsa_public_key_pem().decode('utf-8')}

@router.get("/ecdhe-handshake")
def start_ecdhe_handshake():
    ec_private, ec_public_bytes = asymmetric_crypto_service.generate_ephemeral_ec_key()
    signature = asymmetric_crypto_service.sign_data(ec_public_bytes)
    handshake_id = str(uuid.uuid4())

    ec_private_pem = ec_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    session_manager.add_pending(handshake_id, ec_private_pem)

    return {
        "handshake_id": handshake_id,
        "ec_public_key": ec_public_bytes.decode('utf-8'),
        "signature": base64.b64encode(signature).decode('utf-8')
    }

@router.post("/ecdhe-exchange")
def complete_ecdhe_exchange(request: ClientExchangeRequest):
    ec_private_pem = session_manager.pop_pending(request.handshake_id)
    server_ec_private = serialization.load_pem_private_key(ec_private_pem, password=None)
    client_ec_pub_bytes = request.client_ec_public_key_pem.encode('utf-8')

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

    aes_session_key = asymmetric_crypto_service.derive_aes_key(server_ec_private, client_ec_pub_bytes)
    session_id = str(uuid.uuid4())
    session_manager.create_session(session_id, aes_session_key)

    print(f"[!] Secure session established: {session_id}")
    return {"status": "success", "session_id": session_id}

@router.post("/secure-message")
def handle_secure_message(request: SecureMessageRequest):
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)

    try:
        decrypted_message = symmetric_cipher_service.decrypt_message(
            aes_session_key,
            base64.b64decode(request.nonce),
            base64.b64decode(request.ciphertext)
        )
        print(f"[!] Received secure message: {decrypted_message.decode('utf-8')}")

        response_text = f"Server acknowledges: '{decrypted_message.decode('utf-8')}'"
        res_nonce, res_ciphertext = symmetric_cipher_service.encrypt_message(aes_session_key, response_text.encode('utf-8'))

        return {
            "status": "success",
            "timestamp": time.time(),
            "nonce": base64.b64encode(res_nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
        }
    except Exception:
        raise HTTPException(status_code=403, detail="Message integrity verification failed.")