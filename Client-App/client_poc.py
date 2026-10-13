import requests
import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SERVER_URL = "http://127.0.0.1:8000"


class ClientIdentityManager:
    """מנהל את מפתחות הזהות הקבועים של הלקוח"""

    def __init__(self):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()

    def get_public_key_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )


def fetch_bank_public_key() -> rsa.RSAPublicKey:
    """שליפת מפתח ה-RSA הקבוע של הבנק מהשרת"""
    response = requests.get(f"{SERVER_URL}/public-key")
    pem_bytes = response.json()["public_key"].encode('utf-8')
    return serialization.load_pem_public_key(pem_bytes)


def verify_bank_signature(bank_pub_key, ec_pub_bytes: bytes, signature_b64: str) -> None:
    """אימות החתימה הדיגיטלית של הבנק"""
    signature = base64.b64decode(signature_b64)
    bank_pub_key.verify(
        signature,
        ec_pub_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )


def run_mtls_handshake():
    client_id = ClientIdentityManager()

    # 1. קבלת מפתח הבנק ואימות תחילת הדרך
    bank_pub_key = fetch_bank_public_key()

    handshake_resp = requests.get(f"{SERVER_URL}/ecdhe-handshake").json()
    handshake_id = handshake_resp["handshake_id"]
    server_ec_pub_bytes = handshake_resp["ec_public_key"].encode('utf-8')

    # 2. בדיקת חתימת הבנק (מניעת MITM)
    try:
        verify_bank_signature(bank_pub_key, server_ec_pub_bytes, handshake_resp["signature"])
        print("[V] Bank signature verified successfully.")
    except Exception:
        print("[X] ERROR: Bank signature verification failed!")
        return

    # 3. יצירת מפתח אליפטי זמני וחתימה עליו בעזרת זהות הלקוח
    client_ec_private = ec.generate_private_key(ec.SECP256R1())
    client_ec_pub_bytes = client_ec_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo if hasattr(serialization.PublicFormat,
                                                                                       'SubjectPublicKeyInfo') else serialization.PublicFormat.SubjectPublicKeyInfo
    )
    client_signature = client_id.sign(client_ec_pub_bytes)

    # 4. חישוב הסוד המשותף וגזירת מפתח ה-AES
    server_ec_pub = serialization.load_pem_public_key(server_ec_pub_bytes)
    shared_secret = client_ec_private.exchange(ec.ECDH(), server_ec_pub)
    aes_session_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
    ).derive(shared_secret)

    # 5. שליחת הנתונים לשרת להשלמת לחיצת היד
    payload = {
        "handshake_id": handshake_id,
        "client_rsa_public_key_pem": client_id.get_public_key_pem().decode('utf-8'),
        "client_ec_public_key_pem": client_ec_pub_bytes.decode('utf-8'),
        "signature": base64.b64encode(client_signature).decode('utf-8')
    }

    final_resp = requests.post(f"{SERVER_URL}/ecdhe-exchange", json=payload)
    if final_resp.status_code == 200:
        session_id = final_resp.json()["session_id"]
        print(f"[V] Handshake completed! Active Session ID: {session_id}")
    else:
        print(f"[X] Handshake failed: {final_resp.text}")


if __name__ == "__main__":
    run_mtls_handshake()