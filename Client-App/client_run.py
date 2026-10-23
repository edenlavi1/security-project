import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from identity import ClientIdentityManager
from api_client import BankApiClient
from session import ClientSession

SERVER_URL = "http://127.0.0.1:8000"


def run_mtls_handshake(server_url: str) -> ClientSession | None:
    client_id = ClientIdentityManager()
    api_client = BankApiClient(server_url)

    # 1. שליפת מפתח הבנק ואימות חתימה
    bank_pub_pem = api_client.fetch_bank_public_key().encode('utf-8')
    bank_pub_key = serialization.load_pem_public_key(bank_pub_pem)

    handshake_resp = api_client.start_handshake()
    handshake_id = handshake_resp["handshake_id"]
    server_ec_pub_bytes = handshake_resp["ec_public_key"].encode('utf-8')

    try:
        bank_pub_key.verify(
            base64.b64decode(handshake_resp["signature"]),
            server_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("[V] Bank signature verified successfully.")
    except Exception:
        print("[X] ERROR: Bank signature verification failed!")
        return None

    # 2. יצירת מפתח אליפטי זמני וגזירת סוד משותף
    client_ec_private = ec.generate_private_key(ec.SECP256R1())
    client_ec_pub_bytes = client_ec_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    client_signature = client_id.sign(client_ec_pub_bytes)

    shared_secret = client_ec_private.exchange(ec.ECDH(), serialization.load_pem_public_key(server_ec_pub_bytes))
    aes_session_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
    ).derive(shared_secret)

    # 3. השלמת החלפת מפתחות מול השרת
    payload = {
        "handshake_id": handshake_id,
        "client_rsa_public_key_pem": client_id.get_public_key_pem().decode('utf-8'),
        "client_ec_public_key_pem": client_ec_pub_bytes.decode('utf-8'),
        "signature": base64.b64encode(client_signature).decode('utf-8')
    }

    try:
        final_resp = api_client.complete_exchange(payload)
        session_id = final_resp["session_id"]
        print(f"[V] Handshake completed! Session ID: {session_id}")
        return ClientSession(session_id=session_id, aes_key=aes_session_key, api_client=api_client)
    except Exception as e:
        print(f"[X] Handshake failed: {e}")
        return None


if __name__ == "__main__":
    session = run_mtls_handshake(SERVER_URL)

    try:
        username = "eden_lavi"
        password = "SecurePassword123!"

        '''
        print(f"\n[*] Attempting to register user: '{username}'...")
        # אם המשתמש כבר קיים, זה יזרוק שגיאה ונוכל פשוט להמשיך ל-Login
        try:
            session.register(username, password)
        except Exception as e:
            print(f"[*] Note: {e} (Moving to Login)")

        '''
        print(f"\n[*] Attempting to login user: '{username}'...")
        session.login(username, password)
        #'''
        print("\n[*] Attempting to deposit 1500.50 ₪...")
        session.deposit(1500.50)
        #'''
    except Exception as e:
        print(f"\n[X] Error during execution: {e}")
