import requests
import os
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

SERVER_URL = "http://127.0.0.1:8000"

def run_handshake():
    # 1. בקשת המפתח הציבורי מהשרת (בדיוק מה שהדפדפן עשה קודם)
    print("[*] Requesting public key from Bank-Server...")
    response = requests.get(f"{SERVER_URL}/public-key")
    public_key_pem = response.json()["public_key"].encode('utf-8')

    # 2. טעינת המפתח הציבורי לאובייקט קריפטוגרפי של פייתון
    public_key = serialization.load_pem_public_key(public_key_pem)
    print("[V] Public key received and loaded successfully.")

    # 3. הגרלת מפתח סשן סימטרי (AES-256 דורש 32 בתים אקראיים)
    aes_session_key = os.urandom(32)
    print(f"[*] Generated random AES-256 session key (Length: {len(aes_session_key)} bytes).")

    # 4. הצפנת מפתח ה-AES בעזרת המפתח הציבורי של הבנק
    encrypted_aes_key = public_key.encrypt(
        aes_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # המרת התוצאה המוצפנת ל-Base64 כדי שנוכל לשלוח אותה ברשת כטקסט ב-JSON
    encrypted_key_base64 = base64.b64encode(encrypted_aes_key).decode('utf-8')
    print("[V] AES key successfully encrypted with Bank's RSA public key.")
    print(f"[*] Encrypted payload ready for transmission (Base64 preview): {encrypted_key_base64[:40]}...")
    print("[V] AES key successfully encrypted with Bank's RSA public key.")

    # --- התוספת החדשה לשליחת הנתונים לשרת ---
    print("[*] Sending encrypted AES key to Bank-Server...")
    exchange_payload = {
        "encrypted_key": encrypted_key_base64
    }

    response = requests.post(f"{SERVER_URL}/exchange-key", json=exchange_payload)

    if response.status_code == 200:
        print("[V] Handshake completed successfully!")
        print(f"Server response: {response.json()}")
    else:
        print(f"[X] Handshake failed. Status: {response.status_code}")

if __name__ == "__main__":
    run_handshake()