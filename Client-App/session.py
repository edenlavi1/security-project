import os
import time
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from api_client import BankApiClient
import json

class ClientSession:
    """אחראי על ניהול מפתח השיחה (AES), ה-Session ID והצפנת ההודעות"""

    def __init__(self, session_id: str, aes_key: bytes, api_client: BankApiClient):
        self.session_id = session_id
        self._aes_key = aes_key
        self._api_client = api_client

    def send_message(self, plaintext_message: bytes) -> None:
        """מצפין הודעה ב-AES-GCM ושולח אותה דרך הלקוח API"""
        print(f"\n[*] Sending message: {plaintext_message.decode('utf-8')}")

        aesgcm = AESGCM(self._aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext_message, None)

        payload = {
            "session_id": self.session_id,
            "timestamp": time.time(),
            "nonce": base64.b64encode(nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
        }

        res_data = self._api_client.send_secure_message(payload)

        # פענוח התגובה מהשרת
        decrypted = aesgcm.decrypt(
            base64.b64decode(res_data["nonce"]),
            base64.b64decode(res_data["ciphertext"]),
            None
        )
        print(f"[V] Server responded: {decrypted.decode('utf-8')}")

    def register(self, username: str, password: str) -> dict:
        """שולח בקשת הרשמה מוצפנת ב-AES-GCM לשרת"""
        print(f"\n[*] Attempting to register user: '{username}'...")

        # אריזת שם המשתמש והסיסמה ב-JSON
        plaintext_payload = json.dumps({
            "username": username,
            "password": password
        }).encode('utf-8')

        # הצפנה ב-AES-GCM
        aesgcm = AESGCM(self._aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext_payload, None)

        payload = {
            "session_id": self.session_id,
            "timestamp": time.time(),
            "nonce": base64.b64encode(nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
        }

        res_data = self._api_client.register_user(payload)

        # פענוח התגובה המוצפנת מהשרת
        decrypted = aesgcm.decrypt(
            base64.b64decode(res_data["nonce"]),
            base64.b64decode(res_data["ciphertext"]),
            None
        )
        response_obj = json.loads(decrypted.decode('utf-8'))
        print(f"[V] Server Response: {response_obj}")
        return response_obj