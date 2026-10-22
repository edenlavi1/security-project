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

    def login(self, username: str, password: str):
        """
        אורז את פרטי ההתחברות במעטפת מוצפנת, שולח לשרת, ומפענח את התשובה.
        """
        if not self._aes_key or not self.session_id:
            raise Exception("No active session. Perform handshake first.")

        # 1. הכנת המידע שיוצפן
        payload_data = {
            "username": username,
            "password": password
        }
        json_data = json.dumps(payload_data).encode('utf-8')

        # 2. הצפנה סימטרית ישירה עם AESGCM המובנה
        aesgcm = AESGCM(self._aes_key)
        nonce = os.urandom(12)  # 12 בתים עבור AES-GCM
        ciphertext = aesgcm.encrypt(nonce, json_data, None)

        # 3. בניית המעטפת (SecureMessageRequest)
        payload = {
            "session_id": self.session_id,
            "timestamp": int(time.time()),
            "nonce": base64.b64encode(nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
        }

        # 4. שליחה לשרת (דרך ה-API Client)
        res_data = self._api_client.login_user(payload)

        # 5. פענוח התשובה שחזרה מהשרת
        res_nonce = base64.b64decode(res_data["nonce"])
        res_ciphertext = base64.b64decode(res_data["ciphertext"])

        # שימוש באותו אובייקט aesgcm לפענוח
        decrypted_res = aesgcm.decrypt(res_nonce, res_ciphertext, None)
        res_json = json.loads(decrypted_res.decode('utf-8'))

        print("\n[+] Login Successful!")
        print(f"[*] Account Number: {res_json['account_number']}")
        print(f"[*] Current Balance: {res_json['balance']} ₪")

        return res_json

    def deposit(self, amount: float):
        if not self._aes_key or not self.session_id:
            raise Exception("No active session.")

        # 1. אריזת הסכום בלבד (ללא סיסמה)
        payload_data = {"amount": amount}
        json_data = json.dumps(payload_data).encode('utf-8')

        # 2. הצפנה
        aesgcm = AESGCM(self._aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, json_data, None)

        payload = {
            "session_id": self.session_id,
            "timestamp": int(time.time()),
            "nonce": base64.b64encode(nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
        }

        # 3. שליחה ופענוח התשובה
        res_data = self._api_client.deposit_funds(payload)

        res_nonce = base64.b64decode(res_data["nonce"])
        res_ciphertext = base64.b64decode(res_data["ciphertext"])

        decrypted_res = aesgcm.decrypt(res_nonce, res_ciphertext, None)
        res_json = json.loads(decrypted_res.decode('utf-8'))

        print(f"\n[+] Deposit Successful! Added {amount} ₪")
        print(f"[*] New Balance: {res_json['new_balance']} ₪")

        return res_json