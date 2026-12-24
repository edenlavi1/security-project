from network.http_client import IHttpClient
from security.crypto_engine import ICryptoEngine


class BankClient:
    """
    SRP & DIP: מרכז את הפעולות העסקיות של הלקוח מול הבנק.
    אין כאן לוגיקת רשת ואין כאן לוגיקת הצפנה. הכל מוזרק מבחוץ.
    """

    def __init__(self, http_client: IHttpClient, crypto_engine: ICryptoEngine):
        self.http_client = http_client
        self.crypto_engine = crypto_engine

    def register(self, username: str, password: str) -> dict:
        # 1. נתונים עסקיים
        payload_data = {"username": username, "password": password}

        # 4. פענוח
        res_json = self._send_secure_post("/register", payload_data)

        print(f"[V] Server Response: {res_json}")
        return res_json

    def login(self, username: str, password: str) -> dict:
        payload_data = {"username": username, "password": password}
        res_json = self._send_secure_post("/login", payload_data)

        print("\n[+] Login Successful!")
        print(f"[*] Account Number: {res_json.get('account_number')}")
        print(f"[*] Current Balance: {res_json.get('balance')} ₪")
        return res_json

    def deposit(self, amount: float) -> dict:
        payload_data = {"amount": amount}
        res_json = self._send_secure_post("/deposit", payload_data)

        print(f"\n[+] Deposit Successful! Added {amount} ₪")
        print(f"[*] New Balance: {res_json.get('new_balance')} ₪")
        return res_json

    def withdraw(self, amount: float) -> dict:
        payload_data = {"amount": amount}
        res_json = self._send_secure_post("/withdraw", payload_data)

        print(f"\n[+] Withdrawal Successful! Withdrew {amount} ₪")
        print(f"[*] New Balance: {res_json.get('new_balance')} ₪")
        return res_json

    def transfer(self, target_account_number: str, amount: float) -> dict:
        payload_data = {
            "target_account_number": target_account_number,
            "amount": amount,
        }
        res_json = self._send_secure_post("/transfer", payload_data)

        print(f"\n[+] Transfer Successful! Sent {amount} ₪ to {target_account_number}")
        print(f"[*] Sender New Balance: {res_json.get('new_balance')} ₪")
        return res_json

    def _send_secure_post(self, endpoint: str, payload_data: dict) -> dict:
        secure_request = self.crypto_engine.encrypt_payload(
            payload_data, method="POST", endpoint=endpoint
        )
        secure_response = self.http_client.post(endpoint, secure_request)
        return self.crypto_engine.decrypt_response(
            secure_response,
            method="POST",
            endpoint=endpoint,
            expected_req_nonce=secure_request["nonce"],
        )