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

        # 2. אריזה והצפנה
        secure_request = self.crypto_engine.encrypt_payload(payload_data)

        # 3. תקשורת רשת
        secure_response = self.http_client.post("/register", secure_request)

        # 4. פענוח
        res_json = self.crypto_engine.decrypt_response(secure_response)

        print(f"[V] Server Response: {res_json}")
        return res_json

    def login(self, username: str, password: str) -> dict:
        payload_data = {"username": username, "password": password}
        secure_request = self.crypto_engine.encrypt_payload(payload_data)
        secure_response = self.http_client.post("/login", secure_request)
        res_json = self.crypto_engine.decrypt_response(secure_response)

        print("\n[+] Login Successful!")
        print(f"[*] Account Number: {res_json.get('account_number')}")
        print(f"[*] Current Balance: {res_json.get('balance')} ₪")
        return res_json

    def deposit(self, amount: float) -> dict:
        payload_data = {"amount": amount}
        secure_request = self.crypto_engine.encrypt_payload(payload_data)
        secure_response = self.http_client.post("/deposit", secure_request)
        res_json = self.crypto_engine.decrypt_response(secure_response)

        print(f"\n[+] Deposit Successful! Added {amount} ₪")
        print(f"[*] New Balance: {res_json.get('new_balance')} ₪")
        return res_json