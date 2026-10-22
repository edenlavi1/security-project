import requests
import base64

class BankApiClient:
    """אחראי אך ורק על ביצוע קריאות ה-HTTP מול השרת של הבנק"""
    def __init__(self, server_url: str):
        self.server_url = server_url

    def fetch_bank_public_key(self) -> str:
        response = requests.get(f"{self.server_url}/public-key")
        return response.json()["public_key"]

    def start_handshake(self) -> dict:
        response = requests.get(f"{self.server_url}/ecdhe-handshake")
        if response.status_code != 200:
            raise Exception(f"Server error ({response.status_code}): {response.text}")
        return response.json()

    def complete_exchange(self, payload: dict) -> dict:
        response = requests.post(f"{self.server_url}/ecdhe-exchange", json=payload)
        if response.status_code != 200:
            raise Exception(f"Handshake exchange failed: {response.text}")
        return response.json()

    def send_secure_message(self, payload: dict) -> dict:
        response = requests.post(f"{self.server_url}/secure-message", json=payload)
        if response.status_code != 200:
            raise Exception(f"Secure message failed: {response.text}")
        return response.json()

    def register_user(self, payload: dict) -> dict:
        response = requests.post(f"{self.server_url}/register", json=payload)
        if response.status_code != 200:
            raise Exception(f"Registration failed: {response.text}")
        return response.json()

    def login_user(self, payload: dict) -> dict:
        """
        שולח בקשת התחברות לשרת.
        """
        response = requests.post(f"{self.server_url}/login", json=payload)
        if response.status_code != 200:
            raise Exception(f"Login failed: {response.text}")
        return response.json()

    def deposit_funds(self, payload: dict) -> dict:
        response = requests.post(f"{self.server_url}/deposit", json=payload)
        if response.status_code != 200:
            raise Exception(f"Deposit failed: {response.text}")
        return response.json()