from network.http_client import RequestsHttpClient
from identity import ClientIdentityManager
from handshake_service import HandshakeService
from security.key_exchange import KeyExchangeEngine

SERVER_URL = "http://127.0.0.1:8000"

if __name__ == "__main__":
    # 1. הזרקת תלויות והכנת תשתיות
    http_client = RequestsHttpClient(SERVER_URL)
    identity_manager = ClientIdentityManager()
    key_exchange = KeyExchangeEngine()

    handshake_service = HandshakeService(http_client, identity_manager, key_exchange)

    # 2. ביצוע חיבור מאובטח וקבלת הלקוח המאומת (BankClient)
    bank_client = handshake_service.perform_handshake()

    if not bank_client:
        print("[X] Could not establish secure connection. Exiting.")
        exit(1)

    # 3. הרצת תסריט הבדיקה העסקי
    try:
        username = "eden_lavi"
        password = "SecurePassword123!"

        print(f"\n[*] Attempting to register user: '{username}'...")
        try:
            bank_client.register(username, password)
        except Exception as e:
            print(f"[*] Note: {e} (Moving to Login)")

        print(f"\n[*] Attempting to login user: '{username}'...")
        bank_client.login(username, password)

        print("\n[*] Attempting to deposit 1500.50 ₪...")
        bank_client.deposit(1500.50)

    except Exception as e:
        print(f"\n[X] Error during execution: {e}")