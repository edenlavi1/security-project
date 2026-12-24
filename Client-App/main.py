from network.http_client import RequestsHttpClient
from identity import ClientIdentityManager
from handshake_service import HandshakeService
from security.key_exchange import KeyExchangeEngine

SERVER_URL = "https://127.0.0.1:8000"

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
        sender_info = bank_client.login(username, password)

        print("\n[*] Attempting to deposit 1500.50 ₪...")
        bank_client.deposit(1500.50)

        print("\n[*] Attempting valid withdrawal of 500.00 ₪...")
        bank_client.withdraw(500.00)

        #####
        # הקמת חיבור נפרד לנמען כדי לראות שיתרתו באמת עלתה
        recipient_client = handshake_service.perform_handshake()
        if not recipient_client:
            raise Exception("Could not establish recipient session.")

        recipient_user = "dana_cohen"
        recipient_password = "StrongPassword456!"
        try:
            recipient_client.register(recipient_user, recipient_password)
        except Exception as e:
            print(f"[*] Note: {e} (Moving to Recipient Login)")

        recipient_info = recipient_client.login(recipient_user, recipient_password)
        recipient_account = recipient_info["account_number"]
        sender_account = sender_info["account_number"]

        print(f"\n[*] Attempting valid transfer of 200.00 ₪ to {recipient_account}...")
        bank_client.transfer(recipient_account, 200.00)

        print("\n[*] Verifying recipient updated balance...")
        recipient_client.login(recipient_user, recipient_password)


        print("\n[*] Testing transfer to non-existent account...")
        try:
            bank_client.transfer("INVALID-ACC-999", 50.00)
        except Exception as e:
            print(f"[*] Blocked as expected: {e}")

        print("\n[*] Testing negative transfer (-50.00 ₪)...")
        try:
            bank_client.transfer(recipient_account, -50.00)
        except Exception as e:
            print(f"[*] Blocked as expected: {e}")

    except Exception as e:
        print(f"\n[X] Error during execution: {e}")