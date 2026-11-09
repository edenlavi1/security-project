import base64
from identity import ClientIdentityManager
from network.http_client import IHttpClient
from security.session_context import ClientSessionContext
from security.crypto_engine import ClientCryptoEngine
from security.key_exchange import KeyExchangeEngine
from bank_client import BankClient


class HandshakeService:
    """
    SRP: מנהל את תהליך לחיצת היד מול השרת ברמת התזמור בלבד.
    משתמש בשירותים המוזרקים כדי לבצע מתמטיקה וקריאות רשת.
    """

    def __init__(
            self,
            http_client: IHttpClient,
            identity_manager: ClientIdentityManager,
            key_exchange: KeyExchangeEngine
    ):
        self.http_client = http_client
        self.identity_manager = identity_manager
        self.key_exchange = key_exchange

    def perform_handshake(self) -> BankClient | None:
        # 1. קבלת מפתחות מהשרת
        bank_pub_pem = self.http_client.get("/public-key")["public_key"].encode('utf-8')
        handshake_resp = self.http_client.get("/ecdhe-handshake")

        handshake_id = handshake_resp["handshake_id"]
        server_ec_pub_bytes = handshake_resp["ec_public_key"].encode('utf-8')
        signature_b64 = handshake_resp["signature"]

        # 2. אימות חתימת השרת בעזרת מנוע החלפת המפתחות
        if not self.key_exchange.verify_bank_signature(bank_pub_pem, signature_b64, server_ec_pub_bytes):
            print("[X] ERROR: Bank signature verification failed!")
            return None
        print("[V] Bank signature verified successfully.")

        # 3. ייצור סוד משותף והכנת המפתח הזמני שלנו
        aes_session_key, client_ec_pub_bytes = self.key_exchange.generate_session_keys(server_ec_pub_bytes)

        # חתימה על המפתח הזמני שלנו בעזרת הזהות הקבועה (RSA) שלנו
        client_signature = self.identity_manager.sign(client_ec_pub_bytes)

        # 4. שליחת התוצאות לשרת להשלמת לחיצת היד
        payload = {
            "handshake_id": handshake_id,
            "client_rsa_public_key_pem": self.identity_manager.get_public_key_pem().decode('utf-8'),
            "client_ec_public_key_pem": client_ec_pub_bytes.decode('utf-8'),
            "signature": base64.b64encode(client_signature).decode('utf-8')
        }

        try:
            final_resp = self.http_client.post("/ecdhe-exchange", payload)
            print(f"[V] Handshake completed! Session ID: {final_resp['session_id']}")

            # הרכבת הלקוח הסופי והחזרתו
            session_context = ClientSessionContext()
            session_context.set_session(final_resp["session_id"], aes_session_key)

            crypto_engine = ClientCryptoEngine(session_context)

            return BankClient(http_client=self.http_client, crypto_engine=crypto_engine)

        except Exception as e:
            print(f"[X] Handshake failed: {e}")
            return None