"""
Full mTLS ECDHE-RSA Handshake POC
מוכיח את כל תהליך לחיצת היד המאובטח הכולל אימות דו-כיווני, מניעת MITM,
וגזירת מפתח AES סימטרי משותף.
"""

import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class MockBankServer:
    """מדמה את צד השרת (הבנק)"""

    def __init__(self):
        # מפתח RSA קבוע של הבנק (לצורך חתימות)
        self.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rsa_public_key = self.rsa_private_key.public_key()

        # משתנים לשמירת מצב הסשן הזמני
        self.ephemeral_ec_private = None

    def get_public_key_pem(self) -> bytes:
        return self.rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def generate_handshake_offer(self):
        """שלב 1: השרת מייצר מפתח אליפטי זמני וחתום עליו"""
        self.ephemeral_ec_private = ec.generate_private_key(ec.SECP256R1())
        ec_pub_bytes = self.ephemeral_ec_private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        signature = self.rsa_private_key.sign(
            ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return ec_pub_bytes, signature

    def complete_handshake(self, client_rsa_pub_pem: bytes, client_ec_pub_bytes: bytes,
                           client_signature: bytes) -> bytes:
        """שלב 2: השרת מאמת את הלקוח, מחשב את הסוד המשותף וגוזר מפתח AES"""
        # 1. אימות חתימת הלקוח
        client_rsa_pub = serialization.load_pem_public_key(client_rsa_pub_pem)
        client_rsa_pub.verify(
            client_signature,
            client_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

        # 2. חישוב סוד דיפי-הלמן
        client_ec_pub = serialization.load_pem_public_key(client_ec_pub_bytes)
        shared_secret = self.ephemeral_ec_private.exchange(ec.ECDH(), client_ec_pub)

        # 3. גזירת מפתח AES
        server_aes_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
        ).derive(shared_secret)

        return server_aes_key


class MockClient:
    """מדמה את צד הלקוח"""

    def __init__(self):
        # מפתח RSA קבוע של הלקוח (זהות)
        self.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rsa_public_key = self.rsa_private_key.public_key()

    def get_public_key_pem(self) -> bytes:
        return self.rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def execute_handshake(self, bank_server: MockBankServer):
        print("[*] Client starting mTLS handshake process...")

        # שלב 0: קבלת מפתח הבנק
        bank_pub_key = serialization.load_pem_public_key(bank_server.get_public_key_pem())

        # שלב 1: קבלת הצעה מהשרת ואימות חתימה
        server_ec_pub_bytes, server_signature = bank_server.generate_handshake_offer()
        bank_pub_key.verify(
            server_signature,
            server_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("[V] Bank signature verified successfully by Client.")

        # שלב 2: יצירת מפתח אליפטי זמני של הלקוח וחתימה עליו
        client_ec_private = ec.generate_private_key(ec.SECP256R1())
        client_ec_pub_bytes = client_ec_private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        client_signature = self.rsa_private_key.sign(
            client_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

        # שלב 3: חישוב הסוד המשותף וגזירת AES בצד הלקוח
        server_ec_pub = serialization.load_pem_public_key(server_ec_pub_bytes)
        shared_secret = client_ec_private.exchange(ec.ECDH(), server_ec_pub)
        client_aes_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
        ).derive(shared_secret)

        # שלב 4: שליחת הנתונים לשרת להשלמת הלחיצה
        server_aes_key = bank_server.complete_handshake(
            self.get_public_key_pem(),
            client_ec_pub_bytes,
            client_signature
        )

        # בדיקה שהמפתחות זהים בשני הצדדים
        assert client_aes_key == server_aes_key, "Critical Error: Derived keys do not match!"
        print(
            f"[V] Handshake successful! Shared AES-256 key derived: {base64.b64encode(client_aes_key).decode('utf-8')[:15]}...")


if __name__ == "__main__":
    bank = MockBankServer()
    client = MockClient()
    client.execute_handshake(bank)