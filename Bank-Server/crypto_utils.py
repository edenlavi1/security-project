#כאן נכתוב את הלוגיקה ליצירת מפתחות ה-RSA של הבנק.
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

class BankCryptoEngine:
    def __init__(self):
        # יצירת מפתח פרטי (המפתח הציבורי נגזר ממנו אוטומטית)
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self.public_key = self.private_key.public_key()

    def get_public_key_pem(self) -> bytes:
        """המרת המפתח הציבורי לפורמט PEM כדי לשלוח ללקוח"""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def decrypt_session_key(self, encrypted_key_bytes: bytes) -> bytes:
        """פענוח מפתח ה-AES בעזרת המפתח הפרטי של הבנק"""
        return self.private_key.decrypt(
            encrypted_key_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

# נייצר מופע יחיד (Singleton) שישמש את כל חלקי השרת כדי לשמור על אותו זוג מפתחות
crypto_engine = BankCryptoEngine()