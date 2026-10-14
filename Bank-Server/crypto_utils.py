
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

class BankCryptoEngine:
    """מנוע קריפטוגרפי המרכז את כל פעולות ה-RSA וה-ECDHE של הבנק"""

    def __init__(self):
        self._rsa_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self._rsa_public_key = self._rsa_private_key.public_key()

    def get_rsa_public_key_pem(self) -> bytes:
        """מחזיר את המפתח הציבורי הקבוע של הבנק בפורמט PEM"""
        return self._rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def generate_ephemeral_ec_key(self):
        """מייצר זוג מפתחות אליפטיים זמניים (Ephemeral) עבור סשן תקשורת"""
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()

        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return private_key, public_bytes

    def sign_data(self, data: bytes) -> bytes:
        """חתימה דיגיטלית על נתונים באמצעות מפתח ה-RSA הפרטי"""
        return self._rsa_private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    def encrypt_message(self, aes_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        """מצפין הודעה ב-AES-GCM ומחזיר את ה-Nonce ואת הטקסט המוצפן"""
        aesgcm = AESGCM(aes_key)
        # מייצר Nonce באורך 12 בתים (המומלץ ביותר ל-AES-GCM)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return nonce, ciphertext

    def decrypt_message(self, aes_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        """מפענח הודעה מוצפנת ב-AES-GCM ובודק שלמות (Tag). אם שונו נתונים - ייזרק исключение (Exception)"""
        aesgcm = AESGCM(aes_key)
        return aesgcm.decrypt(nonce, ciphertext, None)


# Singleton instance
crypto_engine = BankCryptoEngine()