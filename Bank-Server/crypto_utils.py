from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from dotenv import load_dotenv
import base64

###################### loading master key ###########################################
# טעינת משתני הסביבה מקובץ ה-.env
load_dotenv()
# שליפת מפתח המאסטר (KEK) והמרתו חזרה לבתים (Bytes)
master_kek_b64 = os.getenv("MASTER_KEK")
if not master_kek_b64:
    raise RuntimeError("CRITICAL ERROR: MASTER_KEK is missing from .env file!")

MASTER_KEK = base64.b64decode(master_kek_b64)
######################################################################################

pwd_hasher = PasswordHasher()




##################################################################################################################
##############################                    Bank Crypto Engine                  ############################
##################################################################################################################
class BankCryptoEngine:
    """מנוע קריפטוגרפי מרכזי המטפל בכל חישובי ה-RSA, ECDHE והצפנת AES-GCM"""

    def __init__(self):
        self._rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._rsa_public_key = self._rsa_private_key.public_key()

    def get_rsa_public_key_pem(self) -> bytes:
        return self._rsa_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def generate_ephemeral_ec_key(self):
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return private_key, public_bytes

    def sign_data(self, data: bytes) -> bytes:
        return self._rsa_private_key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

    def derive_aes_key(self, server_ec_private, client_ec_pub_bytes: bytes) -> bytes:
        client_ec_pub = serialization.load_pem_public_key(client_ec_pub_bytes)
        shared_secret = server_ec_private.exchange(ec.ECDH(), client_ec_pub)
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
        ).derive(shared_secret)

    def encrypt_message(self, aes_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return nonce, ciphertext

    def decrypt_message(self, aes_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
        aesgcm = AESGCM(aes_key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    def generate_and_wrap_dek(self) -> tuple[bytes, str]:
        """מגריל מפתח נתונים (DEK) חדש, ומצפין אותו באמצעות מפתח המאסטר (KEK)"""
        # 1. הגרלת DEK חדש ואקראי לחלוטין
        raw_dek = os.urandom(32)

        # 2. הצפנת ה-DEK באמצעות ה-KEK שלנו
        aesgcm = AESGCM(MASTER_KEK)
        nonce = os.urandom(12)
        encrypted_dek = aesgcm.encrypt(nonce, raw_dek, None)

        # 3. אריזת ה-Nonce יחד עם ה-DEK המוצפן למחרוזת אחת נוחה לשמירה ב-DB
        wrapped_dek_b64 = base64.b64encode(nonce + encrypted_dek).decode('utf-8')

        # מחזיר גם את המפתח הגלוי (לשימוש מיידי) וגם את המעטפת המוצפנת (לשמירה)
        return raw_dek, wrapped_dek_b64

    def unwrap_dek(self, wrapped_dek_b64: str) -> bytes:
        """מפענח את ה-DEK מה-DB בחזרה למפתח גלוי בזיכרון (רק לשבריר שנייה)"""
        decoded_bytes = base64.b64decode(wrapped_dek_b64)

        # מפריד בחזרה את ה-Nonce (12 בתים ראשונים) וה-DEK המוצפן (השאר)
        nonce = decoded_bytes[:12]
        encrypted_dek = decoded_bytes[12:]

        aesgcm = AESGCM(MASTER_KEK)
        raw_dek = aesgcm.decrypt(nonce, encrypted_dek, None)
        return raw_dek

    def encrypt_db_field(self, dek: bytes, plaintext: str) -> str:
        """מצפין שדה נתונים (כמו יתרה) בעזרת ה-DEK של הלקוח"""
        aesgcm = AESGCM(dek)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        return base64.b64encode(nonce + ciphertext).decode('utf-8')

    def decrypt_db_field(self, dek: bytes, encrypted_field_b64: str) -> str:
        """מפענח שדה נתונים (כמו יתרה) בעזרת ה-DEK של הלקוח"""
        decoded_bytes = base64.b64decode(encrypted_field_b64)
        nonce = decoded_bytes[:12]
        ciphertext = decoded_bytes[12:]

        aesgcm = AESGCM(dek)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode('utf-8')








def hash_password(password: str) -> str:
    """מגבב סיסמה באמצעות Argon2id (כולל יצירת Salt אוטומטית)"""
    return pwd_hasher.hash(password)

def verify_password(password: str, hashed_password: str) -> bool:
    """מאמת סיסמה מול גיבוב Argon2id"""
    try:
        return pwd_hasher.verify(hashed_password, password)
    except VerifyMismatchError:
        return False

crypto_engine = BankCryptoEngine()