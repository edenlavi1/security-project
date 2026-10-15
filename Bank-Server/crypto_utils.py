from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

pwd_hasher = PasswordHasher()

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