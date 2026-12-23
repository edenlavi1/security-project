import os
import base64
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from abc import ABC, abstractmethod
import json
import time

def build_aad(
    direction: str,
    session_id: str,
    method: str,
    path: str,
    timestamp: int,
    req_nonce: str | None = None,
) -> bytes:
    """מייצר מידע נוסף מאומת (AAD) קנוני וזהה ללקוח."""
    normalized_path = path.rstrip("/") or "/"
    aad_obj = {
        "direction": direction,
        "session_id": session_id,
        "method": method.upper(),
        "path": normalized_path,
        "timestamp": int(timestamp),
    }
    if req_nonce is not None:
        aad_obj["req_nonce"] = req_nonce
    return json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")



# ==========================================
# 1. PASSWORD SERVICE (Argon2id Hashing)
# ==========================================
class PasswordService:
    """אחראי אך ורק על גיבוב ואימות סיסמאות משתמשים"""

    def __init__(self):
        self._ph = PasswordHasher()

    def hash_password(self, plain_password: str) -> str:
        return self._ph.hash(plain_password)

    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        try:
            self._ph.verify(hashed_password, plain_password)
            return True
        except VerifyMismatchError:
            return False


# ==========================================
# 2. ASYMMETRIC CRYPTO SERVICE (RSA & ECDHE)
# ==========================================
class AsymmetricCryptoService:
    """אחראי על חתימות דיגיטליות, מפתחות RSA והחלפת מפתחות ECDHE"""

    def __init__(self):
        self._server_rsa_private = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self._server_rsa_public = self._server_rsa_private.public_key()

    def get_rsa_public_key_pem(self) -> bytes:
        return self._server_rsa_public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign_data(self, data: bytes) -> bytes:
        return self._server_rsa_private.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

    def generate_ephemeral_ec_key(self):
        ec_private = ec.generate_private_key(ec.SECP256R1())
        ec_public_bytes = ec_private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return ec_private, ec_public_bytes

    def derive_aes_key(self, server_ec_private: ec.EllipticCurvePrivateKey, client_ec_pub_bytes: bytes) -> bytes:
        client_ec_public = serialization.load_pem_public_key(client_ec_pub_bytes)
        shared_secret = server_ec_private.exchange(ec.ECDH(), client_ec_public)

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'bank_secure_handshake',
        ).derive(shared_secret)


# ==========================================
# 3. SYMMETRIC CIPHER SERVICE (AES-GCM for Transport)
# ==========================================
# ------------------------------------------
# a. INTERFACE (DIP)
# ------------------------------------------
class AbstractSymmetricCipher(ABC):
    @abstractmethod
    def encrypt_message(
        self,
        key: bytes,
        plaintext: bytes,
        associated_data: bytes | None = None,  # שונה: נוסף פרמטר אופציונלי
    ) -> tuple[bytes, bytes]:
        pass

    @abstractmethod
    def decrypt_message(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        associated_data: bytes | None = None,  # שונה: נוסף פרמטר אופציונלי
    ) -> bytes:
        pass

# ------------------------------------------
# b. CONCRETE IMPLEMENTATION
# ------------------------------------------
class SymmetricCipherService(AbstractSymmetricCipher):
    """אחראי על הצפנה ופענוח של הודעות בתקשורת הלקוח-שרת"""

    def encrypt_message(
        self,
        key: bytes,
        plaintext: bytes,
        associated_data: bytes | None = None,  # שונה
    ) -> tuple[bytes, bytes]:
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=associated_data)  # שונה
        return nonce, ciphertext

    def decrypt_message(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        associated_data: bytes | None = None,  # שונה
    ) -> bytes:
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, associated_data=associated_data)  # שונה

# ==========================================
# 4. ENVELOPE ENCRYPTION SERVICE (DEK & KEK for DB)
# ==========================================
# טעינת המשתנים מ-.env
load_dotenv()

class EnvelopeEncryptionService:
    """אחראי על הצפנת מעטפה (Envelope Encryption) של שדות רגישים במסד הנתונים"""

    def __init__(self):
        # טעינת מפתח ה-KEK הראשי בפורמט Hex מתוך ה-env
        kek_hex = os.getenv("MASTER_KEK")
        if not kek_hex:
            raise ValueError(
                "[X] Critical Security Error: MASTER_KEK is missing from .env file!"
            )

        self._kek = bytes.fromhex(kek_hex)
        if len(self._kek) != 32:  # 32 בתים = 256 ביט
            raise ValueError(
                "[X] Invalid Key Length: MASTER_KEK must be 32 bytes (64 hex characters)."
            )

    def generate_and_wrap_dek(self) -> tuple[bytes, str]:
        raw_dek = AESGCM.generate_key(bit_length=256)
        aesgcm_kek = AESGCM(self._kek)
        nonce = os.urandom(12)
        wrapped_dek = aesgcm_kek.encrypt(nonce, raw_dek, None)
        wrapped_dek_b64 = base64.b64encode(nonce + wrapped_dek).decode("utf-8")
        return raw_dek, wrapped_dek_b64

    def unwrap_dek(self, wrapped_dek_b64: str) -> bytes:
        raw_data = base64.b64decode(wrapped_dek_b64)
        nonce, ciphertext = raw_data[:12], raw_data[12:]
        aesgcm_kek = AESGCM(self._kek)
        return aesgcm_kek.decrypt(nonce, ciphertext, None)

    @staticmethod
    def encrypt_db_field(dek: bytes, plaintext: str) -> str:
        aesgcm_dek = AESGCM(dek)
        nonce = os.urandom(12)
        ciphertext = aesgcm_dek.encrypt(nonce, plaintext.encode("utf-8"), None)
        return base64.b64encode(nonce + ciphertext).decode("utf-8")

    @staticmethod
    def decrypt_db_field(dek: bytes, ciphertext_b64: str) -> str:
        raw_data = base64.b64decode(ciphertext_b64)
        nonce, ciphertext = raw_data[:12], raw_data[12:]
        aesgcm_dek = AESGCM(dek)
        decrypted_bytes = aesgcm_dek.decrypt(nonce, ciphertext, None)
        return decrypted_bytes.decode("utf-8")

# ==========================================
# SINGLETON INSTANCES FOR EASY INJECTION
# ==========================================
password_service = PasswordService()
asymmetric_crypto_service = AsymmetricCryptoService()
symmetric_cipher_service = SymmetricCipherService()
envelope_crypto_service = EnvelopeEncryptionService()

# תאימות לאחור (Backwards Compatibility) כדי למנוע שבירת קוד קיים
hash_password = password_service.hash_password
verify_password = password_service.verify_password



#################

def build_encrypted_response(
    response_data: dict,
    auth_context: dict,
    cipher: AbstractSymmetricCipher,
) -> dict:
    res_ts = int(time.time())
    res_aad = build_aad(
        direction="res",
        session_id=auth_context["session_id"],
        method=auth_context["request_method"],
        path=auth_context["request_path"],
        timestamp=res_ts,
        req_nonce=auth_context["request_nonce"],
    )
    response_json = json.dumps(response_data).encode("utf-8")
    res_nonce, res_ciphertext = cipher.encrypt_message(
        auth_context["aes_session_key"],
        response_json,
        associated_data=res_aad,
    )
    return {
        "status": "success",
        "timestamp": res_ts,
        "nonce": base64.b64encode(res_nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(res_ciphertext).decode("utf-8"),
    }
