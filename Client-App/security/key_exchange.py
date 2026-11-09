import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KeyExchangeEngine:
    """
    SRP: אחראי אך ורק על הלוגיקה המתמטית הקריפטוגרפית של החלפת המפתחות (mTLS).
    """

    def verify_bank_signature(self, bank_pub_pem: bytes, signature_b64: str, data: bytes) -> bool:
        """מאמת את החתימה של הבנק על גבי המפתח הציבורי האליפטי שהוא שלח"""
        bank_pub_key = serialization.load_pem_public_key(bank_pub_pem)
        try:
            bank_pub_key.verify(
                base64.b64decode(signature_b64),
                data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

    def generate_session_keys(self, server_ec_pub_bytes: bytes) -> tuple[bytes, bytes]:
        """
        מייצר מפתח אליפטי זמני, גוזר סוד משותף ומחזיר:
        1. מפתח AES לסשן (32 בתים)
        2. את המפתח הציבורי האליפטי של הלקוח בפורמט PEM (כדי לשלוח לשרת)
        """
        client_ec_private = ec.generate_private_key(ec.SECP256R1())
        client_ec_pub_bytes = client_ec_private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        shared_secret = client_ec_private.exchange(
            ec.ECDH(),
            serialization.load_pem_public_key(server_ec_pub_bytes)
        )

        aes_session_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b'bank_secure_handshake'
        ).derive(shared_secret)

        return aes_session_key, client_ec_pub_bytes