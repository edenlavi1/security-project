import os
import time
import base64
import json
from abc import ABC, abstractmethod
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from security.session_context import ClientSessionContext


# ==========================================
# 1. INTERFACE (DIP)
# ==========================================
class ICryptoEngine(ABC):
    """ממשק אבסטרקטי למנוע הצפנה ופענוח של פיילודים"""

    @abstractmethod
    def encrypt_payload(self, payload_data: dict) -> dict:
        pass

    @abstractmethod
    def decrypt_response(self, response_envelope: dict) -> dict:
        pass


# ==========================================
# 2. CONCRETE IMPLEMENTATION
# ==========================================
class ClientCryptoEngine(ICryptoEngine):
    """
    SRP & OCP: אחראי רק על הצפנה ופענוח.
    מקבל פיילוד עסקי והופך אותו למעטפת SecureMessageRequest, ולהפך.
    """

    def __init__(self, session_context: ClientSessionContext):
        self.session = session_context

    def encrypt_payload(self, payload_data: dict) -> dict:
        if not self.session.is_authenticated:
            raise Exception("No active session. Perform handshake first.")

        json_data = json.dumps(payload_data).encode('utf-8')

        aesgcm = AESGCM(self.session.aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, json_data, associated_data=None)

        return {
            "session_id": self.session.session_id,
            "timestamp": time.time(),
            "nonce": base64.b64encode(nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
        }

    def decrypt_response(self, response_envelope: dict) -> dict:
        if not self.session.is_authenticated:
            raise Exception("No active session to decrypt response.")

        aesgcm = AESGCM(self.session.aes_key)

        res_nonce = base64.b64decode(response_envelope["nonce"])
        res_ciphertext = base64.b64decode(response_envelope["ciphertext"])

        decrypted_bytes = aesgcm.decrypt(res_nonce, res_ciphertext, associated_data=None)
        return json.loads(decrypted_bytes.decode('utf-8'))