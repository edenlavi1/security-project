import os
import time
import base64
import json
from abc import ABC, abstractmethod
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from security.session_context import ClientSessionContext

def build_aad(
    direction: str,
    session_id: str,
    method: str,
    path: str,
    timestamp: int,
    req_nonce: str | None = None,
) -> bytes:
    """מייצר מידע נוסף מאומת (AAD) קנוני וזהה בלקוח ובשרת."""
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

MAX_CLOCK_SKEW_SECONDS = 30

# ==========================================
# 1. INTERFACE (DIP)
# ==========================================
class ICryptoEngine(ABC):
    """ממשק אבסטרקטי למנוע הצפנה ופענוח של פיילודים"""

    @abstractmethod
    def encrypt_payload(
            self, payload_data: dict, method: str = "POST", endpoint: str = "/"
    ) -> dict:
        pass

    @abstractmethod
    def decrypt_response(
            self,
            response_envelope: dict,
            method: str = "POST",
            endpoint: str = "/",
            expected_req_nonce: str | None = None,
    ) -> dict:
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

    def encrypt_payload(
            self, payload_data: dict, method: str = "POST", endpoint: str = "/"
    ) -> dict:
        if not self.session.is_authenticated:
            raise Exception("No active session. Perform handshake first.")

        timestamp = int(time.time())  # שונה: מספר שלם (שניות)
        json_data = json.dumps(payload_data).encode("utf-8")

        aesgcm = AESGCM(self.session.aes_key)
        nonce = os.urandom(12)
        # חדש: בניית AAD וחיבורו להצפנה
        aad = build_aad(
            direction="req",
            session_id=self.session.session_id,
            method=method,
            path=endpoint,
            timestamp=timestamp,
        )
        ciphertext = aesgcm.encrypt(nonce, json_data, associated_data=aad)

        return {
            "session_id": self.session.session_id,
            "timestamp": timestamp,
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }

    def decrypt_response(
        self,
        response_envelope: dict,
        method: str = "POST",
        endpoint: str = "/",
        expected_req_nonce: str | None = None,
    ) -> dict:
        if not self.session.is_authenticated:
            raise Exception("No active session to decrypt response.")

        # חדש: בדיקת פורמט וטריות של חותמת הזמן מהשרת
        res_ts = response_envelope.get("timestamp")
        if isinstance(res_ts, bool) or not isinstance(res_ts, int):
            raise Exception("Invalid response timestamp format.")
        if abs(int(time.time()) - res_ts) > MAX_CLOCK_SKEW_SECONDS:
            raise Exception("Expired or future-dated server response.")

        # מעודכן: validate=True ובדיקת אורך תקני של nonce ל-AES-GCM
        res_nonce = base64.b64decode(response_envelope["nonce"], validate=True)
        if len(res_nonce) != 12:
            raise Exception("Invalid response nonce length.")
        res_ciphertext = base64.b64decode(response_envelope["ciphertext"], validate=True)

        # חדש: בניית AAD של התגובה לאימות מול AES-GCM
        aad = build_aad(
            direction="res",
            session_id=self.session.session_id,
            method=method,
            path=endpoint,
            timestamp=res_ts,
            req_nonce=expected_req_nonce,
        )

        aesgcm = AESGCM(self.session.aes_key)
        decrypted_bytes = aesgcm.decrypt(res_nonce, res_ciphertext, associated_data=aad)
        return json.loads(decrypted_bytes.decode("utf-8"))