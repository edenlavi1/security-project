import time
from fastapi import HTTPException

class SessionManager:
    """מנהל את הסשנים הפעילים בזיכרון ומבצע בקרת תקינות (Anti-Replay)"""
    def __init__(self, max_time_drift: float = 30.0):
        self._active_sessions: dict[str, bytes] = {}
        self._pending_handshakes: dict[str, any] = {}
        self.max_time_drift = max_time_drift

    def add_pending(self, handshake_id: str, ec_private_key) -> None:
        self._pending_handshakes[handshake_id] = ec_private_key

    def pop_pending(self, handshake_id: str):
        if handshake_id not in self._pending_handshakes:
            raise HTTPException(status_code=400, detail="Invalid or expired handshake_id")
        return self._pending_handshakes.pop(handshake_id)

    def create_session(self, session_id: str, aes_key: bytes) -> None:
        self._active_sessions[session_id] = aes_key

    def get_aes_key(self, session_id: str) -> bytes:
        if session_id not in self._active_sessions:
            raise HTTPException(status_code=401, detail="Invalid or expired session ID")
        return self._active_sessions[session_id]

    def validate_timestamp(self, timestamp: float) -> None:
        """מוודא שהבקשה עומדת בחלון הזמן המותר למניעת Replay Attack"""
        if abs(time.time() - timestamp) > self.max_time_drift:
            raise HTTPException(status_code=403, detail="Request expired or invalid timestamp (Potential Replay Attack).")

session_manager = SessionManager()