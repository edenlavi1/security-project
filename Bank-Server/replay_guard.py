import threading
import time
from abc import ABC, abstractmethod

MAX_CLOCK_SKEW_SECONDS = 30


class INonceReplayGuard(ABC):
    @abstractmethod
    def is_replayed(self, session_id: str, nonce: bytes) -> bool:
        pass

    @abstractmethod
    def register_nonce(self, session_id: str, nonce: bytes, timestamp: int) -> bool:
        pass


class InMemoryNonceReplayGuard(INonceReplayGuard):
    """
    שומר nonces מאומתים בזיכרון עד לסיום חלון התוקף של ה-timestamp שלהם.
    """
    def __init__(self, max_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS):
        self.max_skew_seconds = max_skew_seconds
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, bytes], int] = {}

    def _prune(self, now: int) -> None:
        expired = [key for key, exp in self._seen.items() if exp < now]
        for key in expired:
            del self._seen[key]

    def is_replayed(self, session_id: str, nonce: bytes) -> bool:
        now = int(time.time())
        with self._lock:
            self._prune(now)
            return (session_id, nonce) in self._seen

    def register_nonce(self, session_id: str, nonce: bytes, timestamp: int) -> bool:
        """מחזיר True אם ה-nonce חדש ונרשם בהצלחה, או False אם זוהה Replay."""
        now = int(time.time())
        expires_at = int(timestamp) + self.max_skew_seconds + 5
        key = (session_id, nonce)
        with self._lock:
            self._prune(now)
            if key in self._seen:
                return False
            self._seen[key] = expires_at
            return True


replay_guard = InMemoryNonceReplayGuard()