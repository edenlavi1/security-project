import time
from abc import ABC, abstractmethod
from fastapi import HTTPException
import fakeredis
import redis


# ==========================================
# 1. INTERFACE (Dependency Inversion)
# ==========================================
class AbstractSessionStore(ABC):
    """ממשק אחיד לכל סוגי אחסון הסשנים עם שמות מובנים"""

    @abstractmethod
    def fetch_value(self, key: str) -> bytes | None:
        pass

    @abstractmethod
    def save_with_expiration(self, key: str, value: bytes | str, time_seconds: int) -> None:
        pass

    @abstractmethod
    def remove_record(self, key: str) -> None:
        pass

    @abstractmethod
    def renew_timer(self, key: str, time_seconds: int) -> None:
        pass

    @abstractmethod
    def save_if_not_exists(self, key: str, value: bytes | str) -> bool:
        pass

    @abstractmethod
    def increment_counter(self, key: str) -> int:
        pass

class ISessionManager(ABC):

    # --- Handshake & AES Session ---
    @abstractmethod
    def add_pending(self, handshake_id: str, ec_private_key_pem: bytes) -> None:
        pass

    @abstractmethod
    def pop_pending(self, handshake_id: str) -> bytes:
        pass

    @abstractmethod
    def create_session(self, session_id: str, aes_key: bytes) -> None:
        pass

    @abstractmethod
    def get_aes_key(self, session_id: str) -> bytes:
        pass

    # --- User Auth Session ---
    @abstractmethod
    def get_auth_user_id(self, session_id: str) -> bytes | None:
        pass

    @abstractmethod
    def get_old_session_for_user(self, user_id: int) -> bytes | None:
        pass

    @abstractmethod
    def terminate_auth_session(self, session_id: str) -> None:
        pass

    @abstractmethod
    def set_user_authenticated(self, session_id: str, user_id: int, expiry: int = 1800) -> None:
        pass

    @abstractmethod
    def update_user_active_session(self, user_id: int, session_id: str, expiry: int = 1800) -> None:
        pass

    # --- Security Checks ---
    @abstractmethod
    def validate_timestamp_and_nonce(self, session_id: str, timestamp: float, nonce_b64: str) -> None:
        pass

    @abstractmethod
    def check_rate_limit(self, identifier: str, max_attempts: int = 5, window_seconds: int = 300) -> None:
        pass
# ==========================================
# 2. CONCRETE IMPLEMENTATION (Redis)
# ==========================================
class RedisSessionStore(AbstractSessionStore):
    """מימוש הממשק עבור רדיס (מגשר בין השמות הברורים לפקודות הרדיס)"""

    def __init__(self, use_fake=True):
        if use_fake:
            self.client = fakeredis.FakeRedis(decode_responses=False)
        else:
            self.client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=False)

    def fetch_value(self, key: str) -> bytes | None:
        return self.client.get(key)

    def save_with_expiration(self, key: str, value: bytes | str, time_seconds: int) -> None:
        self.client.setex(key, time_seconds, value)

    def remove_record(self, key: str) -> None:
        self.client.delete(key)

    def renew_timer(self, key: str, time_seconds: int) -> None:
        self.client.expire(key, time_seconds)

    def save_if_not_exists(self, key: str, value: bytes | str) -> bool:
        return self.client.setnx(key, value)

    def increment_counter(self, key: str) -> int:
        return self.client.incr(key)


# ==========================================
# 3. BUSINESS LOGIC (Session Manager)
# ==========================================
class SessionManager(ISessionManager):
    """מנהל את הלוגיקה העסקית תוך שימוש בשמות המובנים של הממשק"""

    def __init__(self, store: AbstractSessionStore, max_time_drift=30.0):
        self.store = store
        self.max_time_drift = max_time_drift

    # --- Handshake & AES Session ---
    def add_pending(self, handshake_id: str, ec_private_key_pem: bytes) -> None:
        # שומר את לחיצת היד הממתינה ל-2 דקות (120 שניות) בלבד
        self.store.save_with_expiration(f"handshake:{handshake_id}", ec_private_key_pem, 120)

    def pop_pending(self, handshake_id: str) -> bytes:
        key = f"handshake:{handshake_id}"
        data = self.store.fetch_value(key)
        if not data:
            raise HTTPException(status_code=400, detail="Invalid or expired handshake_id")
        self.store.remove_record(key)
        return data

    def create_session(self, session_id: str, aes_key: bytes) -> None:
        # הסשן מאובטח ונשמר ל-15 דקות (900 שניות) של חוסר פעילות
        self.store.save_with_expiration(f"session:{session_id}", aes_key, 900)

    def get_aes_key(self, session_id: str) -> bytes:
        key = f"session:{session_id}"
        aes_key = self.store.fetch_value(key)
        if not aes_key:
            raise HTTPException(status_code=401, detail="Invalid or expired session ID")

        # חידוש אוטומטי של תוקף הסשן (Keep-Alive) בעקבות פעילות הלקוח
        self.store.renew_timer(key, 900)
        return aes_key

    # --- User Auth Session ---
    def get_auth_user_id(self, session_id: str) -> bytes | None:
        return self.store.fetch_value(f"auth:{session_id}")

    def get_old_session_for_user(self, user_id: int) -> bytes | None:
        return self.store.fetch_value(f"active_user:{user_id}")

    def terminate_auth_session(self, session_id: str) -> None:
       self.store.remove_record(f"auth:{session_id}")

    def set_user_authenticated(self, session_id: str, user_id: int, expiry: int = 1800) -> None:
        self.store.save_with_expiration(f"auth:{session_id}", str(user_id), expiry)
        self.store.save_with_expiration(f"active_user:{user_id}", session_id, expiry)

    def update_user_active_session(self, user_id: int, session_id: str, expiry: int = 1800) -> None:
        """מעדכן את מיפוי הסשן הפעיל של המשתמש"""
        self.store.save_with_expiration(f"active_user:{user_id}", session_id, expiry)

    # --- Security Checks ---
    def validate_timestamp_and_nonce(self, session_id: str, timestamp: float, nonce_b64: str) -> None:
        if abs(time.time() - timestamp) > self.max_time_drift:
            raise HTTPException(status_code=403, detail="Request expired or invalid timestamp.")

        nonce_key = f"nonce:{session_id}:{nonce_b64}"

        # שימוש פשוט וברור: נשמור רק אם זה לא קיים
        is_new = self.store.save_if_not_exists(nonce_key, b"used")

        if not is_new:
            raise HTTPException(status_code=403, detail="Replay attack detected: Nonce reused!")

        self.store.renew_timer(nonce_key, int(self.max_time_drift * 2))

    def check_rate_limit(self, identifier: str, max_attempts: int = 5, window_seconds: int = 300) -> None:
        key = f"rate_limit:{identifier}"
        attempts = self.store.increment_counter(key)

        if attempts == 1:
            self.store.renew_timer(key, window_seconds)

        if attempts > max_attempts:
            raise HTTPException(status_code=429, detail="Too many requests. Please try again in a few minutes.")

# הפעלת התלויות
redis_store = RedisSessionStore(use_fake=True)
session_manager = SessionManager(store=redis_store)