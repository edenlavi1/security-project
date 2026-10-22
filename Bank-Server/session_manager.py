import time
import redis
from fastapi import HTTPException
import fakeredis


class RedisSessionManager:
    """מנהל את הסשנים הפעילים מול שרת Redis אמיתי עם מנגנון TTL להשמדה עצמית"""

    def __init__(self, redis_host='localhost', redis_port=6379, max_time_drift=30.0):
        # מתחבר לשרת הרדיס. (ב-POC אפשר להחליף ל-fakeredis.FakeRedis() אם אין שרת מותקן)
        # שרת דמה שרץ בזיכרון (אין צורך ב-Docker)
        #self.redis_client = redis.Redis(host=redis_host, port=redis_port, db=0, decode_responses=False)
        self.redis_client = fakeredis.FakeRedis(decode_responses=False)
        self.max_time_drift = max_time_drift

    def add_pending(self, handshake_id: str, ec_private_key_pem: bytes) -> None:
        # שומר את לחיצת היד הממתינה ל-2 דקות (120 שניות) בלבד
        self.redis_client.setex(f"handshake:{handshake_id}", 120, ec_private_key_pem)

    def pop_pending(self, handshake_id: str) -> bytes:
        key = f"handshake:{handshake_id}"
        data = self.redis_client.get(key)
        if not data:
            raise HTTPException(status_code=400, detail="Invalid or expired handshake_id")

        self.redis_client.delete(key)  # מוחק את הרשומה ברגע ששלפנו אותה (Pop)
        return data

    def create_session(self, session_id: str, aes_key: bytes) -> None:
        # הסשן מאובטח ונשמר ל-15 דקות (900 שניות) של חוסר פעילות
        self.redis_client.setex(f"session:{session_id}", 900, aes_key)

    def get_aes_key(self, session_id: str) -> bytes:
        key = f"session:{session_id}"
        aes_key = self.redis_client.get(key)
        if not aes_key:
            raise HTTPException(status_code=401, detail="Invalid or expired session ID")

        # חידוש אוטומטי של תוקף הסשן (Keep-Alive) בעקבות פעילות הלקוח
        self.redis_client.expire(key, 900)
        return aes_key

    def validate_timestamp_and_nonce(self, session_id: str, timestamp: float, nonce_b64: str) -> None:
        """משלב את בדיקת הזמן ושומר את ה-Nonce ברדיס למניעה הרמטית של Replay"""
        # 1. בדיקת חותמת זמן
        if abs(time.time() - timestamp) > self.max_time_drift:
            raise HTTPException(status_code=403, detail="Request expired or invalid timestamp.")

        # 2. מניעת כפילויות בחלון הזמן הקצר באמצעות Redis
        nonce_key = f"nonce:{session_id}:{nonce_b64}"
        # הפקודה setnx (Set if Not eXists) מחזירה True רק אם המפתח לא היה קיים לפני כן
        is_new = self.redis_client.setnx(nonce_key, b"used")

        if not is_new:
            raise HTTPException(status_code=403, detail="Replay attack detected: Nonce reused!")

        # ה-Nonce יימחק מה-Redis אוטומטית מיד כשיסתיים חלון הזמן המקסימלי (כ-60 שניות)
        self.redis_client.expire(nonce_key, int(self.max_time_drift * 2))

    def check_rate_limit(self, identifier: str, max_attempts: int = 5, window_seconds: int = 300) -> None:
        """
        חוסם בקשות מעבר למכסה המותרת בחלון הזמן.
        מגן על השרת מפני התקפות כוח גס (Brute Force) והצפת בקשות.
        """
        key = f"rate_limit:{identifier}"

        # INCR מעלה את הערך ב-1 (ויוצר אותו עם הערך 1 אם הוא לא קיים)
        attempts = self.redis_client.incr(key)

        if attempts == 1:
            # אם זה הניסיון הראשון, נגדיר טיימר להשמדה עצמית (למשל, 5 דקות)
            self.redis_client.expire(key, window_seconds)

        if attempts > max_attempts:
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Please try again in a few minutes."
            )

session_manager = RedisSessionManager()