class ClientSessionContext:
    """
    SRP: מחזיק את מצב הסשן הנוכחי של הלקוח.
    מנותק לחלוטין מלוגיקת הצפנה או רשת.
    """
    def __init__(self):
        self.session_id: str | None = None
        self.aes_key: bytes | None = None

    def set_session(self, session_id: str, aes_key: bytes) -> None:
        self.session_id = session_id
        self.aes_key = aes_key

    def clear(self) -> None:
        self.session_id = None
        self.aes_key = None

    @property
    def is_authenticated(self) -> bool:
        return self.session_id is not None and self.aes_key is not None