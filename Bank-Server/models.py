from pydantic import BaseModel, Field, field_validator
import re

class ClientExchangeRequest(BaseModel):
    handshake_id: str
    client_rsa_public_key_pem: str
    client_ec_public_key_pem: str
    signature: str

class SecureMessageRequest(BaseModel):
    session_id: str
    timestamp: float
    nonce: str
    ciphertext: str


class AuthPayload(BaseModel):
    # שם משתמש: ללא שינוי, ה-Regex פה פשוט ונתמך
    username: str = Field(
        ...,
        min_length=3,
        max_length=30,
        pattern=r"^[a-zA-Z0-9_]+$",
        description="Username must be alphanumeric and up to 30 characters."
    )

    # סיסמה: אורך בלבד. את בדיקת המורכבות נעשה בפונקציה
    password: str = Field(
        ...,
        min_length=8,
        max_length=64,
        description="Password must contain at least one letter and one number."
    )

    @field_validator('password')
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        # בדיקת חוקיות הסיסמה באמצעות המנוע המובנה של פייתון שכן תומך ב-Look-ahead
        if not re.match(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z\d@$!%*#?&]+$", v):
            raise ValueError("Password must contain at least one letter, one number, and allowed special characters.")
        return v