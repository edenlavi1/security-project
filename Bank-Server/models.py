from pydantic import BaseModel, Field, field_validator, StrictInt
import re


# ==========================================
# 1. SECURITY VALIDATION POLICIES (SRP)
# ==========================================
class PasswordPolicy:
    """מחלקה נפרדת האחראית בלעדית על חוקי האבטחה של הסיסמאות"""

    @staticmethod
    def validate_complexity(password: str) -> bool:
        pattern = r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z\d@$!%*#?&]+$"
        return bool(re.match(pattern, password))


# ==========================================
# 2. DATA TRANSFER OBJECTS (MODELS)
# ==========================================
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
    username: str = Field(
        ...,
        min_length=3,
        max_length=30,
        pattern=r"^[a-zA-Z0-9_]+$",
        description="Username must be alphanumeric and up to 30 characters."
    )

    password: str = Field(
        ...,
        min_length=8,
        max_length=64,
        description="Password must contain at least one letter and one number."
    )

    @field_validator('password')
    @classmethod
    def validate_password_complexity(cls, v: str) -> str:
        # המודל רק קורא למדיניות החיצונית - הפרדת אחריות מלאה!
        if not PasswordPolicy.validate_complexity(v):
            raise ValueError("Password must contain at least one letter, one number, and allowed special characters.")
        return v


class DepositPayload(BaseModel):
    amount: float = Field(..., gt=0, description="Amount must be strictly positive")

class WithdrawPayload(BaseModel):
    amount: float = Field(..., gt=0, allow_inf_nan=False)

class TransferPayload(BaseModel):
    target_account_number: str = Field(..., min_length=1)
    amount: float = Field(..., gt=0, allow_inf_nan=False)

    @field_validator("target_account_number")
    @classmethod
    def strip_account_number(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Target account number cannot be empty.")
        return cleaned


class SecureMessageRequest(BaseModel):
    session_id: str
    timestamp: StrictInt
    nonce: str
    ciphertext: str