from abc import ABC, abstractmethod
from sqlalchemy.orm import Session
from fastapi import HTTPException
from db_models import Account
from crypto_utils import envelope_crypto_service  # <-- ייבוא ההצפנה עבר לכאן!
from exceptions import AccountNotFoundError

# --- הממשק האבסטרקטי לקריאה ---
class IAccountReader(ABC):
    @abstractmethod
    def get_by_user_id(self, user_id: int):
        pass

    @abstractmethod
    def get_balance_for_update(self, user_id: int) -> float:
        pass


# --- הממשק האבסטרקטי לכתיבה ---
class IAccountWriter(ABC):
    @abstractmethod
    def create(self, account_number: str, user_id: int, wrapped_dek: str, encrypted_balance: str):
        pass

    @abstractmethod
    def update_balance(self, user_id: int, new_balance: float) -> None:
        pass

    @abstractmethod
    def save(self):
        pass


# --- המחלקה הקונקרטית ---
class AccountRepository(IAccountReader, IAccountWriter):
    def __init__(self, db: Session):
        self.db = db

    def get_by_user_id(self, user_id: int) -> Account | None:
        return self.db.query(Account).filter(Account.user_id == user_id).first()

    def get_balance_for_update(self, user_id: int) -> float:
        account = self.db.query(Account).filter(Account.user_id == user_id).with_for_update().first()
        if not account:
            raise AccountNotFoundError("Account not found for the given user.")

        # ה-Repository מפענח את המעטפת בעצמו!
        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        decrypted_balance = float(envelope_crypto_service.decrypt_db_field(raw_dek, account.encrypted_balance))
        del raw_dek

        return decrypted_balance

    def update_balance(self, user_id: int, new_balance: float) -> None:
        account = self.db.query(Account).filter(Account.user_id == user_id).first()
        if not account:
            raise AccountNotFoundError("Account not found for the given user.")

        # ה-Repository מקבל מספר נקי, מצפין אותו ושומר
        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        account.encrypted_balance = envelope_crypto_service.encrypt_db_field(raw_dek, str(new_balance))
        del raw_dek

        self.db.commit()

    def create(self, account_number: str, user_id: int, wrapped_dek: str, encrypted_balance: str) -> Account:
        new_account = Account(
            account_number=account_number,
            user_id=user_id,
            wrapped_dek=wrapped_dek,
            encrypted_balance=encrypted_balance
        )
        self.db.add(new_account)
        self.db.commit()
        self.db.refresh(new_account)
        return new_account

    def save(self) -> None:
        self.db.commit()