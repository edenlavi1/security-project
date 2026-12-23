from abc import ABC, abstractmethod
from sqlalchemy.orm import Session
from db_models import Account
from crypto_utils import envelope_crypto_service
from exceptions import AccountNotFoundError


# --- הממשק האבסטרקטי לקריאה ---
class IAccountReader(ABC):
    @abstractmethod
    def get_by_user_id(self, user_id: int):
        pass

    @abstractmethod
    def get_balance_for_update(self, user_id: int) -> float:
        pass

    @abstractmethod
    def get_user_id_by_account_number(self, account_number: str) -> int | None:
        """מחזירה user_id לפי מספר חשבון, או None אם החשבון לא קיים."""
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
    def update_balances(self, updates: dict[int, float]) -> None:
        """מעדכנת יתרות למספר חשבונות בטרנזקציה אטומית אחת (commit יחיד)."""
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

    def get_user_id_by_account_number(self, account_number: str) -> int | None:
        account = (
            self.db.query(Account)
            .filter(Account.account_number == account_number)
            .first()
        )
        return account.user_id if account else None

    def get_balance_for_update(self, user_id: int) -> float:
        account = (
            self.db.query(Account)
            .filter(Account.user_id == user_id)
            .with_for_update()
            .first()
        )
        if not account:
            raise AccountNotFoundError("Account not found for the given user.")

        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        try:
            decrypted_balance = float(
                envelope_crypto_service.decrypt_db_field(raw_dek, account.encrypted_balance)
            )
        finally:
            del raw_dek

        return decrypted_balance

    def _apply_balance_update(self, user_id: int, new_balance: float) -> None:
        account = self.db.query(Account).filter(Account.user_id == user_id).first()
        if not account:
            raise AccountNotFoundError("Account not found for the given user.")

        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        try:
            account.encrypted_balance = envelope_crypto_service.encrypt_db_field(
                raw_dek, str(new_balance)
            )
        finally:
            del raw_dek

    def update_balance(self, user_id: int, new_balance: float) -> None:
        try:
            self._apply_balance_update(user_id, new_balance)
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def update_balances(self, updates: dict[int, float]) -> None:
        try:
            for user_id, new_balance in updates.items():
                self._apply_balance_update(user_id, new_balance)
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def create(self, account_number: str, user_id: int, wrapped_dek: str, encrypted_balance: str) -> Account:
        new_account = Account(
            account_number=account_number,
            user_id=user_id,
            wrapped_dek=wrapped_dek,
            encrypted_balance=encrypted_balance,
        )
        self.db.add(new_account)
        self.db.commit()
        self.db.refresh(new_account)
        return new_account

    def save(self) -> None:
        self.db.commit()