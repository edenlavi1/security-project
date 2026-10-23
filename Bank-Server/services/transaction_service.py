from sqlalchemy.orm import Session
from fastapi import HTTPException

from repositories.account_repository import AccountRepository
from crypto_utils import envelope_crypto_service


class TransactionService:
    def __init__(self, db: Session):
        # הזרקת תלות: השירות מקבל את מסד הנתונים ויוצר Repository
        self.account_repo = AccountRepository(db)

    def execute_deposit(self, user_id: int, amount: float) -> str:
        # שימוש במתודה הייעודית שכוללת נעילת שורה
        account = self.account_repo.get_by_user_id_for_update(user_id)
        if not account:
            raise HTTPException(status_code=404, detail="Account not found.")

        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        current_balance = float(envelope_crypto_service.decrypt_db_field(raw_dek, account.encrypted_balance))

        new_balance = current_balance + amount
        account.encrypted_balance = envelope_crypto_service.encrypt_db_field(raw_dek, str(new_balance))

        del raw_dek

        # שמירת השינויים דרך ה-Repository
        self.account_repo.save()

        return str(new_balance)