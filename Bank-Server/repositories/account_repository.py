from sqlalchemy.orm import Session
from db_models import Account

class AccountRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_user_id(self, user_id: int) -> Account | None:
        return self.db.query(Account).filter(Account.user_id == user_id).first()

    def get_by_user_id_for_update(self, user_id: int) -> Account | None:
        # מתודה זו שמה מנעול (Lock) ברמת השורה למניעת פעולות מתנגשות בזמן הפקדה
        return self.db.query(Account).filter(Account.user_id == user_id).with_for_update().first()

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

    def save(self):
        self.db.commit()