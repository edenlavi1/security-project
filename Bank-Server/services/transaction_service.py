from abc import ABC, abstractmethod
from repositories.account_repository import IAccountReader, IAccountWriter
import math
from exceptions import (
    AccountNotFoundError,
    InsufficientFundsError,
    SelfTransferError,
    TransferLimitExceededError,
    WithdrawalLimitExceededError,
)
class AbstractTransactionStrategy(ABC):
    @abstractmethod
    def execute(self, user_id: int, account_reader: IAccountReader, account_writer: IAccountWriter) -> str:
        pass


class DepositStrategy(AbstractTransactionStrategy):
    """
    מבצעת הפקדת כסף בכפוף לבדיקת תקינות הסכום ועיגול לשתי ספרות אחרי הנקודה.
    """
    def __init__(self, amount: float):
        self.amount = amount

    def execute(
        self,
        user_id: int,
        account_reader: IAccountReader,
        account_writer: IAccountWriter,
    ) -> str:
        # 1. הגנת עומק למקרה שהאסטרטגיה תיקרא ישירות (למשל בטסט) ללא Pydantic (Fail-Fast)
        if not math.isfinite(self.amount) or self.amount <= 0:
            raise ValueError("Deposit amount must be a positive finite number.")

        rounded_amount = round(self.amount, 2)
        if rounded_amount <= 0:
            raise ValueError("Deposit amount must be at least 0.01.")

        # 2. קבלת יתרה קריאה ונקייה מה-Repository עם נעילת שורה
        current_balance = account_reader.get_balance_for_update(user_id)

        # 3. לוגיקה עסקית טהורה (מתמטיקה) ועיגול למניעת שגיאות דיוק של float
        new_balance = round(current_balance + rounded_amount, 2)

        # 4. שליחת המספר הנקי חזרה ל-Repository שידאג להצפנה
        account_writer.update_balance(user_id, new_balance)

        return str(new_balance)

MAX_WITHDRAWAL_LIMIT: float = 2000.0


class WithdrawStrategy(AbstractTransactionStrategy):
    """
    מבצעת משיכת כסף ללא ריבית, בכפוף לתקרה קבועה וליתרה זמינה.
    """
    def __init__(self, amount: float, max_limit: float = MAX_WITHDRAWAL_LIMIT):
        self.amount = amount
        self.max_limit = max_limit

    def execute(
        self,
        user_id: int,
        account_reader: IAccountReader,
        account_writer: IAccountWriter,
    ) -> str:
        # 1. הגנת עומק למקרה שהאסטרטגיה תיקרא ישירות (למשל בטסט) ללא Pydantic
        if not math.isfinite(self.amount) or self.amount <= 0:
            raise ValueError("Withdrawal amount must be a positive finite number.")

        rounded_amount = round(self.amount, 2)
        if rounded_amount <= 0:
            raise ValueError("Withdrawal amount must be at least 0.01.")

        # 2. בדיקת התקרה הקבועה לפני גישה ל-DB (Fail-Fast)
        if rounded_amount > self.max_limit:
            raise WithdrawalLimitExceededError(
                f"Cannot withdraw {rounded_amount:.2f} ₪. Maximum allowed per withdrawal is {self.max_limit:.2f} ₪."
            )

        # 3. שליפת היתרה עם נעילת שורה (מונע משיכות מקביליות / Race Condition)
        current_balance = account_reader.get_balance_for_update(user_id)

        # 4. מניעת אוברדראפט (אי אפשר למשוך יותר ממה שיש)
        if rounded_amount > current_balance:
            raise InsufficientFundsError(
                f"Insufficient funds. Current balance: {current_balance:.2f} ₪, requested: {rounded_amount:.2f} ₪."
            )

        # 5. חיסור נקי ללא ריבית ועיגול למניעת שגיאות דיוק של float
        new_balance = round(current_balance - rounded_amount, 2)
        account_writer.update_balance(user_id, new_balance)

        return str(new_balance)


MAX_TRANSFER_LIMIT: float = 1500.0

class TransferStrategy(AbstractTransactionStrategy):
    """
    מבצעת העברת כסף בין שני חשבונות ללא ריבית וללא עמלות,
    בכפוף לתקרה קבועה, מניעת העברה עצמית, מניעת Deadlock ואטומיות.
    """
    def __init__(
        self,
        target_account_number: str,
        amount: float,
        max_limit: float = MAX_TRANSFER_LIMIT,
    ):
        self.target_account_number = target_account_number
        self.amount = amount
        self.max_limit = max_limit

    def execute(
        self,
        user_id: int,
        account_reader: IAccountReader,
        account_writer: IAccountWriter,
    ) -> str:
        # 1. הגנת עומק למקרה שהאסטרטגיה תיקרא ישירות ללא Pydantic
        if not math.isfinite(self.amount) or self.amount <= 0:
            raise ValueError("Transfer amount must be a positive finite number.")

        cleaned_target = self.target_account_number.strip()
        if not cleaned_target:
            raise ValueError("Target account number cannot be empty.")

        # 2. בדיקת התקרה הקבועה לפני גישה ל-DB (Fail-Fast)
        if self.amount > self.max_limit:
            raise TransferLimitExceededError(
                f"Cannot transfer {self.amount:.2f} ₪. Maximum allowed per transfer is {self.max_limit:.2f} ₪."
            )

        # 3. איתור הנמען לפי מספר חשבון
        recipient_user_id = account_reader.get_user_id_by_account_number(cleaned_target)
        if recipient_user_id is None:
            raise AccountNotFoundError(f"Recipient account '{cleaned_target}' not found.")

        # 4. מניעת העברה עצמית
        if recipient_user_id == user_id:
            raise SelfTransferError("Cannot transfer funds to your own account.")

        # 5. נעילת שני החשבונות בסדר ממוין קבוע למניעת Deadlock בהעברות צולבות
        first_id, second_id = sorted((user_id, recipient_user_id))
        balances = {
            first_id: account_reader.get_balance_for_update(first_id),
            second_id: account_reader.get_balance_for_update(second_id),
        }

        sender_balance = balances[user_id]
        recipient_balance = balances[recipient_user_id]

        # 6. מניעת אוברדראפט אצל השולח
        if self.amount > sender_balance:
            raise InsufficientFundsError(
                f"Insufficient funds. Current balance: {sender_balance:.2f} ₪, requested: {self.amount:.2f} ₪."
            )

        # 7. חישוב נקי ללא ריבית ועיגול לשתי ספרות אחרי הנקודה
        new_sender_balance = round(sender_balance - self.amount, 2)
        new_recipient_balance = round(recipient_balance + self.amount, 2)

        # 8. שמירה אטומית של שני החשבונות יחד (commit יחיד)
        account_writer.update_balances({
            user_id: new_sender_balance,
            recipient_user_id: new_recipient_balance,
        })

        return str(new_sender_balance)


class TransactionService:
    def __init__(self, account_reader: IAccountReader, account_writer: IAccountWriter):
        self.account_reader = account_reader
        self.account_writer = account_writer

    def execute_transaction(self, user_id: int, strategy: AbstractTransactionStrategy) -> str:
        return strategy.execute(user_id, self.account_reader, self.account_writer)