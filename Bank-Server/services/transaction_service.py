from abc import ABC, abstractmethod
from repositories.account_repository import IAccountReader, IAccountWriter


class AbstractTransactionStrategy(ABC):
    @abstractmethod
    def execute(self, user_id: int, account_reader: IAccountReader, account_writer: IAccountWriter) -> str:
        pass


class DepositStrategy(AbstractTransactionStrategy):
    def __init__(self, amount: float):
        self.amount = amount

    def execute(self, user_id: int, account_reader: IAccountReader, account_writer: IAccountWriter) -> str:
        # 1. קבלת יתרה קריאה ונקייה מה-Repository
        current_balance = account_reader.get_balance_for_update(user_id)

        # 2. לוגיקה עסקית טהורה (מתמטיקה)
        new_balance = current_balance + self.amount

        # 3. שליחת המספר הנקי חזרה ל-Repository שידאג להצפנה
        account_writer.update_balance(user_id, new_balance)

        return str(new_balance)


class TransactionService:
    def __init__(self, account_reader: IAccountReader, account_writer: IAccountWriter):
        self.account_reader = account_reader
        self.account_writer = account_writer

    def execute_transaction(self, user_id: int, strategy: AbstractTransactionStrategy) -> str:
        return strategy.execute(user_id, self.account_reader, self.account_writer)