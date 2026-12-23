class BankException(Exception):
    """מחלקת אב לכל השגיאות העסקיות במערכת"""
    pass

class AccountNotFoundError(BankException):
    pass

class InsufficientFundsError(BankException):
    pass

class UserAlreadyExistsError(BankException):
    pass

class InvalidCredentialsError(BankException):
    pass

class WithdrawalLimitExceededError(BankException):
    pass

class SelfTransferError(BankException):
    """נזרקת כאשר משתמש מנסה להעביר כסף לחשבון של עצמו."""
    pass

class TransferLimitExceededError(BankException):
    """נזרקת כאשר סכום ההעברה עובר את התקרה הקבועה המותרת."""
    pass