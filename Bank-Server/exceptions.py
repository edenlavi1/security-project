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