from repositories.user_repository import IUserReader, IUserWriter
from repositories.account_repository import IAccountReader, IAccountWriter
from crypto_utils import envelope_crypto_service, hash_password, verify_password
from exceptions import UserAlreadyExistsError, InvalidCredentialsError, AccountNotFoundError

class AuthService:
    def __init__(
        self,
        user_reader: IUserReader,
        user_writer: IUserWriter,
        account_reader: IAccountReader,
        account_writer: IAccountWriter
    ):
        self.user_reader = user_reader
        self.user_writer = user_writer
        self.account_reader = account_reader
        self.account_writer = account_writer

    def register(self, username: str, password: str) -> str:
        if self.user_reader.get_by_username(username):
            raise UserAlreadyExistsError("Username already registered.")

        hashed_pwd = hash_password(password)
        new_user = self.user_writer.create(username, hashed_pwd)

        raw_dek, wrapped_dek_b64 = envelope_crypto_service.generate_and_wrap_dek()
        encrypted_balance_b64 = envelope_crypto_service.encrypt_db_field(raw_dek, "0.00")
        del raw_dek

        new_account = self.account_writer.create(
            account_number=f"ACC-{new_user.id:06d}",
            user_id=new_user.id,
            wrapped_dek=wrapped_dek_b64,
            encrypted_balance=encrypted_balance_b64
        )
        return new_account.account_number

    def login(self, username: str, password: str) -> tuple[int, str, str]:
        user = self.user_reader.get_by_username(username)
        if not user or not verify_password(password, user.password_hash):
            raise InvalidCredentialsError("Invalid username or password.")

        account = self.account_reader.get_by_user_id(user.id)
        if not account:
            raise AccountNotFoundError("Account not found for this user.")

        raw_dek = envelope_crypto_service.unwrap_dek(account.wrapped_dek)
        decrypted_balance = envelope_crypto_service.decrypt_db_field(raw_dek, account.encrypted_balance)
        del raw_dek

        return user.id, account.account_number, decrypted_balance