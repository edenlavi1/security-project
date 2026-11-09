from abc import ABC, abstractmethod
from sqlalchemy.orm import Session
from db_models import User

# --- הממשק האבסטרקטי (החוזה) ---
class IUserReader(ABC):
    @abstractmethod
    def get_by_username(self, username: str):
        pass

class IUserWriter(ABC):
    @abstractmethod
    def create(self, username: str, password_hash: str):
        pass


# --- המימוש הקונקרטי ---
class UserRepository(IUserReader, IUserWriter):
    def __init__(self, db: Session):
        self.db = db

    def get_by_username(self, username: str) -> User | None:
        return self.db.query(User).filter(User.username == username).first()

    def create(self, username: str, password_hash: str) -> User:
        new_user = User(username=username, password_hash=password_hash)
        self.db.add(new_user)
        self.db.commit()
        self.db.refresh(new_user)
        return new_user