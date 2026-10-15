from sqlalchemy import Column, Integer, String, Float, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from datetime import datetime
from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)  # כאן נשמור את תוצר ה-Argon2id

    # קשר (Relationship) טבלאי: למשתמש יכולים להיות כמה חשבונות
    accounts = relationship("Account", back_populates="owner")


class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True, index=True)
    account_number = Column(String, unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"))

    # נתונים שאותם נצפין בהמשך באמצעות מפתח אפליקטיבי (Application-Level Encryption)
    encrypted_balance = Column(String, nullable=False)

    owner = relationship("User", back_populates="accounts")
    transactions = relationship("Transaction", back_populates="account")


class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("accounts.id"))
    timestamp = Column(DateTime, default=datetime.utcnow)

    # גם פרטי העסקה הרגישים יישמרו כמוצפנים במנוחה
    encrypted_amount = Column(String, nullable=False)
    encrypted_description = Column(String, nullable=False)

    account = relationship("Account", back_populates="transactions")