from database import SessionLocal
from db_models import User, Account

db = SessionLocal()

print("\n--- Users Table ---")
users = db.query(User).all()
for u in users:
    print(f"ID: {u.id} | Username: {u.username} | Password Hash: {u.password_hash}")

print("\n--- Accounts Table ---")
accounts = db.query(Account).all()
for a in accounts:
    print(f"ID: {a.id} | Account No: {a.account_number} | User ID: {a.user_id} | Encrypted Balance: {a.encrypted_balance}")

db.close()