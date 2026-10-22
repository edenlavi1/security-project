from sqlalchemy import create_engine
import os
from dotenv import load_dotenv
from sqlalchemy.orm import sessionmaker, declarative_base

# טעינת משתני הסביבה מקובץ ה-.env
load_dotenv()
# עבור פוסטגרס זה יהיה: "postgresql://user:password@localhost/bank_db"
SQLALCHEMY_DATABASE_URL = "sqlite:///./bank.db"
if not SQLALCHEMY_DATABASE_URL:
    raise RuntimeError("CRITICAL ERROR: DATABASE_URL is missing from .env file!")

# הגדרת פרמטרים למנוע (הפרמטר check_same_thread רלוונטי רק ל-SQLite, כשנעבור ל-Postgres נמחק אותו)
connect_args = {"check_same_thread": False} if SQLALCHEMY_DATABASE_URL.startswith("sqlite") else {}

# engine הוא המנוע שמדבר בפועל עם מסד הנתונים
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args=connect_args)

# יוצר סשנים לעבודה מול ה-DB
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# מחלקת הבסיס שממנה ירשו כל טבלאות הנתונים שלנו
Base = declarative_base()

def get_db():
    """Dependency עבור FastAPI כדי לקבל חיבור ל-DB ולסגור אותו בסוף הבקשה"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()