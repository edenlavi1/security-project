from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# עבור פוסטגרס זה יהיה: "postgresql://user:password@localhost/bank_db"
SQLALCHEMY_DATABASE_URL = "sqlite:///./bank.db"

# engine הוא המנוע שמדבר בפועל עם מסד הנתונים
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False} # נדרש רק ל-SQLite
)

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