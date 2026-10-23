from fastapi import FastAPI
from database import engine, Base
from routers import handshake, auth, transactions

# יצירת טבלאות
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Bank API - Clean Architecture")

# חיבור הראוטרים
app.include_router(handshake.router)
app.include_router(auth.router)
app.include_router(transactions.router)

@app.get("/")
def read_root():
    return {"status": "Bank Server is running securely"}