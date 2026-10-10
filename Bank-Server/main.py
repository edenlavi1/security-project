from fastapi import FastAPI
from pydantic import BaseModel
import base64
from crypto_utils import crypto_engine

app = FastAPI(title="Secure Bank API")


# נגדיר את מבנה הנתונים שאנחנו מצפים לקבל מהלקוח (JSON)
class KeyExchangeRequest(BaseModel):
    encrypted_key: str


@app.get("/")
def read_root():
    return {"status": "Bank Server is running and secure"}


@app.get("/public-key")
def get_public_key():
    return {"public_key": crypto_engine.get_public_key_pem().decode('utf-8')}


@app.post("/exchange-key")
def exchange_key(request: KeyExchangeRequest):
    """מקבל את מפתח הסשן המוצפן מהלקוח, מפענח אותו ומאשר קבלה"""
    # המרה חזרה מ-Base64 לבתים מוצפנים
    encrypted_key_bytes = base64.b64decode(request.encrypted_key)

    # פענוח המפתח בעזרת המנוע הקריפטוגרפי
    aes_session_key = crypto_engine.decrypt_session_key(encrypted_key_bytes)

    # בעולם אמיתי נשמור את המפתח בזיכרון תחת ה-Session ID של הלקוח
    print(f"[!] Successfully decrypted client AES key. Length: {len(aes_session_key)} bytes.")

    return {"status": "success", "message": "Secure channel established."}