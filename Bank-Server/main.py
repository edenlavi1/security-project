from fastapi import FastAPI, HTTPException, Depends
import base64
import uuid
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from crypto_utils import crypto_engine, hash_password
from session_manager import session_manager
from models import ClientExchangeRequest, SecureMessageRequest
import time
from sqlalchemy.orm import Session
import json
from database import engine, Base, get_db
from db_models import User, Account
from pydantic import ValidationError, BaseModel, Field
from models import AuthPayload
from crypto_utils import BankCryptoEngine, verify_password

# 1. יצירת הטבלאות במסד הנתונים בעת הפעלת השרת
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Secure Bank API - Clean Architecture")


@app.get("/")
def read_root():
    return {"status": "Bank Server is running securely"}


@app.get("/public-key")
def get_public_key():
    return {"public_key": crypto_engine.get_rsa_public_key_pem().decode('utf-8')}


@app.get("/ecdhe-handshake")
def start_ecdhe_handshake():
    ec_private, ec_public_bytes = crypto_engine.generate_ephemeral_ec_key()
    signature = crypto_engine.sign_data(ec_public_bytes)
    handshake_id = str(uuid.uuid4())

    # ממירים את האובייקט לבתים (PEM) כדי ש-Redis יוכל לשמור אותו
    ec_private_pem = ec_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    session_manager.add_pending(handshake_id, ec_private_pem)

    return {
        "handshake_id": handshake_id,
        "ec_public_key": ec_public_bytes.decode('utf-8'),
        "signature": base64.b64encode(signature).decode('utf-8')
    }

@app.post("/ecdhe-exchange")
def complete_ecdhe_exchange(request: ClientExchangeRequest):
    ec_private_pem = session_manager.pop_pending(request.handshake_id)
    server_ec_private = serialization.load_pem_private_key(ec_private_pem, password=None)
    client_ec_pub_bytes = request.client_ec_public_key_pem.encode('utf-8')

    # 1. אימות חתימת הלקוח
    try:
        client_rsa_pub = serialization.load_pem_public_key(request.client_rsa_public_key_pem.encode('utf-8'))
        client_rsa_pub.verify(
            base64.b64decode(request.signature),
            client_ec_pub_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
    except Exception as e:
        raise HTTPException(status_code=403, detail=f"Invalid client signature: {str(e)}")

    # 2. גזירת מפתח AES משותף ויצירת סשן
    aes_session_key = crypto_engine.derive_aes_key(server_ec_private, client_ec_pub_bytes)
    session_id = str(uuid.uuid4())
    session_manager.create_session(session_id, aes_session_key)

    print(f"[!] Secure session established: {session_id}")
    return {"status": "success", "session_id": session_id}


@app.post("/secure-message")
def handle_secure_message(request: SecureMessageRequest):
    # 1. אימות סשן וזמן
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)

    try:
        # 2. פענוח הודעה
        decrypted_message = crypto_engine.decrypt_message(
            aes_session_key,
            base64.b64decode(request.nonce),
            base64.b64decode(request.ciphertext)
        )
        print(f"[!] Received secure message: {decrypted_message.decode('utf-8')}")

        # 3. תגובה מוצפנת
        response_text = f"Server acknowledges: '{decrypted_message.decode('utf-8')}'"
        res_nonce, res_ciphertext = crypto_engine.encrypt_message(aes_session_key, response_text.encode('utf-8'))

        return {
            "status": "success",
            "timestamp": time.time(),
            "nonce": base64.b64encode(res_nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
        }
    except Exception as e:
        raise HTTPException(status_code=403, detail="Message integrity verification failed.")


@app.post("/register")
def register_user(request: SecureMessageRequest, db: Session = Depends(get_db)):
    """
    מקבל בקשת הרשמה מוצפנת ב-AES-GCM, מגבב את הסיסמה ב-Argon2id,
    ושומר את המשתמש וחשבון הבנק הראשוני שלו במסד הנתונים.
    """

    # א. אימות הסשן, ה-Timestamp וה-Nonce דרך Redis
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)

    # +++ הוספת חומת Rate Limit ברמת הסשן +++
    # מגביל ל-5 ניסיונות הרשמה/התחברות לאותו סשן בתוך חלון של 5 דקות (300 שניות)
    session_manager.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    try:
        # ב. פענוח המעטפת המוצפנת (הודעת ה-JSON מכילה username ו-password)
        decrypted_bytes = crypto_engine.decrypt_message(
            aes_session_key,
            base64.b64decode(request.nonce),
            base64.b64decode(request.ciphertext)
        )
        user_data = json.loads(decrypted_bytes.decode('utf-8'))

        # ג. אכיפת ולידציה קפדנית (Input Validation)
        try:
            validated_data = AuthPayload(**user_data)
        except ValidationError as e:
            print(f"[X] Validation failed: {e.errors()}")

            # חילוץ הודעות השגיאה הידידותיות למערך של טקסטים פשוטים ובטוחים לשליחה
            error_messages = [err.get("msg") for err in e.errors()]
            raise HTTPException(status_code=400, detail={"validation_errors": error_messages})


        username = validated_data.username
        password = validated_data.password

        # ג. בדיקה האם המשתמש כבר קיים ב-DB
        existing_user = db.query(User).filter(User.username == username).first()
        if existing_user:
            raise HTTPException(status_code=400, detail="Username already registered")

        # ד. גיבוב הסיסמה באמצעות Argon2id (ה-Salt נוצר אוטומטית בפנים)
        hashed_pwd = hash_password(password)

        # ה. יצירת המשתמש ב-DB
        new_user = User(username=username, password_hash=hashed_pwd)
        db.add(new_user)
        db.commit()
        db.refresh(new_user)

        #הצפנת נתונים רגישים
        raw_dek, wrapped_dek_b64 = crypto_engine.generate_and_wrap_dek()
        encrypted_balance_b64 = crypto_engine.encrypt_db_field(raw_dek, "0.00")
        del raw_dek

        # ו. יצירת חשבון בנק ראשוני למשתמש החדש (עם יתרה מוצפנת ראשונית)
        # בשלב הבא נוסיף הצפנה אפליקטיבית מלאה ליתרה, כרגע נציב מחרוזת
        new_account = Account(
            account_number=f"ACC-{new_user.id:06d}",
            user_id=new_user.id,
            wrapped_dek=wrapped_dek_b64,
            encrypted_balance=encrypted_balance_b64
        )
        db.add(new_account)
        db.commit()

        print(f"[V] DB: Registered new user '{username}' (ID: {new_user.id}) with Argon2id password hash.")

        # ז. החזרת תגובה מוצפנת ללקוח
        res_text = json.dumps({
            "status": "success",
            "message": f"User '{username}' registered successfully!",
            "account_number": new_account.account_number
        })

        res_nonce, res_ciphertext = crypto_engine.encrypt_message(aes_session_key, res_text.encode('utf-8'))

        return {
            "status": "success",
            "timestamp": time.time(),
            "nonce": base64.b64encode(res_nonce).decode('utf-8'),
            "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
        }

    except HTTPException as he:
        raise he
    except Exception as e:
        print(f"[X] Registration failed: {str(e)}")
        raise HTTPException(status_code=403, detail="Registration failed due to decryption or DB error.")


@app.post("/login")
def login(request: SecureMessageRequest, db: Session = Depends(get_db)):
    # 1. אימות סשן והגנת כוח גס (Rate Limiting)
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_manager.check_rate_limit(request.session_id, max_attempts=5, window_seconds=300)

    # 2. פענוח הבקשה ואכיפת ולידציה על מבנה הקלט
    decrypted_bytes = crypto_engine.decrypt_message(
        aes_session_key,
        base64.b64decode(request.nonce),
        base64.b64decode(request.ciphertext)
    )
    user_data = json.loads(decrypted_bytes.decode('utf-8'))

    try:
        validated_data = AuthPayload(**user_data)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    username = validated_data.username
    password = validated_data.password

    # 3. אימות זהות מול מסד הנתונים (Argon2id)
    user = db.query(User).filter(User.username == username).first()

    # אזהרה: אנו משתמשים בשגיאה אחידה בכוונה (Anti-Enumeration)
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    # 4. הבאת נתוני החשבון ופענוח היתרה (Envelope Decryption)
    account = db.query(Account).filter(Account.user_id == user.id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found.")

    # שולפים את ה-DEK, מפענחים את היתרה, ומשמידים את המפתח הפתוח
    raw_dek = crypto_engine.unwrap_dek(account.wrapped_dek)
    decrypted_balance = crypto_engine.decrypt_db_field(raw_dek, account.encrypted_balance)
    del raw_dek

    # 5. מניעת כפילות (Single Active Session) ושדרוג הסשן
    # מעתה והלאה, כל פעולה פיננסית תבדוק את המפתח הזה כדי לזהות מי הלקוח
    # א. בדיקה האם קיים סשן קודם פתוח למשתמש הזה
    old_session_key = f"active_user:{user.id}"
    old_session_id = session_manager.redis_client.get(old_session_key)

    if old_session_id:
        old_session_id_str = old_session_id.decode('utf-8')
        # ב. אם קיים - נרצח (Invalidate) את הסשן הישן כדי לנתק את המכשיר הקודם
        session_manager.redis_client.delete(f"auth:{old_session_id_str}")
        print(f"[*] Security Notice: Terminated previous session for user '{username}' due to a new login.")

    # ג. רישום הסשן החדש כמחובר (תקף לחצי שעה)
    session_manager.redis_client.set(f"auth:{request.session_id}", user.id, ex=1800)

    # ד. עדכון ה"אינדקס ההפוך" כדי שההתחברות הבאה תדע לנתק את הסשן הנוכחי
    session_manager.redis_client.set(old_session_key, request.session_id, ex=1800)


    # 6. החזרת הנתונים ללקוח בערוץ המוצפן
    response_data = {
        "message": "Login successful",
        "account_number": account.account_number,
        "balance": decrypted_balance
    }

    response_json = json.dumps(response_data).encode('utf-8')
    res_nonce, res_ciphertext = crypto_engine.encrypt_message(aes_session_key, response_json)

    return {
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }


# ==========================================
# DEPOSIT MODULE (SOLID ARCHITECTURE)
# ==========================================

# 1. Schema (Model)
class DepositPayload(BaseModel):
    amount: float = Field(..., gt=0, description="Amount must be strictly positive")


# 2. Security Dependency
def get_authenticated_payload(request: SecureMessageRequest):
    aes_session_key = session_manager.get_aes_key(request.session_id)
    session_manager.validate_timestamp_and_nonce(request.session_id, request.timestamp, request.nonce)
    session_manager.check_rate_limit(request.session_id, max_attempts=10, window_seconds=60)

    user_id_bytes = session_manager.redis_client.get(f"auth:{request.session_id}")
    if not user_id_bytes:
        raise HTTPException(status_code=401, detail="Session expired or invalid. Please login again.")

    decrypted_bytes = crypto_engine.decrypt_message(
        aes_session_key,
        base64.b64decode(request.nonce),
        base64.b64decode(request.ciphertext)
    )

    return {
        "user_id": int(user_id_bytes.decode('utf-8')),
        "aes_session_key": aes_session_key,
        "payload_data": json.loads(decrypted_bytes.decode('utf-8'))
    }


# 3. Business Logic Service
class TransactionService:
    def __init__(self, db: Session):
        self.db = db

    def execute_deposit(self, user_id: int, amount: float) -> str:
        account = self.db.query(Account).filter(Account.user_id == user_id).with_for_update().first()
        if not account:
            raise HTTPException(status_code=404, detail="Account not found.")

        raw_dek = crypto_engine.unwrap_dek(account.wrapped_dek)
        current_balance = float(crypto_engine.decrypt_db_field(raw_dek, account.encrypted_balance))

        new_balance = current_balance + amount
        account.encrypted_balance = crypto_engine.encrypt_db_field(raw_dek, str(new_balance))

        del raw_dek
        self.db.commit()

        return str(new_balance)


# 4. API Router (Endpoint)
@app.post("/deposit")
def deposit(
        request: SecureMessageRequest,
        auth_context: dict = Depends(get_authenticated_payload),
        db: Session = Depends(get_db)
):
    try:
        validated_data = DepositPayload(**auth_context["payload_data"])
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    transaction_service = TransactionService(db)
    new_balance = transaction_service.execute_deposit(auth_context["user_id"], validated_data.amount)

    response_json = json.dumps({"message": "Deposit successful", "new_balance": new_balance}).encode('utf-8')
    res_nonce, res_ciphertext = crypto_engine.encrypt_message(auth_context["aes_session_key"], response_json)

    return {
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }