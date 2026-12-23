from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
import base64
import json
import time

from database import get_db
from dependencies import get_authenticated_payload
from models import (
    SecureMessageRequest,
    DepositPayload,
    WithdrawPayload,
    TransferPayload
)
from pydantic import ValidationError

from repositories.account_repository import AccountRepository
from services.transaction_service import (
    TransactionService,
    DepositStrategy,
    MAX_WITHDRAWAL_LIMIT,
    WithdrawStrategy,
    MAX_TRANSFER_LIMIT,
    TransferStrategy
)
from dependencies import get_cipher_service
from crypto_utils import AbstractSymmetricCipher

from exceptions import (
    AccountNotFoundError,
    BankException,
    InsufficientFundsError,
    SelfTransferError,
    TransferLimitExceededError,
    WithdrawalLimitExceededError,
)

router = APIRouter(tags=["Transactions"])


# ==========================================
# DEPENDENCY INJECTION FACTORY
# ==========================================

def get_transaction_service(db: Session = Depends(get_db)) -> TransactionService:
    account_repo = AccountRepository(db)
    return TransactionService(account_reader=account_repo, account_writer=account_repo)

# ==========================================
# ROUTES
# ==========================================
@router.post("/deposit")
def deposit(
    auth_context: dict = Depends(get_authenticated_payload),
    # הזרקת התלות המלאה! הראוטר לא מתעסק יותר ביצירת אובייקטים
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service)
):
    try:
        decrypted_payload = auth_context["payload_data"]
        validated_data = DepositPayload(**decrypted_payload)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    # יצירת האסטרטגיה המתאימה לבקשה (הפקדה)
    strategy = DepositStrategy(amount=validated_data.amount)

    # השירות הראשי מבצע את הטרנזקציה באופן גנרי לחלוטין!
    try:
        new_balance = transaction_service.execute_transaction(auth_context["user_id"], strategy)
    except AccountNotFoundError as e:
        # תרגום שגיאת פייתון פנימית לשגיאת HTTP החוצה
        raise HTTPException(status_code=404, detail=str(e))
    except BankException as e:
        # תפיסה גנרית לכל שגיאה עסקית אחרת בארכיטקטורה
        raise HTTPException(status_code=400, detail=str(e))


    response_data = {
        "status": "success",
        "message": f"Deposited {validated_data.amount} successfully.",
        "new_balance": new_balance
    }

    response_json = json.dumps(response_data).encode('utf-8')
    res_nonce, res_ciphertext = cipher.encrypt_message(
        auth_context["aes_session_key"],
        response_json
    )

    return {
        "status": "success",
        "timestamp": time.time(),
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }

@router.post("/withdraw")
def withdraw(
    auth_context: dict = Depends(get_authenticated_payload),
    # הזרקת התלות המלאה! הראוטר לא מתעסק יותר ביצירת אובייקטים
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
):
    try:
        decrypted_payload = auth_context["payload_data"]
        validated_data = WithdrawPayload(**decrypted_payload)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    strategy = WithdrawStrategy(amount=validated_data.amount, max_limit=MAX_WITHDRAWAL_LIMIT)

    try:
        new_balance = transaction_service.execute_transaction(
            auth_context["user_id"], strategy
        )
    except AccountNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (InsufficientFundsError, WithdrawalLimitExceededError, ValueError, BankException) as e:
        raise HTTPException(status_code=400, detail=str(e))

    response_data = {
        "status": "success",
        "message": f"Withdrew {validated_data.amount} successfully.",
        "new_balance": new_balance,
    }

    response_json = json.dumps(response_data).encode("utf-8")
    res_nonce, res_ciphertext = cipher.encrypt_message(
        auth_context["aes_session_key"],
        response_json,
    )

    return {
        "status": "success",
        "timestamp": time.time(),
        "nonce": base64.b64encode(res_nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(res_ciphertext).decode("utf-8"),
    }

@router.post("/transfer")
def transfer(
    auth_context: dict = Depends(get_authenticated_payload),
    # הזרקת התלות המלאה! הראוטר לא מתעסק יותר ביצירת אובייקטים
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
):
    try:
        decrypted_payload = auth_context["payload_data"]
        validated_data = TransferPayload(**decrypted_payload)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})

    strategy = TransferStrategy(
        target_account_number=validated_data.target_account_number,
        amount=validated_data.amount,
        max_limit=MAX_TRANSFER_LIMIT,
    )

    try:
        new_balance = transaction_service.execute_transaction(
            auth_context["user_id"], strategy
        )
    except AccountNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (
        InsufficientFundsError,
        TransferLimitExceededError,
        SelfTransferError,
        ValueError,
        BankException,
    ) as e:
        raise HTTPException(status_code=400, detail=str(e))

    response_data = {
        "status": "success",
        "message": f"Transferred {validated_data.amount} to {validated_data.target_account_number} successfully.",
        "new_balance": new_balance,
    }

    response_json = json.dumps(response_data).encode("utf-8")
    res_nonce, res_ciphertext = cipher.encrypt_message(
        auth_context["aes_session_key"],
        response_json,
    )

    return {
        "status": "success",
        "timestamp": time.time(),
        "nonce": base64.b64encode(res_nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(res_ciphertext).decode("utf-8"),
    }