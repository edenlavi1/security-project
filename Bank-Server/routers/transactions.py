from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from pydantic import ValidationError
import base64
import json

from database import get_db
from models import SecureMessageRequest, DepositPayload
from dependencies import get_authenticated_payload
from services.transaction_service import TransactionService
from crypto_utils import symmetric_cipher_service

router = APIRouter(tags=["Transactions"])

@router.post("/deposit")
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
    res_nonce, res_ciphertext = symmetric_cipher_service.encrypt_message(auth_context["aes_session_key"], response_json)

    return {
        "nonce": base64.b64encode(res_nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(res_ciphertext).decode('utf-8')
    }