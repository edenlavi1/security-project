from typing import TypeVar

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from crypto_utils import AbstractSymmetricCipher, build_encrypted_response
from database import get_db
from dependencies import get_authenticated_payload, get_cipher_service, get_session_manager
from session_manager import ISessionManager
from exceptions import (
    AccountNotFoundError,
    BankException,
    InsufficientFundsError,
    SelfTransferError,
    TransferLimitExceededError,
    WithdrawalLimitExceededError,
)
from models import DepositPayload, TransferPayload, WithdrawPayload
from repositories.account_repository import AccountRepository
from services.transaction_service import (
    MAX_TRANSFER_LIMIT,
    MAX_WITHDRAWAL_LIMIT,
    DepositStrategy,
    TransactionService,
    TransferStrategy,
    WithdrawStrategy,
)

router = APIRouter(tags=["Transactions"])

T = TypeVar("T", bound=BaseModel)


# ==========================================
# DEPENDENCY INJECTION & HELPERS
# ==========================================

def get_transaction_service(db: Session = Depends(get_db)) -> TransactionService:
    account_repo = AccountRepository(db)
    return TransactionService(account_reader=account_repo, account_writer=account_repo)


def _parse_payload(auth_context: dict, model_cls: type[T]) -> T:
    decrypted_payload = auth_context.get("payload_data")
    if not isinstance(decrypted_payload, dict):
        raise HTTPException(status_code=400, detail="Invalid request payload format.")

    try:
        return model_cls(**decrypted_payload)
    except ValidationError as e:
        error_messages = [err.get("msg") for err in e.errors()]
        raise HTTPException(status_code=400, detail={"validation_errors": error_messages})


# ==========================================
# ROUTES
# ==========================================

@router.post("/deposit")
def deposit(
    auth_context: dict = Depends(get_authenticated_payload),
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
):
    validated_data = _parse_payload(auth_context, DepositPayload)
    strategy = DepositStrategy(amount=validated_data.amount)

    try:
        new_balance = transaction_service.execute_transaction(auth_context["user_id"], strategy)
    except AccountNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (ValueError, BankException) as e:
        raise HTTPException(status_code=400, detail=str(e))

    rounded_amount = round(validated_data.amount, 2)
    response_data = {
        "status": "success",
        "message": f"Deposited {rounded_amount:.2f} successfully.",
        "new_balance": new_balance,
    }

    return build_encrypted_response(response_data, auth_context, cipher)


@router.post("/withdraw")
def withdraw(
    auth_context: dict = Depends(get_authenticated_payload),
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
):
    validated_data = _parse_payload(auth_context, WithdrawPayload)
    strategy = WithdrawStrategy(amount=validated_data.amount, max_limit=MAX_WITHDRAWAL_LIMIT)

    try:
        new_balance = transaction_service.execute_transaction(auth_context["user_id"], strategy)
    except AccountNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except (InsufficientFundsError, WithdrawalLimitExceededError, ValueError, BankException) as e:
        raise HTTPException(status_code=400, detail=str(e))

    rounded_amount = round(validated_data.amount, 2)
    response_data = {
        "status": "success",
        "message": f"Withdrew {rounded_amount:.2f} successfully.",
        "new_balance": new_balance,
    }

    return build_encrypted_response(response_data, auth_context, cipher)


@router.post("/transfer")
def transfer(
    auth_context: dict = Depends(get_authenticated_payload),
    transaction_service: TransactionService = Depends(get_transaction_service),
    cipher: AbstractSymmetricCipher = Depends(get_cipher_service),
    session_mgr: ISessionManager = Depends(get_session_manager),
):
    # הגבלת קצב למשתמש מצמצמת סריקת מספרי חשבון והצפת העברות
    session_mgr.check_rate_limit(
        f"transfer:user:{auth_context['user_id']}",
        max_attempts=10,
        window_seconds=300,
    )

    validated_data = _parse_payload(auth_context, TransferPayload)
    strategy = TransferStrategy(
        target_account_number=validated_data.target_account_number,
        amount=validated_data.amount,
        max_limit=MAX_TRANSFER_LIMIT,
    )

    try:
        new_balance = transaction_service.execute_transaction(auth_context["user_id"], strategy)
    except AccountNotFoundError:
        raise HTTPException(
            status_code=400,
            detail="Unable to complete transfer. Please verify account details.",
        )
    except (
        InsufficientFundsError,
        TransferLimitExceededError,
        SelfTransferError,
        ValueError,
        BankException,
    ) as e:
        raise HTTPException(status_code=400, detail=str(e))

    rounded_amount = round(validated_data.amount, 2)
    response_data = {
        "status": "success",
        "message": f"Transferred {rounded_amount:.2f} to {validated_data.target_account_number} successfully.",
        "new_balance": new_balance,
    }

    return build_encrypted_response(response_data, auth_context, cipher)