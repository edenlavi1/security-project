from pydantic import BaseModel

class ClientExchangeRequest(BaseModel):
    handshake_id: str
    client_rsa_public_key_pem: str
    client_ec_public_key_pem: str
    signature: str

class SecureMessageRequest(BaseModel):
    session_id: str
    timestamp: float
    nonce: str
    ciphertext: str