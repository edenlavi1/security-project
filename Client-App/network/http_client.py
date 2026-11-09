from abc import ABC, abstractmethod
import requests
from typing import Optional


# ==========================================
# 1. INTERFACE (DIP)
# ==========================================
class IHttpClient(ABC):
    """ממשק אבסטרקטי לתקשורת רשת"""

    @abstractmethod
    def get(self, endpoint: str) -> dict:
        pass

    @abstractmethod
    def post(self, endpoint: str, payload: Optional[dict] = None) -> dict:
        pass


# ==========================================
# 2. CONCRETE IMPLEMENTATION
# ==========================================
class RequestsHttpClient(IHttpClient):
    """מימוש קונקרטי של תקשורת מול השרת באמצעות ספריית requests"""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip('/')  # מוודא שאין לוכסן כפול בסוף

    def get(self, endpoint: str) -> dict:
        url = f"{self.base_url}{endpoint}"
        response = requests.get(url)

        if response.status_code != 200:
            raise Exception(f"GET {endpoint} failed ({response.status_code}): {response.text}")

        return response.json()

    def post(self, endpoint: str, payload: Optional[dict] = None) -> dict:
        url = f"{self.base_url}{endpoint}"
        response = requests.post(url, json=payload)

        if response.status_code != 200:
            raise Exception(f"POST {endpoint} failed ({response.status_code}): {response.text}")

        return response.json()