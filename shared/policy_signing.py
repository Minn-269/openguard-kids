"""Chuẩn hóa và ký chính sách dùng chung cho Server và Agent, không phụ thuộc FastAPI."""

import hashlib
import hmac
import json
from typing import Any


def normalize_policy(value: Any) -> Any:
    """Giữ nguyên tập trường đã truyền, kể cả khi nhận chính sách của phiên bản cũ."""
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: normalize_policy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_policy(item) for item in value]
    return value


def _signature(payload: dict, secret: str) -> str:
    unsigned = {key: value for key, value in payload.items() if key != "hmac_signature"}
    data = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(secret.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_policy(payload: Any, secret: str) -> str:
    normalized = normalize_policy(payload)
    if not isinstance(normalized, dict):
        raise TypeError("Chính sách phải là dict hoặc mô hình Pydantic.")
    return _signature(normalized, secret)


def verify_policy(payload: Any, secret: str) -> bool:
    normalized = normalize_policy(payload)
    if not isinstance(normalized, dict):
        return False
    signature = normalized.get("hmac_signature")
    if not isinstance(signature, str) or not signature.strip().isascii():
        return False
    return hmac.compare_digest(_signature(normalized, secret), signature.strip())
