"""
FILE: ogk-server/core/config.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 5 (Chuẩn hóa Bảo mật F5)
MỤC TIÊU: Cấu hình trung tâm cho OGK-Server theo chuẩn bảo mật F5:
          - Loại bỏ hoàn toàn khóa bí mật hardcode mặc định; bắt buộc đọc từ biến môi trường
            `OGK_JWT_SECRET` trong môi trường Production và tự sinh khóa ngẫu nhiên an toàn ở Dev/Test.
          - Thiết lập thời hạn phiên JWT web đúng 12 giờ (720 phút) và Cookie cờ Secure/HttpOnly/SameSite.
          - Khai báo các hằng số chính sách mật khẩu (>= 10 ký tự), khóa tạm tài khoản (5 lần sai -> 15 phút),
            CSRF và danh sách tài khoản quản trị (`admin`).
"""

import hashlib
import hmac
import logging
import os
import secrets

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

logger = logging.getLogger("OGKConfig")

_INSECURE_PLACEHOLDER_SECRETS = frozenset(
    {
        "",
        "change_me",
        "secret",
        "default_secret",
        "change_me_in_production_super_secret_key",
    }
)


def _parse_bool_env(name: str, default: bool) -> bool:
    """Đọc biến môi trường dạng boolean một cách an toàn."""
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _parse_csv_set_env(name: str) -> frozenset[str]:
    """Đọc danh sách tên phân tách bằng dấu phẩy từ biến môi trường và chuẩn hóa chữ thường."""
    raw = os.getenv(name, "")
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


def _resolve_jwt_secret(environment: str) -> str:
    """
    Lấy khóa bí mật ký JWT & HMAC từ biến môi trường `OGK_JWT_SECRET`:
      - Ở chế độ `production`: bắt buộc phải cấu hình khóa mạnh (>= 32 ký tự, không phải chuỗi mẫu).
      - Ở chế độ `development`/`test`: nếu chưa cấu hình, tự sinh khóa ngẫu nhiên 384-bit
        bằng `secrets.token_urlsafe(48)`, ghi cảnh báo bảo mật và xuất lại vào `os.environ["OGK_JWT_SECRET"]`
        để các thành phần chạy chung tiến trình kiểm thử đồng bộ cùng khóa HMAC.
    """
    env_secret = (os.getenv("OGK_JWT_SECRET") or "").strip()
    is_weak = len(env_secret) < 32 or env_secret.lower() in _INSECURE_PLACEHOLDER_SECRETS

    if not is_weak:
        return env_secret

    if environment == "production":
        raise RuntimeError(
            "Thiếu biến môi trường OGK_JWT_SECRET hợp lệ (>= 32 ký tự ngẫu nhiên) "
            "khi chạy ở môi trường production."
        )

    if env_secret:
        logger.warning(
            "[SECURITY] Biến môi trường OGK_JWT_SECRET quá ngắn hoặc dùng giá trị mặc định. "
            "Đang tự sinh khóa ngẫu nhiên 384-bit cho phiên phát triển/kiểm thử này."
        )
    else:
        logger.warning(
            "[SECURITY] Chưa cấu hình OGK_JWT_SECRET. Đang tự sinh khóa ngẫu nhiên 384-bit "
            "tạm thời cho phiên hiện tại (hãy đặt OGK_JWT_SECRET trong file .env khi triển khai thật)."
        )

    ephemeral_secret = secrets.token_urlsafe(48)
    os.environ["OGK_JWT_SECRET"] = ephemeral_secret
    return ephemeral_secret


class Settings:
    PROJECT_NAME: str = "OpenGuard Kids Server"
    ENVIRONMENT: str = os.getenv("OGK_ENV", "development").strip().lower()
    HOST: str = os.getenv("OGK_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT") or os.getenv("OGK_PORT", "8443"))

    # Đường dẫn cơ sở dữ liệu (mặc định SQLite cục bộ; hỗ trợ OGK_DB_URL / DATABASE_URL trên Cloud)
    DATABASE_URL: str = (
        os.getenv("OGK_DB_URL") or os.getenv("DATABASE_URL") or "sqlite:///./ogk_central.db"
    )

    # Khóa bí mật ký JWT & khóa riêng ký HMAC-SHA256 cho Policy (đọc từ biến môi trường, không hardcode)
    JWT_SECRET_KEY: str = _resolve_jwt_secret(ENVIRONMENT)
    POLICY_HMAC_SECRET: str = (
        (os.getenv("OGK_POLICY_HMAC_SECRET") or "").strip()
        if len((os.getenv("OGK_POLICY_HMAC_SECRET") or "").strip()) >= 32
        else (
            hmac.new(
                JWT_SECRET_KEY.encode("utf-8"),
                b"ogk-policy-hmac-key-v1",
                hashlib.sha256,
            ).hexdigest()
            if ENVIRONMENT == "production"
            else JWT_SECRET_KEY
        )
    )
    JWT_ALGORITHM: str = "HS256"

    # Thời hạn phiên web phụ huynh chuẩn F5: tối đa 12 giờ (720 phút)
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("OGK_JWT_EXPIRE_MINUTES", str(60 * 12)))
    # Thời hạn token chỉ đọc cho vai trò child-view (60 phút)
    CHILD_VIEW_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("OGK_CHILD_VIEW_EXPIRE_MINUTES", "60"))

    # Cấu hình Cookie phiên & chống CSRF chuẩn F5 (HttpOnly; Secure; SameSite=Lax)
    COOKIE_SECURE: bool = _parse_bool_env("OGK_COOKIE_SECURE", True)
    COOKIE_SAMESITE: str = "lax"
    CSRF_COOKIE_NAME: str = "ogk_csrf_token"
    CSRF_HEADER_NAME: str = "X-CSRF-Token"

    # Chính sách mật khẩu & khóa tạm tài khoản chuẩn F5
    MIN_PASSWORD_LENGTH: int = 10
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15

    # Danh sách username được cấp vai trò quản trị `admin` (phân tách bằng dấu phẩy)
    ADMIN_USERNAMES: frozenset[str] = _parse_csv_set_env("OGK_ADMIN_USERNAMES")

    # Đường dẫn chứng chỉ TLS 1.2+
    SSL_CERT_PATH: str = os.getenv("OGK_SSL_CERT", "../certs/server.crt")
    SSL_KEY_PATH: str = os.getenv("OGK_SSL_KEY", "../certs/server.key")


settings = Settings()
