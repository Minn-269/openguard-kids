"""
FILE: ogk-server/core/config.py
Cấu hình trung tâm cho OGK-Server.
"""
import os


class Settings:
    PROJECT_NAME: str = "OpenGuard Kids Server"
    HOST: str = os.getenv("OGK_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("OGK_PORT", "8443"))

    # Đường dẫn cơ sở dữ liệu SQLite trung tâm
    DATABASE_URL: str = os.getenv("OGK_DB_URL", "sqlite:///./ogk_central.db")

    # Khóa bí mật ký JWT cho phiên đăng nhập phụ huynh
    JWT_SECRET_KEY: str = os.getenv("OGK_JWT_SECRET", "CHANGE_ME_IN_PRODUCTION_SUPER_SECRET_KEY")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 giờ

    # Đường dẫn chứng chỉ TLS 1.2+
    SSL_CERT_PATH: str = os.getenv("OGK_SSL_CERT", "../certs/server.crt")
    SSL_KEY_PATH: str = os.getenv("OGK_SSL_KEY", "../certs/server.key")


settings = Settings()
