"""
FILE: ogk-server/core/database.py
PHỤ TRÁCH: Sinh viên 1 (Backend & DB Lead) - Tuần 1
MỤC TIÊU: Thiết lập kết nối SQLAlchemy với SQLite và kích hoạt chế độ WAL (Write-Ahead Logging).
"""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base
from core.config import settings

engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False},
)

# ==============================================================================
# TODO [SV1 - Tuần 1]: Bật chế độ WAL (Write-Ahead Logging) và Foreign Keys cho SQLite
# Yêu cầu cần làm (Mục 3 & Mục 5 trong Đặc tả):
#   Khi nhiều Agent gửi Heartbeat mỗi 60 giây đồng thời lúc phụ huynh đang xem báo cáo
#   trên Dashboard, SQLite mặc định dễ bị lỗi "database is locked". Chế độ WAL cho phép
#   đọc và ghi diễn ra đồng thời mượt mà.
#
# Các bước thực hiện:
#   Bước 1: Đăng ký hàm lắng nghe sự kiện `@event.listens_for(engine, "connect")`.
#   Bước 2: Trong hàm callback `(dbapi_connection, connection_record)`, tạo `cursor = dbapi_connection.cursor()`.
#   Bước 3: Thực thi câu lệnh SQL: `PRAGMA journal_mode=WAL;` và `PRAGMA synchronous=NORMAL;`
#           cùng với `PRAGMA foreign_keys=ON;`.
#   Bước 4: Đóng cursor sau khi thực thi xong.
# ==============================================================================
# --- VIẾT CODE CỦA BẠN Ở ĐÂY ---


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency cung cấp Database Session cho mỗi HTTP request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Khởi tạo tất cả các bảng trong cơ sở dữ liệu nếu chưa tồn tại."""
    import models.parent  # noqa: F401
    import models.device  # noqa: F401
    import models.policy  # noqa: F401
    import models.event  # noqa: F401
    import models.access_request  # noqa: F401
    import models.audit_log  # noqa: F401

    Base.metadata.create_all(bind=engine)
