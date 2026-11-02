"""
PHỤ TRÁCH: Văn Quân - Giai đoạn 1
MỤC TIÊU: Thiết lập kết nối SQLAlchemy với SQLite và kích hoạt chế độ WAL (Write-Ahead Logging).
"""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base
from core.config import settings

engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False},
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Tự động bật chế độ đọc/ghi đồng thời (WAL) và kiểm tra khóa ngoại mỗi khi kết nối SQLite."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Cung cấp phiên làm việc với cơ sở dữ liệu (Database Session) cho mỗi yêu cầu HTTP."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Khởi tạo tất cả các bảng trong cơ sở dữ liệu trung tâm nếu chưa tồn tại."""
    import models.parent  # noqa: F401
    import models.device  # noqa: F401
    import models.policy  # noqa: F401
    import models.event  # noqa: F401
    import models.access_request  # noqa: F401
    import models.audit_log  # noqa: F401

    Base.metadata.create_all(bind=engine)
    print("[Cơ sở dữ liệu] Đã khởi tạo thành công các bảng trong SQLite trung tâm (chế độ WAL đã bật).")