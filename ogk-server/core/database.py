"""
PHỤ TRÁCH: Văn Quân - Giai đoạn 1
MỤC TIÊU: Thiết lập kết nối SQLAlchemy với SQLite và kích hoạt chế độ WAL (Write-Ahead Logging).
"""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker

from core.config import settings

_db_url = settings.DATABASE_URL
if _db_url.startswith("postgres://"):
    _db_url = "postgresql://" + _db_url[len("postgres://") :]
_is_sqlite = _db_url.startswith("sqlite")

engine = create_engine(
    _db_url,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
)


if _is_sqlite:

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
    import models.access_request
    import models.audit_log
    import models.device
    import models.event
    import models.parent
    import models.policy  # noqa: F401

    Base.metadata.create_all(bind=engine)
    # create_all only creates missing tables. Upgrade existing SQLite installations too.
    if _is_sqlite:
        with engine.begin() as conn:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            columns = conn.exec_driver_sql("PRAGMA table_info(policies)")
            policy_cols = {row[1] for row in columns}
            if "web_filter_json" not in policy_cols:
                conn.exec_driver_sql(
                    "ALTER TABLE policies ADD COLUMN web_filter_json JSON DEFAULT '{}'"
                )
            if "app_group_budgets_json" not in policy_cols:
                conn.exec_driver_sql(
                    "ALTER TABLE policies ADD COLUMN app_group_budgets_json JSON DEFAULT '{}'"
                )
            columns = conn.exec_driver_sql("PRAGMA table_info(devices)")
            if "feed_status_json" not in {row[1] for row in columns}:
                conn.exec_driver_sql("ALTER TABLE devices ADD COLUMN feed_status_json JSON")
            columns = conn.exec_driver_sql("PRAGMA table_info(events)")
            event_cols = {row[1] for row in columns}
            if "child_id" not in event_cols:
                conn.exec_driver_sql("ALTER TABLE events ADD COLUMN child_id INTEGER")
            if "policy_id" not in event_cols:
                conn.exec_driver_sql("ALTER TABLE events ADD COLUMN policy_id INTEGER")
        print(
            "[Cơ sở dữ liệu] Đã khởi tạo thành công các bảng trong SQLite trung tâm (chế độ WAL đã bật)."
        )
    else:
        print("[Cơ sở dữ liệu] Đã khởi tạo thành công các bảng trên CSDL Cloud.")
