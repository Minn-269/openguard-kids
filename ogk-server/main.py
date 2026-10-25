"""
FILE: ogk-server/main.py
PHỤ TRÁCH: Sinh viên 1 & Sinh viên 2 - Tuần 1
MỤC TIÊU: Điểm khởi chạy của OGK-Server (FastAPI + Uvicorn trên nền HTTPS/TLS 1.2+).
"""
import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from core.config import settings
from core.database import init_db
from api import auth, enroll, policy, events, commands, reports, audit
from web import routes as web_routes


def create_app() -> FastAPI:
    app = FastAPI(
        title="OpenGuard Kids (OGK) Server",
        description="Máy chủ quản lý chính sách, tiếp nhận sự kiện và điều khiển thời gian thực",
        version="0.1.0",
    )

    # Khởi tạo cơ sở dữ liệu SQLite (bật chế độ WAL)
    @app.on_event("startup")
    def on_startup():
        init_db()

    # Gắn thư mục static cho giao diện Dashboard phụ huynh
    app.mount("/static", StaticFiles(directory="web/static"), name="static")

    # Đăng ký các router REST API & WebSocket
    app.include_router(auth.router, prefix="/auth", tags=["Authentication"])
    app.include_router(enroll.router, prefix="/enroll", tags=["Device Enrollment"])
    app.include_router(policy.router, prefix="/policy", tags=["Policy Management"])
    app.include_router(events.router, prefix="/events", tags=["Events & Heartbeat"])
    app.include_router(commands.router, prefix="/commands", tags=["Emergency Commands & WebSocket"])
    app.include_router(reports.router, prefix="/reports", tags=["Reports"])
    app.include_router(audit.router, prefix="/audit", tags=["Audit Logs"])
    app.include_router(web_routes.router, tags=["Parent Web Dashboard"])

    return app


app = create_app()

if __name__ == "__main__":
    # ==========================================================================
    # TODO [SV2 - Tuần 1]: Cấu hình khởi chạy Uvicorn bắt buộc sử dụng HTTPS (TLS 1.2+)
    # Yêu cầu cần làm:
    #   1. Truyền đường dẫn file chứng chỉ `ssl_certfile` và khóa riêng `ssl_keyfile`
    #      từ `settings.SSL_CERT_PATH` và `settings.SSL_KEY_PATH`.
    #   2. Cấu hình `ssl_version` hoặc `ssl_ciphers` để đảm bảo chỉ chấp nhận TLS 1.2 trở lên.
    #   3. Nếu chưa tìm thấy file chứng chỉ trong quá trình dev nội bộ, in cảnh báo rõ ràng
    #      hướng dẫn chạy `certs/generate_certs.sh`.
    # ==========================================================================
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=True,
        # Mở chú thích 2 dòng dưới sau khi hoàn thành generate_certs.sh:
        # ssl_certfile=settings.SSL_CERT_PATH,
        # ssl_keyfile=settings.SSL_KEY_PATH,
    )
