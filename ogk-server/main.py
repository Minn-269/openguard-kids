"""
PHỤ TRÁCH: Văn Quân - Giai đoạn 1
MỤC TIÊU: Điểm khởi chạy của OGK-Server (FastAPI + Uvicorn trên nền HTTPS/TLS 1.2+).
"""
import os
import ssl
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
    app.include_router(auth.router, prefix="/auth", tags=["Xác thực Phụ huynh"])
    app.include_router(enroll.router, prefix="/enroll", tags=["Ghép nối Thiết bị"])
    app.include_router(policy.router, prefix="/policy", tags=["Quản lý Chính sách"])
    app.include_router(events.router, prefix="/events", tags=["Sự kiện & Heartbeat"])
    app.include_router(commands.router, prefix="/commands", tags=["Lệnh khẩn cấp & WebSocket"])
    app.include_router(reports.router, prefix="/reports", tags=["Báo cáo Thống kê"])
    app.include_router(audit.router, prefix="/audit", tags=["Nhật ký Hệ thống"])
    app.include_router(web_routes.router, tags=["Giao diện Web Phụ huynh"])

    return app


app = create_app()

if __name__ == "__main__":
    cert_exists = os.path.exists(settings.SSL_CERT_PATH) and os.path.exists(settings.SSL_KEY_PATH)

    if cert_exists:
        print("======================================================================")
        print("[Máy chủ OGK] Đã tìm thấy chứng chỉ số TLS hợp lệ!")
        print(f"[Máy chủ OGK] Đang khởi chạy máy chủ bảo mật HTTPS tại: https://127.0.0.1:{settings.PORT}")
        print(f"[Máy chủ OGK] Mở trình duyệt truy cập trang kiểm thử tại: https://127.0.0.1:{settings.PORT}/docs")
        print("======================================================================")
        uvicorn.run(
            "main:app",
            host=settings.HOST,
            port=settings.PORT,
            reload=True,
            ssl_certfile=settings.SSL_CERT_PATH,
            ssl_keyfile=settings.SSL_KEY_PATH,
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
        )
    else:
        print("======================================================================")
        print(f"[CẢNH BÁO] Chưa tìm thấy file chứng chỉ tại '{settings.SSL_CERT_PATH}' hoặc '{settings.SSL_KEY_PATH}'.")
        print("[Hướng dẫn] Hãy chạy lệnh: bash certs/generate_certs.sh để tạo chứng chỉ HTTPS.")
        print(f"[Máy chủ OGK] Tạm thời khởi chạy ở chế độ HTTP thường tại: http://127.0.0.1:{settings.PORT}")
        print("======================================================================")
        uvicorn.run(
            "main:app",
            host=settings.HOST,
            port=settings.PORT,
            reload=True,
        )