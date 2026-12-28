"""
PHỤ TRÁCH: Văn Quân - Giai đoạn 1
MỤC TIÊU: Điểm khởi chạy của OGK-Server (FastAPI + Uvicorn trên nền HTTPS/TLS 1.2+).
"""

import os
import ssl
import sys
from contextlib import asynccontextmanager
from pathlib import Path

# Đảm bảo import được cả nội bộ `ogk-server/` lẫn gói `shared/` khi chạy trên Render / Cloud
_SERVER_DIR = str(Path(__file__).resolve().parent)
_ROOT_DIR = str(Path(__file__).resolve().parent.parent)
for _p in (_SERVER_DIR, _ROOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import uvicorn
from api import audit, auth, commands, enroll, events, policy, reports
from core.config import settings
from core.database import init_db
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from web import routes as web_routes


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Khởi tạo bảng, nâng cấp DB và tự nạp tài khoản demo nếu bật OGK_AUTO_SEED (Render)."""
    init_db()
    if os.getenv("OGK_AUTO_SEED", "").strip().lower() in ("1", "true", "yes", "on"):
        try:
            from seed import seed_demo_data

            seed_demo_data()
            print("[OGK-Server] Đã tự kiểm tra & khởi tạo dữ liệu demo (OGK_AUTO_SEED=true).")
        except Exception as exc:
            print(f"[OGK-Server] Cảnh báo khi tự chạy seed_demo_data: {exc}")
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        lifespan=lifespan,
        title="OpenGuard Kids (OGK) Server",
        description="Máy chủ quản lý chính sách, tiếp nhận sự kiện và điều khiển thời gian thực",
        version="0.1.0",
    )

    # Gắn thư mục static cho giao diện Dashboard phụ huynh
    static_dir = Path(__file__).resolve().parent / "web" / "static"
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    # Đăng ký các router REST API & WebSocket
    app.include_router(auth.router, prefix="/auth", tags=["Xác thực Phụ huynh"])
    app.include_router(enroll.router, prefix="/enroll", tags=["Ghép nối Thiết bị"])
    app.include_router(policy.router, prefix="/policy", tags=["Quản lý Chính sách"])
    app.include_router(events.router, prefix="/events", tags=["Sự kiện & Heartbeat"])
    app.include_router(commands.router, prefix="/commands", tags=["Lệnh khẩn cấp & WebSocket"])
    app.include_router(reports.router, prefix="/reports", tags=["Báo cáo Thống kê"])
    app.include_router(audit.router, prefix="/audit", tags=["Nhật ký Hệ thống"])
    app.include_router(web_routes.router, tags=["Giao diện Web Phụ huynh"])

    @app.get("/health", tags=["Hệ thống"])
    def health_check():
        """Điểm kiểm tra sức khỏe cho Render / Load Balancer / giám sát uptime."""
        return {"status": "ok", "service": "openguard-kids-server"}

    return app


app = create_app()

if __name__ == "__main__":
    tunnel_mode = os.getenv("OGK_TUNNEL_MODE", "").strip().lower() in ("1", "true", "yes", "on")
    cert_exists = os.path.exists(settings.SSL_CERT_PATH) and os.path.exists(settings.SSL_KEY_PATH)

    if tunnel_mode:
        print("======================================================================")
        print(f"[Máy chủ OGK] Khởi chạy chế độ Reverse Proxy / Internet Tunnel tại http://127.0.0.1:{settings.PORT}")
        print("[Máy chủ OGK] TLS HTTPS được kết cuối bởi Cloudflare Tunnel / Reverse Proxy phía trước.")
        print("======================================================================")
        uvicorn.run(
            "main:app",
            host=settings.HOST,
            port=settings.PORT,
            reload=False,
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1",
        )
    elif cert_exists:
        print("======================================================================")
        print("[Máy chủ OGK] Đã tìm thấy chứng chỉ số TLS hợp lệ!")
        print(
            f"[Máy chủ OGK] Đang khởi chạy máy chủ bảo mật HTTPS tại: https://127.0.0.1:{settings.PORT}"
        )
        print(
            f"[Máy chủ OGK] Mở trình duyệt truy cập trang kiểm thử tại: https://127.0.0.1:{settings.PORT}/docs"
        )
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
        print(
            f"[CẢNH BÁO] Chưa tìm thấy file chứng chỉ tại '{settings.SSL_CERT_PATH}' hoặc '{settings.SSL_KEY_PATH}'."
        )
        print("[Hướng dẫn] Hãy chạy lệnh: bash certs/generate_certs.sh để tạo chứng chỉ HTTPS.")
        print(
            f"[Máy chủ OGK] Tạm thời khởi chạy ở chế độ HTTP thường tại: http://127.0.0.1:{settings.PORT}"
        )
        print("======================================================================")
        uvicorn.run(
            "main:app",
            host=settings.HOST,
            port=settings.PORT,
            reload=True,
        )
