"""
FILE: ogk-server/api/commands.py
PHỤ TRÁCH: Sinh viên 2 (WebSocket Lead) - Tuần 3
MỤC TIÊU: Kênh điều khiển tức thời (< 2s) qua WebSocket và xử lý yêu cầu 'Xin thêm giờ / Mở khóa' từ trẻ.
"""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from sqlalchemy.orm import Session
from core.database import get_db
from services.ws_manager import ws_manager

router = APIRouter()


@router.websocket("/ws/{device_id}")
async def agent_websocket_endpoint(websocket: WebSocket, device_id: int):
    """
    TODO [SV2 - Tuần 3]: Duy trì kênh kết nối WebSocket hai chiều giữa Server và OGK-Agent.
    Kiến thức mạng cốt lõi:
      - Khác với HTTP (Client phải hỏi thì Server mới trả lời), WebSocket giữ một kết nối TCP/TLS mở liên tục,
        giúp phụ huynh bấm nút "Khóa máy ngay" hoặc "Duyệt +15 phút" trên điện thoại là lệnh bay xuống máy trẻ
        trong vòng chưa đầy 2 giây.
    Các bước thực hiện:
      1. Kiểm tra token xác thực của Agent truyền qua Query String hoặc Header trước khi `accept()`.
      2. Đăng ký kết nối vào `await ws_manager.connect(device_id, websocket)`.
      3. Ghi `AuditLog` thời điểm thiết bị kết nối WebSocket.
      4. Dùng vòng lặp `while True: await websocket.receive_text()` để giữ kết nối và nhận phản hồi ACK từ Agent.
      5. Khi bắt ngoại lệ `WebSocketDisconnect`, gọi `ws_manager.disconnect(device_id)` và ghi `AuditLog` mất kết nối.
    """
    await ws_manager.connect(device_id, websocket)
    try:
        while True:
            _ = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(device_id)


@router.post("/{device_id}/request-access")
def child_request_more_time(device_id: int, db: Session = Depends(get_db)):
    """
    TODO [SV1 & SV2 - Tuần 3]: Tiếp nhận yêu cầu 'Xin thêm giờ / Xin mở khóa' từ trẻ gửi lên.
    Các bước thực hiện:
      1. Lưu yêu cầu vào bảng `access_requests` với trạng thái `PENDING`.
      2. Ghi nhận vào `audit_logs`.
    """
    return {"message": "TODO: Lưu yêu cầu xin thêm giờ của trẻ"}


@router.post("/requests/{request_id}/decide")
async def parent_decide_request(request_id: int, db: Session = Depends(get_db)):
    """
    TODO [SV2 - Tuần 3]: Phụ huynh bấm Phê duyệt (+15p, +30p) hoặc Từ chối kèm lời nhắn trên điện thoại.
    Các bước thực hiện:
      1. Cập nhật trạng thái bản ghi `AccessRequest` thành `APPROVED` hoặc `REJECTED` kèm `parent_note`.
      2. Nếu `APPROVED`: cộng số phút vào `policy.bonus_minutes_today` và tăng `policy.version`.
      3. Đẩy lệnh khẩn cấp qua WebSocket (`await ws_manager.send_command(...)`) xuống máy trẻ ngay lập tức (< 2s)
         để Tray UI của trẻ hiển thị thông báo kết quả phê duyệt và cộng thêm giờ vào đồng hồ đếm ngược.
      4. Ghi vào bảng `AuditLog`.
    """
    return {"message": "TODO: SV2 đẩy quyết định phê duyệt qua WebSocket xuống máy trẻ"}
