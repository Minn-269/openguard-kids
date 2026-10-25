"""
FILE: ogk-agent/tray_ui/views/request_dialog.py
PHỤ TRÁCH: Sinh viên 4 - Tuần 3
MỤC TIÊU: Hộp thoại để trẻ chủ động gửi yêu cầu 'Xin thêm giờ' (+15 phút, +30 phút)
          hoặc 'Xin mở khóa ứng dụng/website' kèm lý do gửi tới điện thoại của phụ huynh.
"""


def show_access_request_dialog(ipc_client, default_target: str = None):
    """
    TODO [SV4 - Tuần 3]: Tạo form nhập liệu bằng `tkinter`:
      1. Chọn loại yêu cầu: "Xin thêm 15 phút", "Xin thêm 30 phút", hoặc "Xin mở khóa trang web/ứng dụng".
      2. Ô nhập lý do (`Entry` / `Text`): bắt buộc trẻ nhập lý do (ví dụ: "Con cần thêm 15 phút để nộp bài tập trên LMS").
      3. Khi trẻ bấm ["Gửi yêu cầu"]:
         Gọi `ipc_client.send_ipc_command("SUBMIT_ACCESS_REQUEST", {...})` để chuyển yêu cầu qua Service lên Server.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    pass
