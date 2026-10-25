"""
FILE: ogk-agent/tray_ui/notifications.py
PHỤ TRÁCH: Sinh viên 4 - Tuần 2
MỤC TIÊU: Phát thông báo nhắc nhở trước khi hết giờ (mốc còn 15 phút và 5 phút) để trẻ chủ động lưu bài vở.
"""


class CountdownNotifier:
    def __init__(self):
        # Đánh dấu các mốc đã cảnh báo trong ngày để không bật lặp lại nhiều lần
        self.notified_milestones = set()

    def check_and_notify(self, remaining_minutes: int, show_balloon_fn):
        """
        TODO [SV4 - Tuần 2]: Kiểm tra số phút còn lại (`remaining_minutes`).
        Yêu cầu cần làm (Mục 4.3.1 trong Đặc tả):
          - Khi `remaining_minutes == 15` hoặc `remaining_minutes == 5` và mốc đó chưa nằm trong
            `self.notified_milestones`:
            + Gọi `show_balloon_fn("Sắp hết giờ sử dụng máy", f"Bạn còn {remaining_minutes} phút. Hãy lưu lại bài tập nhé!")`.
            + Thêm mốc vào `self.notified_milestones`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
