"""
FILE: ogk-agent/tray_ui/notifications.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4
MỤC TIÊU: Phát thông báo nhắc nhở trước khi hết giờ theo các mốc [10, 5, 1] phút
          và mốc 0 phút (bắt đầu 60 giây ân hạn) theo yêu cầu F1 (trang 6 PDF)
          để trẻ chủ động lưu bài tập (Ctrl + S) trước khi màn hình khóa.
"""

from collections.abc import Callable, Iterable
from datetime import datetime

DEFAULT_MILESTONES_MINUTES: list[int] = [10, 5, 1]
DEFAULT_GRACE_SECONDS: int = 60


class CountdownNotifier:
    """
    Bộ theo dõi và phát thông báo đếm ngược thời gian sử dụng máy cho trẻ:
      - Cảnh báo tại các mốc còn 10 phút, 5 phút, 1 phút (mỗi mốc 1 lần).
      - Cảnh báo ngay khi chạm mốc 0 phút (bắt đầu 60 giây ân hạn lưu bài).
      - Tự động xóa trạng thái đã nhắc của các mốc nhỏ hơn nếu phụ huynh thưởng/cộng thêm giờ,
        hoặc khi bước sang ngày mới (00:00).
    """

    def __init__(self, milestones: Iterable[int] | None = None):
        raw_milestones = DEFAULT_MILESTONES_MINUTES if milestones is None else milestones
        self.milestones: list[int] = sorted(
            {int(m) for m in raw_milestones if int(m) > 0},
            reverse=True,
        )
        self.notified_milestones: set[int] = set()
        self._current_date: str = datetime.now().strftime("%Y-%m-%d")

    def reset(self) -> None:
        """Xóa toàn bộ lịch sử các mốc đã thông báo (dùng khi sang ngày mới hoặc reset phiên)."""
        self.notified_milestones.clear()
        self._current_date = datetime.now().strftime("%Y-%m-%d")

    def check_and_notify(
        self,
        remaining_minutes: int,
        show_balloon_fn: Callable[[str, str], None] | None,
        in_grace_period: bool = False,
        grace_seconds_remaining: int = DEFAULT_GRACE_SECONDS,
    ) -> bool:
        """
        Kiểm tra số phút còn lại (`remaining_minutes`) mỗi chu kỳ 5 giây:
          - Trả về `True` nếu có phát thông báo mới trong lần kiểm tra này, ngược lại `False`.
        """
        today_str = datetime.now().strftime("%Y-%m-%d")
        if today_str != self._current_date:
            self.reset()

        if show_balloon_fn is None:
            return False

        remaining = max(0, int(remaining_minutes))

        # Nếu phụ huynh vừa cộng thêm giờ làm số phút còn lại tăng vượt qua các mốc cũ,
        # gỡ đánh dấu các mốc nhỏ hơn `remaining` để trẻ sẽ được nhắc lại khi giờ giảm xuống.
        if remaining > 0 and not in_grace_period:
            self.notified_milestones = {m for m in self.notified_milestones if m >= remaining}

        # Trường hợp 1: Chạm mốc 0 phút (hoặc đang trong 60 giây ân hạn trước khi khóa màn hình)
        if remaining <= 0 or in_grace_period:
            if 0 not in self.notified_milestones:
                grace_secs = (
                    int(grace_seconds_remaining)
                    if int(grace_seconds_remaining) > 0
                    else DEFAULT_GRACE_SECONDS
                )
                self.notified_milestones.update(self.milestones)
                self.notified_milestones.add(0)
                show_balloon_fn(
                    "Hết giờ — 60 giây ân hạn lưu bài!",
                    (
                        f"Đã hết thời gian dùng máy hôm nay! Em còn {grace_secs} giây ân hạn "
                        "để bấm Ctrl + S lưu lại bài tập trước khi máy nghỉ ngơi nhé."
                    ),
                )
                return True
            return False

        # Trường hợp 2: Chạm một trong các mốc cảnh báo [10, 5, 1] phút
        crossed = [m for m in sorted(self.milestones) if remaining <= m]
        if not crossed:
            return False

        tightest_milestone = crossed[0]
        if tightest_milestone not in self.notified_milestones:
            # Đánh dấu luôn các mốc lớn hơn đã đi qua để không thông báo lùi ngược
            for m in crossed:
                self.notified_milestones.add(m)

            if tightest_milestone == 1:
                title = "Chỉ còn 1 phút sử dụng máy!"
                message = (
                    f"Em còn {remaining} phút nữa là hết giờ. "
                    "Hãy bấm Ctrl + S lưu bài tập ngay nhé!"
                )
            else:
                title = "Sắp hết giờ sử dụng máy"
                message = (
                    f"Em còn {remaining} phút sử dụng máy hôm nay. "
                    "Nhớ chuẩn bị lưu lại bài tập nhé!"
                )

            show_balloon_fn(title, message)
            return True

        return False
