"""
FILE: ogk-agent/test_stage2_local.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 2
MỤC TIÊU: Kịch bản kiểm thử tự động nghiệm thu Giai đoạn 2 (Agent chạy Offline, chưa cần ogk-server).

Cách chạy (đứng trong thư mục ogk-agent):
    PowerShell : $env:PYTHONPATH=".."; python test_stage2_local.py
    Git Bash   : PYTHONPATH=.. python test_stage2_local.py

Tùy chọn:
    --no-gui   Bỏ qua Bài Test 3 (không mở Notepad thật để thử tự động tắt ứng dụng).

Gồm 4 bài kiểm thử (theo Phần 4 - Bản phân công Giai đoạn 2):
    Test 1: Lưu trữ chính sách + Khung giờ cấm qua đêm + Tính phút còn lại   (Quang Minh & Văn Quân)
    Test 2: UDP DNS Proxy chặn tên miền + Cooldown chống spam + Forward 8.8.8.8 (Minh Nhật)
    Test 3: Tự động tắt app bị cấm (notepad.exe) + ghi hàng đợi SQLite        (Quang Minh & Văn Quân)
    Test 4: Đếm giờ monotonic + không mất số giây khi tắt/bật lại + Queue       (Văn Quân)
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime

# --- Cho phép chạy trực tiếp mà không cần set PYTHONPATH ---
AGENT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(AGENT_DIR)
for p in (AGENT_DIR, ROOT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

# Tránh lỗi UnicodeEncodeError khi in tiếng Việt trên console Windows (cp1252)
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

import psutil  # noqa: E402
from service.app_controller import AppController  # noqa: E402
from service.dns_proxy import LocalDNSProxy  # noqa: E402
from service.local_cache import LocalCacheDB  # noqa: E402
from service.policy_enforcer import PolicyEnforcer  # noqa: E402
from service.screentime_counter import ScreenTimeCounter  # noqa: E402

try:
    from shared.constants import EVENT_APP_BLOCKED, EVENT_WEB_BLOCKED
except ImportError:  # pragma: no cover
    EVENT_APP_BLOCKED, EVENT_WEB_BLOCKED = "APP_BLOCKED", "WEB_BLOCKED"


# ==============================================================================
# Dữ liệu giả lập (Mock Policy) dùng chung cho cả nhóm
# ==============================================================================
SAMPLE_POLICY = {
    "version": 1,
    "weekday_quota_minutes": 120,
    "weekend_quota_minutes": 180,
    "bonus_minutes_today": 15,
    "is_emergency_locked": False,
    "blocked_hours": {
        "mon": [{"start": "21:30", "end": "06:00"}],
        "tue": [{"start": "12:00", "end": "13:30"}],
    },
    "app_blacklist": ["notepad.exe"],
    "app_whitelist": [],
    "dns_blacklist": ["tiktok.com", "facebook.com"],
}


# ==============================================================================
# Tiện ích in kết quả
# ==============================================================================
RESULTS = []  # (tên test, trạng thái, ghi chú)


class SkipTest(Exception):
    pass


def check(condition: bool, message: str):
    if not condition:
        raise AssertionError(message)
    print(f"    [OK] {message}")


def run_test(name: str, func, *args):
    print(f"\n=== {name} ===")
    try:
        func(*args)
        RESULTS.append((name, "PASS", ""))
        print("--> PASS")
    except SkipTest as e:
        RESULTS.append((name, "SKIP", str(e)))
        print(f"--> SKIP: {e}")
    except AssertionError as e:
        RESULTS.append((name, "FAIL", str(e)))
        print(f"    [X] {e}")
        print("--> FAIL")
    except Exception as e:  # lỗi bất ngờ trong code của thành viên
        RESULTS.append((name, "FAIL", f"{type(e).__name__}: {e}"))
        print(f"    [X] Lỗi bất ngờ: {type(e).__name__}: {e}")
        print("--> FAIL")


def make_enforcer(cache: LocalCacheDB, counter: ScreenTimeCounter, dns_proxy=None):
    """Lắp ráp PolicyEnforcer; callback chặn app ghi sự kiện APP_BLOCKED vào hàng đợi."""

    def on_app_blocked(exe_name: str, reason: str):
        cache.enqueue_event(
            {
                "event_type": EVENT_APP_BLOCKED,
                "target_name": exe_name.lower(),
                "reason": reason,
                "duration_seconds": 0,
                "occurred_at": datetime.now().isoformat(),
            }
        )

    app_controller = AppController(on_app_blocked)
    return PolicyEnforcer(cache, counter, app_controller, dns_proxy, None)


# ==============================================================================
# Test 1: Lưu trữ chính sách & Khung giờ qua đêm
# ==============================================================================
def test_1_policy_and_schedule(tmp_dir: str):
    cache = LocalCacheDB(os.path.join(tmp_dir, "test1_cache.db"))
    check(cache.load_policy() is None, "DB mới tạo chưa có chính sách (load_policy() -> None)")

    cache.save_policy(SAMPLE_POLICY["version"], SAMPLE_POLICY)
    check(
        cache.load_policy() == SAMPLE_POLICY,
        "save_policy() rồi load_policy() trả về đúng sample_policy",
    )

    counter = ScreenTimeCounter(dry_run=True, idle_timeout_seconds=1e9)
    enforcer = make_enforcer(cache, counter)
    check(
        enforcer.current_policy == SAMPLE_POLICY,
        "PolicyEnforcer tự nạp chính sách từ LocalCacheDB khi khởi tạo",
    )

    # 2026-11-02 là Thứ Hai
    check(
        enforcer.is_within_blocked_schedule(datetime(2026, 11, 2, 22, 15)) is True,
        "22:15 tối Thứ Hai nằm trong khung cấm qua đêm 21:30-06:00 -> True",
    )
    check(
        enforcer.is_within_blocked_schedule(datetime(2026, 11, 2, 5, 30)) is True,
        "05:30 sáng Thứ Hai nằm trong khung cấm qua đêm 21:30-06:00 -> True",
    )
    check(
        enforcer.is_within_blocked_schedule(datetime(2026, 11, 2, 15, 0)) is False,
        "15:00 chiều Thứ Hai không bị cấm -> False",
    )
    check(
        enforcer.is_within_blocked_schedule(datetime(2026, 11, 3, 12, 45)) is True,
        "12:45 trưa Thứ Ba nằm trong khung cấm 12:00-13:30 -> True",
    )
    check(
        enforcer.is_within_blocked_schedule(datetime(2026, 11, 4, 22, 15)) is False,
        "22:15 Thứ Tư (không có lịch cấm) -> False",
    )

    # Tính phút còn lại: quota hôm nay + 15 phút thưởng - số phút đã dùng
    base = (
        SAMPLE_POLICY["weekday_quota_minutes"]
        if datetime.now().weekday() < 5
        else SAMPLE_POLICY["weekend_quota_minutes"]
    )
    counter.used_seconds_today = 30 * 60
    expected = base + SAMPLE_POLICY["bonus_minutes_today"] - 30
    check(
        enforcer.get_remaining_minutes_today() == expected,
        f"Đã dùng 30 phút -> còn {expected} phút (quota {base} + thưởng 15)",
    )
    counter.used_seconds_today = 999 * 60
    check(enforcer.get_remaining_minutes_today() == 0, "Dùng quá hạn mức -> còn 0 phút (không âm)")


# ==============================================================================
# Test 2: UDP DNS Proxy & Cooldown
# ==============================================================================
def _find_free_udp_port(preferred: int = 5353) -> int:
    for port in (preferred, 0):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
            return s.getsockname()[1]
        except OSError:
            continue
        finally:
            s.close()
    raise SkipTest("Không tìm được cổng UDP trống để chạy DNS Proxy")


def _dns_query(domain: str, port: int, timeout: float = 4.0):
    from dnslib import DNSRecord

    raw = DNSRecord.question(domain, "A").send("127.0.0.1", port, timeout=timeout)
    reply = DNSRecord.parse(raw)
    return [str(rr.rdata) for rr in reply.rr]


def test_2_dns_proxy(tmp_dir: str):
    proxy = LocalDNSProxy(listen_host="127.0.0.1", listen_port=5353)
    proxy.update_blocklist(SAMPLE_POLICY["dns_blacklist"])

    # 2a. Bộ lọc tên miền
    check(proxy._is_domain_blocked("tiktok.com.") is True, "Chặn tên miền gốc tiktok.com")
    check(proxy._is_domain_blocked("www.tiktok.com.") is True, "Chặn tên miền con www.tiktok.com")
    check(
        proxy._is_domain_blocked("api.v1.facebook.com.") is True,
        "Chặn tên miền con nhiều cấp api.v1.facebook.com",
    )
    check(proxy._is_domain_blocked("google.com.") is False, "Không chặn google.com")
    check(
        proxy._is_domain_blocked("nottiktok.com.") is False,
        "Không chặn nhầm nottiktok.com (không dùng toán tử 'in')",
    )

    # 2b. Chạy UDP server thật
    cache = LocalCacheDB(os.path.join(tmp_dir, "test2_cache.db"))

    def on_domain_blocked(domain: str, reason: str):
        cache.enqueue_event(
            {
                "event_type": EVENT_WEB_BLOCKED,
                "target_name": domain.rstrip("."),
                "reason": reason,
                "duration_seconds": 0,
                "occurred_at": datetime.now().isoformat(),
            }
        )

    port = _find_free_udp_port(5353)
    proxy.listen_port = port
    proxy.on_domain_blocked = on_domain_blocked
    threading.Thread(target=proxy.start_background, daemon=True).start()
    time.sleep(0.5)
    port = getattr(proxy, "listen_port", port)  # Minh Nhật có thể tự đổi sang cổng dự phòng

    answers = _dns_query("tiktok.com", port)
    check("0.0.0.0" in answers, f"nslookup tiktok.com qua 127.0.0.1:{port} -> 0.0.0.0")
    time.sleep(0.3)
    check(
        cache.count_pending_events() == 1, "Ghi đúng 1 sự kiện WEB_BLOCKED vào offline_events_queue"
    )

    answers = _dns_query("www.tiktok.com", port)
    check("0.0.0.0" in answers, "nslookup www.tiktok.com ngay sau đó vẫn -> 0.0.0.0")
    time.sleep(0.3)
    check(
        cache.count_pending_events() == 1,
        "Cooldown: không sinh thêm sự kiện trùng lặp trong 15 giây",
    )

    try:
        answers = _dns_query("google.com", port, timeout=8.0)
    except TimeoutError:
        raise AssertionError(
            "Không nhận được phản hồi khi forward google.com lên Upstream DNS (kiểm tra Internet)"
        )
    real_ips = [a for a in answers if a not in ("0.0.0.0",) and a.count(".") == 3]
    check(len(real_ips) > 0, f"Forward google.com lên 8.8.8.8 -> IP thật {real_ips[:2]}")

    if hasattr(proxy, "stop"):
        proxy.stop()
    else:
        proxy._running = False


# ==============================================================================
# Test 3: Tự động tắt app bị cấm
# ==============================================================================
def _find_procs(name: str):
    found = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if (proc.info["name"] or "").lower() == name:
                found.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def test_3_app_blocking(tmp_dir: str, allow_gui: bool):
    if not allow_gui:
        raise SkipTest("Chạy với --no-gui")
    if os.name != "nt":
        raise SkipTest("Chỉ chạy trên Windows")
    if _find_procs("notepad.exe"):
        raise SkipTest("Notepad đang mở sẵn - bỏ qua để tránh đóng mất tài liệu chưa lưu của bạn")

    cache = LocalCacheDB(os.path.join(tmp_dir, "test3_cache.db"))
    policy = dict(
        SAMPLE_POLICY, blocked_hours={}, weekday_quota_minutes=1440, weekend_quota_minutes=1440
    )
    cache.save_policy(policy["version"], policy)
    counter = ScreenTimeCounter(dry_run=True, idle_timeout_seconds=1e9)
    enforcer = make_enforcer(cache, counter)

    subprocess.Popen(["notepad.exe"])
    deadline = time.time() + 10
    while time.time() < deadline and not _find_procs("notepad.exe"):
        time.sleep(0.3)
    check(len(_find_procs("notepad.exe")) > 0, "Đã mở Notepad để thử nghiệm")

    start = time.time()
    for _ in range(3):  # tối đa 3 chu kỳ x 2 giây
        enforcer.enforce_cycle()
        time.sleep(0.5)
        if not _find_procs("notepad.exe"):
            break
        time.sleep(1.5)
    elapsed = time.time() - start
    remaining = _find_procs("notepad.exe")
    for proc in remaining:  # dọn dẹp nếu test thất bại
        try:
            proc.kill()
        except psutil.Error:
            pass
    check(not remaining, f"Notepad bị tự động tắt sau {elapsed:.1f} giây")
    check(counter.lock_count == 0, "Không khóa máy khi trẻ còn giờ hợp lệ")

    events = cache.pop_pending_events()
    app_events = [
        e
        for e in events
        if e.get("event_type") == EVENT_APP_BLOCKED
        and str(e.get("target_name", "")).lower() == "notepad.exe"
    ]
    check(len(app_events) >= 1, "Hàng đợi SQLite có sự kiện APP_BLOCKED / notepad.exe")


# ==============================================================================
# Test 4: Đếm giờ monotonic & lưu trạng thái khi tắt/bật lại
# ==============================================================================
def test_4_screentime_persistence(tmp_dir: str):
    db_path = os.path.join(tmp_dir, "test4_cache.db")
    today = datetime.now().strftime("%Y-%m-%d")

    # --- Lần chạy 1 ---
    cache = LocalCacheDB(db_path)
    check(cache.load_daily_usage(today) == 0, "Ngày mới chưa có dữ liệu -> load_daily_usage() = 0")

    counter = ScreenTimeCounter(
        used_seconds_initial=cache.load_daily_usage(today), dry_run=True, idle_timeout_seconds=1e9
    )
    counter._last_tick -= 10  # giả lập 10 giây trôi qua theo đồng hồ đơn điệu
    counter.tick()
    check(counter.used_seconds_today == 10, "tick() cộng đúng 10 giây theo time.monotonic()")
    cache.save_daily_usage(today, counter.used_seconds_today)
    del counter, cache  # giả lập Ctrl + C / khởi động lại máy

    # --- Lần chạy 2 ---
    cache = LocalCacheDB(db_path)
    restored = cache.load_daily_usage(today)
    check(restored == 10, "Bật lại chương trình: đọc lại đúng 10 giây đã dùng (không về 0)")
    counter = ScreenTimeCounter(
        used_seconds_initial=restored, dry_run=True, idle_timeout_seconds=1e9
    )
    counter._last_tick -= 5
    counter.tick()
    check(counter.used_seconds_today == 15, "Tiếp tục đếm từ giây thứ 10 -> 15 giây")
    cache.save_daily_usage(today, counter.used_seconds_today)
    check(
        cache.load_daily_usage(today) == 15,
        "save_daily_usage() ghi đè đúng giá trị mới (INSERT OR REPLACE)",
    )
    check(cache.load_daily_usage("2000-01-01") == 0, "Ngày khác chưa có dữ liệu -> 0")

    # --- Sang ngày mới & khóa máy dry-run ---
    counter.reset_for_new_day()
    check(counter.used_seconds_today == 0, "reset_for_new_day() đưa bộ đếm về 0")
    counter.lock_workstation("Kiểm thử khóa máy")
    check(
        counter.lock_count == 1,
        "lock_workstation() ở chế độ dry_run chỉ ghi log, không khóa máy thật",
    )

    # --- Hàng đợi sự kiện offline: đọc không xóa, chỉ xóa khi Server trả 200 OK ---
    for i in range(3):
        cache.enqueue_event(
            {
                "event_type": EVENT_WEB_BLOCKED,
                "target_name": f"site{i}.com",
                "reason": "test",
                "duration_seconds": 0,
                "occurred_at": datetime.now().isoformat(),
            }
        )
    batch = cache.pop_pending_events(limit=2)
    check(
        len(batch) == 2 and batch[0]["target_name"] == "site0.com",
        "pop_pending_events(limit=2) lấy 2 sự kiện cũ nhất",
    )
    check(cache.count_pending_events() == 3, "pop_pending_events() chưa xóa sự kiện khỏi hàng đợi")
    cache.delete_events_by_ids([e["id"] for e in batch])
    rest = cache.pop_pending_events()
    check(
        len(rest) == 1 and rest[0]["target_name"] == "site2.com",
        "delete_events_by_ids() chỉ xóa đúng các sự kiện đã gửi",
    )


# ==============================================================================
def main():
    allow_gui = "--no-gui" not in sys.argv
    tmp_dir = tempfile.mkdtemp(prefix="ogk_stage2_")
    print(f"OpenGuard Kids - Kiểm thử nghiệm thu Giai đoạn 2 (DB tạm: {tmp_dir})")
    try:
        run_test(
            "Test 1: Lưu chính sách & Khung giờ cấm qua đêm", test_1_policy_and_schedule, tmp_dir
        )
        run_test("Test 2: UDP DNS Proxy & Cooldown chống spam", test_2_dns_proxy, tmp_dir)
        run_test(
            "Test 3: Tự động tắt app bị cấm & ghi hàng đợi", test_3_app_blocking, tmp_dir, allow_gui
        )
        run_test(
            "Test 4: Đếm giờ monotonic & lưu trạng thái", test_4_screentime_persistence, tmp_dir
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("\n================ TỔNG KẾT ================")
    for name, status, note in RESULTS:
        print(f"[{status}] {name}" + (f"  ({note})" if note else ""))
    failed = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
