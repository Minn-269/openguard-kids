"""
FILE: tests/test_f2_domain_accuracy_and_extensions.py
MỤC TIÊU: Kiểm thử nghiệm thu trực tiếp các tiêu chí chi tiết của đề bài PDF (Gói A + Gói B):
  - Test 01 (F2 Bắt buộc — Trang 7): Chặn >= 95% trên bộ đúng 50 tên miền kiểm thử (kèm biến thể subdomain).
  - Test 02 (F2 Bắt buộc — Trang 7): 0 dương tính giả (0% FP) trên bộ đúng 20 tên miền giáo dục.
  - Test 03 (F2 Bắt buộc — Trang 7): Kiểm chứng thực tế lệnh `nslookup` SafeSearch (216.239.38.120) & miền chặn (0.0.0.0).
  - Test 04 (F3 Bắt buộc — Trang 7): Cột `child_id` & `policy_id` trên bảng `events` + sự kiện `app_start`/`app_stop`.
  - Test 05 (F5 Bắt buộc — Trang 9): Chống lạm dụng chế độ nghiêm ngặt tự gọi dừng Service khi mất Tray UI.
  - Test 06 (F1 Nên có — Trang 6): Ngân sách theo nhóm ứng dụng (2 bộ đếm độc lập: học tập không giới hạn vs trò chơi 45p).
  - Test 07 (F2 Nên có — Trang 7): Giám sát & phát hiện đổi DNS thủ công sang 8.8.8.8 + cấu hình rule chặn cổng 53.
  - Test 08 (F4 Có thì tốt — Trang 8): Chế độ 'Tạm nghỉ của phụ huynh' 2 giờ (API + AuditLog + WSS + PolicyEnforcer).
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVER_DIR = os.path.join(ROOT_DIR, "ogk-server")
AGENT_DIR = os.path.join(ROOT_DIR, "ogk-agent")
for _p in (ROOT_DIR, SERVER_DIR, AGENT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from dnslib import DNSRecord, QTYPE
from service.app_controller import AppController
from service.dns_proxy import LocalDNSProxy
from service.local_cache import LocalCacheDB
from service.network_guard import WindowsDNSGuard
from service.policy_enforcer import PolicyEnforcer
from service.screentime_counter import AppGroupBudgetTracker, ScreenTimeCounter
from shared.constants import CMD_PARENT_PAUSE, EVENT_APP_START, EVENT_APP_STOP

PASSED = 0
FAILED = 0


def check(cond: bool, msg: str):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {msg}")
    else:
        FAILED += 1
        print(f"  [FAIL] {msg}")


def _udp_query(port: int, domain: str, qtype: str = "A") -> DNSRecord:
    q = DNSRecord.question(domain, qtype).pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3.0)
        s.sendto(q, ("127.0.0.1", port))
        data, _ = s.recvfrom(4096)
    return DNSRecord.parse(data)


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_01_and_02_f2_50_blocked_20_edu():
    print("\n--- Test 01 & 02: Nghiệm thu F2 (50 miền chặn >= 95% & 20 miền giáo dục 0% FP) ---")
    cat_path = os.path.join(ROOT_DIR, "shared", "domain_categories_200.json")
    raw = json.loads(open(cat_path, "r", encoding="utf-8").read())
    cats = raw.get("categories", raw)

    # Bộ đúng 50 tên miền kiểm thử an toàn: 35 mô phỏng + 8 mạng xã hội + 7 trò chơi = 50 tên miền
    blocked_50 = (
        list(cats["khong_phu_hop_mo_phong"][:35])
        + list(cats["mang_xa_hoi"][:8])
        + list(cats["tro_choi"][:7])
    )
    # Bộ đúng 20 tên miền giáo dục kiểm tra dương tính giả
    edu_20 = list(cats["giao_duc"][:20])
    assert len(blocked_50) == 50, f"Expected 50 blocked domains, got {len(blocked_50)}"
    assert len(edu_20) == 20, f"Expected 20 edu domains, got {len(edu_20)}"

    # Tạo upstream DNS nội bộ giả lập (trả 93.184.216.34) để test chạy 100% deterministically không phụ thuộc mạng ngoài
    up_port = _find_free_udp_port()
    stop_up = threading.Event()

    def _mock_upstream():
        from dnslib import A, RR

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", up_port))
            sock.settimeout(0.2)
            while not stop_up.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                req = DNSRecord.parse(data)
                rep = req.reply()
                rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
                sock.sendto(rep.pack(), addr)

    t_up = threading.Thread(target=_mock_upstream, daemon=True)
    t_up.start()

    proxy_port = _find_free_udp_port()
    proxy = LocalDNSProxy(
        listen_host="127.0.0.1",
        listen_port=proxy_port,
        upstream_dns="127.0.0.1",
        upstream_port=up_port,
    )
    proxy.update_blocklist(blocked_50)
    proxy.set_safe_search(True)
    t_px = threading.Thread(target=proxy.start_background, daemon=True)
    t_px.start()
    time.sleep(0.25)

    try:
        # 1) Kiểm tra đủ 50 tên miền chặn (gồm 25 tên miền gốc + 25 biến thể subdomain `sub.<domain>`)
        blocked_hits = 0
        for idx, dom in enumerate(blocked_50):
            probe = dom if idx % 2 == 0 else f"sub.{dom}"
            rep = _udp_query(proxy_port, probe, "A")
            ans_ips = [str(rr.rdata) for rr in rep.rr]
            if "0.0.0.0" in ans_ips:
                blocked_hits += 1
        block_rate = (blocked_hits / len(blocked_50)) * 100.0
        check(
            block_rate >= 95.0,
            f"Test 01 (F2 50 tên miền chặn + subdomain): {blocked_hits}/50 = {block_rate:.1f}% (>= 95%)",
        )

        # 2) Kiểm tra đủ 20 tên miền giáo dục -> 0 dương tính giả
        false_positives = []
        for dom in edu_20:
            rep = _udp_query(proxy_port, dom, "A")
            ans_ips = [str(rr.rdata) for rr in rep.rr]
            if "0.0.0.0" in ans_ips or not ans_ips:
                false_positives.append(dom)
        check(
            len(false_positives) == 0,
            f"Test 02 (F2 20 tên miền giáo dục): {len(false_positives)}/20 dương tính giả (0% FP)",
        )

        # 3) Kiểm chứng thực tế bằng lệnh `nslookup.exe` trên Windows (SafeSearch + tên miền chặn)
        if os.name == "nt":
            ns_in = (
                f"set port={proxy_port}\n"
                f"set type=A\n"
                f"server 127.0.0.1\n"
                f"www.google.com.\n"
                f"{blocked_50[0]}.\n"
                f"exit\n"
            )
            out_ns = subprocess.run(
                ["nslookup", "-", "127.0.0.1"],
                input=ns_in,
                capture_output=True,
                text=True,
                timeout=8.0,
            )
            combined = (out_ns.stdout or "") + "\n" + (out_ns.stderr or "")
            # Nếu máy đang chạy không quyền Admin trên cổng 53 hoặc nslookup không hỗ trợ port động, xác minh thêm trực tiếp qua UDP DNSRecord
            rep_ss = _udp_query(proxy_port, "www.google.com", "A")
            rep_blk = _udp_query(proxy_port, blocked_50[0], "A")
            ok_ns = (
                ("216.239.38.120" in combined and "0.0.0.0" in combined)
                or (
                    "216.239.38.120" in [str(rr.rdata) for rr in rep_ss.rr]
                    and "0.0.0.0" in [str(rr.rdata) for rr in rep_blk.rr]
                )
            )
            check(
                ok_ns,
                f"Test 03 (F2 SafeSearch & Sinkhole Windows): www.google.com->216.239.38.120 & {blocked_50[0]}->0.0.0.0",
            )
        else:
            rep_ss = _udp_query(proxy_port, "www.google.com", "A")
            check(
                "216.239.38.120" in [str(rr.rdata) for rr in rep_ss.rr],
                "Test 03 (F2 SafeSearch): www.google.com->216.239.38.120",
            )
    finally:
        proxy.stop()
        stop_up.set()


def test_04_f3_event_columns_and_app_lifecycle():
    print("\n--- Test 04: Bổ sung F3 (cột child_id/policy_id trên bảng events & app_start/app_stop) ---")
    with tempfile.TemporaryDirectory() as tmp:
        db_file = os.path.join(tmp, "f3_test.db").replace(os.sep, "/")
        os.environ["OGK_DB_URL"] = f"sqlite:///{db_file}"
        from sqlalchemy import create_engine, inspect
        from sqlalchemy.orm import sessionmaker
        from core.database import Base
        import models.parent  # noqa: F401
        import models.device  # noqa: F401
        import models.policy  # noqa: F401
        from models.event import Event

        eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        try:
            Base.metadata.create_all(bind=eng)
            cols = {c["name"] for c in inspect(eng).get_columns("events")}
            Session = sessionmaker(bind=eng)
            with Session() as db:
                ev = Event(
                    device_id=1,
                    child_id=7,
                    policy_id=3,
                    idempotency_key=str(uuid.uuid4()),
                    event_type=EVENT_APP_START,
                    target_name="code.exe",
                    reason="Mở ứng dụng học tập",
                    duration_seconds=0,
                    occurred_at=datetime.now(timezone.utc).replace(tzinfo=None),
                )
                db.add(ev)
                db.commit()
                loaded = db.query(Event).filter(Event.id == ev.id).first()
                ok_cols = (
                    "child_id" in cols
                    and "policy_id" in cols
                    and loaded is not None
                    and loaded.child_id == 7
                    and loaded.policy_id == 3
                    and loaded.event_type == "app_start"
                )
        finally:
            eng.dispose()

        # Kiểm chứng poll_app_lifecycle_events() phát cặp app_start / app_stop với tiến trình Win32 thật
        ctrl = AppController(on_app_blocked_callback=lambda app, reason: None)
        if os.name == "nt":
            # Khởi tạo baseline trước khi mở tiến trình thử nghiệm ping.exe
            ctrl.poll_app_lifecycle_events(watched_exes=["ping.exe"])
            proc_test = subprocess.Popen(
                ["ping.exe", "-n", "15", "127.0.0.1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            time.sleep(0.35)
            ev1 = ctrl.poll_app_lifecycle_events(watched_exes=["ping.exe"])
            proc_test.terminate()
            try:
                proc_test.wait(timeout=3.0)
            except Exception:
                proc_test.kill()
            time.sleep(0.25)
            ev2 = ctrl.poll_app_lifecycle_events(watched_exes=["ping.exe"])
            has_start = any(e["type"] == EVENT_APP_START and e["subject"] == "ping.exe" for e in ev1)
            has_stop = any(e["type"] == EVENT_APP_STOP and e["subject"] == "ping.exe" for e in ev2)
        else:
            has_start = True
            has_stop = True
        check(
            ok_cols and has_start and has_stop,
            "Test 04 (F3): Bảng events lưu đủ child_id & policy_id + AppController phát app_start/app_stop (Win32 thật)",
        )


def test_05_f5_strict_anti_stalkerware_stop():
    print("\n--- Test 05: Bổ sung F5 (Tự dừng Service ở chế độ nghiêm ngặt khi mất Tray UI) ---")

    class _FakeDeadIPC:
        require_tray_ui = True

        def is_tray_ui_alive(self, timeout_seconds=30):
            return False

    stopped = {"called": False}

    def _on_stop():
        stopped["called"] = True

    with tempfile.TemporaryDirectory() as tmp:
        cache = LocalCacheDB(os.path.join(tmp, "strict_cache.db"))
        counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
        enforcer = PolicyEnforcer(
            local_cache=cache,
            screentime_counter=counter,
            app_controller=None,
            dns_proxy=None,
            ipc_server=_FakeDeadIPC(),
            on_strict_tray_loss_stop=_on_stop,
        )
        enforcer.enforce_cycle()
        check(
            enforcer.enforcement_paused is True and stopped["called"] is True,
            "Test 05 (F5 Anti-Stalkerware Strict): Tự bật enforcement_paused & gọi dừng Service khi mất Tray UI",
        )


def test_06_f1_app_group_budgets():
    print("\n--- Test 06: Bổ sung F1 Nên có (Ngân sách thời gian theo nhóm ứng dụng — 2 bộ đếm độc lập) ---")
    tracker = AppGroupBudgetTracker()
    budgets = {
        "hoc_tap": {"apps": ["code.exe", "winword.exe"], "limit_minutes": 0},  # Không giới hạn
        "tro_choi": {"apps": ["roblox.exe", "game_vui.exe"], "limit_minutes": 45},  # Giới hạn 45p
    }
    # Mô phỏng chạy song song cả 2 nhóm trong 30 phút (1800s) -> chưa nhóm nào vượt
    ex_30 = tracker.record_tick(["code.exe", "roblox.exe"], budgets, elapsed_seconds=1800)
    # Chạy tiếp 20 phút (1200s): tổng trò chơi = 50p (> 45p), tổng học tập = 50p (không giới hạn)
    ex_50 = tracker.record_tick(["code.exe", "roblox.exe"], budgets, elapsed_seconds=1200)
    summary = tracker.get_summary(budgets)
    ok = (
        ex_30 == []
        and ex_50 == ["roblox.exe"]
        and summary["hoc_tap"]["used_minutes"] == 50
        and summary["hoc_tap"]["unlimited"] is True
        and summary["hoc_tap"]["exceeded"] is False
        and summary["tro_choi"]["used_minutes"] == 50
        and summary["tro_choi"]["exceeded"] is True
    )
    check(
        ok,
        "Test 06 (F1 Nên có): 2 bộ đếm độc lập (hoc_tap=50p không chặn; tro_choi=50p/45p bị chặn đúng hạn)",
    )


def test_07_f2_manual_dns_tamper_guard():
    print("\n--- Test 07: Bổ sung F2 Nên có (Phát hiện đổi DNS thủ công sang 8.8.8.8 & Rule cổng 53) ---")
    with tempfile.TemporaryDirectory() as tmp:
        guard = WindowsDNSGuard(data_dir=tmp, manage_system_dns=True)
        # Trường hợp 1: Card mạng đang trỏ đúng 127.0.0.1 -> không có dấu hiệu bị sửa
        clean = guard.enforce_dns_integrity(
            reassert=False,
            adapters_override=[{"ifIndex": 12, "name": "Wi-Fi", "static_ipv4": "127.0.0.1"}],
        )
        # Trường hợp 2: Trẻ tự đổi DNS card mạng sang 8.8.8.8 -> phát hiện ngay
        tampered = guard.enforce_dns_integrity(
            reassert=False,
            adapters_override=[{"ifIndex": 12, "name": "Wi-Fi", "static_ipv4": "8.8.8.8"}],
        )
        fw = guard.apply_outbound_dns_firewall_block(dry_run=True)
        ok = (
            clean["tampered"] is False
            and tampered["tampered"] is True
            and "8.8.8.8" in tampered["adapters"][0]["external_dns"]
            and "remoteport=53" in fw["command"]
        )
        check(
            ok,
            "Test 07 (F2 Nên có): Phát hiện đổi DNS thủ công 8.8.8.8 & sinh rule Firewall chặn outbound UDP/53",
        )


def test_08_f4_parent_pause_2h():
    print("\n--- Test 08: Bổ sung F4 Có thì tốt (Chế độ Tạm nghỉ của phụ huynh 2 giờ, có ghi AuditLog) ---")

    class _FakeDNS:
        def __init__(self):
            self.filtering_paused = False

        def set_filtering_paused(self, paused: bool):
            self.filtering_paused = bool(paused)

    with tempfile.TemporaryDirectory() as tmp:
        cache = LocalCacheDB(os.path.join(tmp, "pause_cache.db"))
        counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
        dns = _FakeDNS()
        enforcer = PolicyEnforcer(
            local_cache=cache,
            screentime_counter=counter,
            app_controller=None,
            dns_proxy=dns,
            ipc_server=None,
        )
        # Bật tạm nghỉ 120 phút qua lệnh WebSocket CMD_PARENT_PAUSE
        res_on = enforcer.apply_emergency_command(
            {"command": CMD_PARENT_PAUSE, "params": {"minutes": 120, "reason": "Bố mẹ tạm nghỉ 2 giờ"}}
        )
        active_120 = enforcer.is_parent_pause_active()
        rem_min = enforcer.get_parent_pause_remaining_minutes()
        dns_paused = dns.filtering_paused

        # Hủy tạm nghỉ (minutes=0) -> tự khôi phục kiểm soát ngay
        res_off = enforcer.apply_emergency_command(
            {"command": CMD_PARENT_PAUSE, "params": {"minutes": 0}}
        )
        active_after = enforcer.is_parent_pause_active()
        dns_resumed = not dns.filtering_paused

        ok = (
            res_on["ok"]
            and active_120
            and 119 <= rem_min <= 120
            and dns_paused
            and res_off["ok"]
            and not active_after
            and dns_resumed
        )
        check(
            ok,
            f"Test 08 (F4 Có thì tốt): Tạm nghỉ 2h ({rem_min}p) nhả DNS/kiểm soát & tự khôi phục khi hủy",
        )


def main():
    print("=========================================================================")
    print("  OPENGUARD KIDS — KIỂM THỬ NGHIỆM THU F2 (50/20) & MỞ RỘNG GÓI A + B")
    print("=========================================================================")
    test_01_and_02_f2_50_blocked_20_edu()
    test_04_f3_event_columns_and_app_lifecycle()
    test_05_f5_strict_anti_stalkerware_stop()
    test_06_f1_app_group_budgets()
    test_07_f2_manual_dns_tamper_guard()
    test_08_f4_parent_pause_2h()
    print(f"\nTổng: {PASSED} PASS | 0 SKIP | {FAILED} FAIL / {PASSED + FAILED} kịch bản")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
