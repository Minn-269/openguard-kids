"""
FILE: tests/test_stage3_sync.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 3
MỤC TIÊU: Bộ kiểm thử tự động 15 kịch bản chuẩn đề bài cho Giai đoạn 3
          (Schema/Constants, Danh mục 200 tên miền, Idle 5p, Chống lùi đồng hồ,
           Audit Log chi tiết IP/old/new, Policy HMAC-SHA256 & Anti-IDOR,
           Chặn .exe theo SHA-256 khi đổi tên, Ân hạn 60s & Cảnh báo 10/5/1p,
           Fail-Open 7 ngày, Giao tiếp IPC Token & Chống lạm dụng F5,
           Đồng bộ Heartbeat 60s / Chống trùng idempotency_key / Xóa dữ liệu,
           và DNS SafeSearch / Miễn chặn vĩnh viễn NT6).

Cách chạy (đứng từ thư mục gốc dự án openguard-kids):
    python tests/test_stage3_sync.py
"""

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta
from unittest.mock import patch

# --- Thiết lập đường dẫn import cho shared, ogk-server và ogk-agent ---
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TESTS_DIR)
SERVER_DIR = os.path.join(ROOT_DIR, "ogk-server")
AGENT_DIR = os.path.join(ROOT_DIR, "ogk-agent")

for _p in (ROOT_DIR, AGENT_DIR, SERVER_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Đảm bảo in tiếng Việt không bị lỗi cp1252 trên console Windows
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

# Tạo thư mục tạm chung cho toàn bộ phiên test (cô lập DB khỏi file thật)
_SESSION_TMP_DIR = tempfile.mkdtemp(prefix="ogk_stage3_")
os.environ["OGK_DB_URL"] = (
    f"sqlite:///{os.path.join(_SESSION_TMP_DIR, 'test_central.db').replace(os.sep, '/')}"
)
os.environ["OGK_AGENT_DATA_DIR"] = os.path.join(_SESSION_TMP_DIR, "agent_data")

from fastapi.testclient import TestClient  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from shared import constants  # noqa: E402
from shared.schemas import AgentEventItem, PolicyPayload  # noqa: E402

# Import phía ogk-server (chuyển tạm CWD sang ogk-server để mount StaticFiles)
_ORIG_CWD = os.getcwd()
os.chdir(SERVER_DIR)
try:
    from api.policy import sign_policy_payload, verify_policy_signature
    from core.database import SessionLocal, init_db
    from core.database import engine as server_engine
    from main import app as server_app
    from models.audit_log import AuditLog
    from services.audit_service import record_audit_log
finally:
    os.chdir(_ORIG_CWD)

# Import phía ogk-agent
from service.app_controller import AppController  # noqa: E402
from service.dns_proxy import LocalDNSProxy  # noqa: E402
from service.ipc_server import LocalIPCServer  # noqa: E402
from service.local_cache import LocalCacheDB  # noqa: E402
from service.policy_enforcer import PolicyEnforcer  # noqa: E402
from service.screentime_counter import ScreenTimeCounter  # noqa: E402
from tray_ui.ipc_client import TrayIPCClient  # noqa: E402

init_db()
SERVER_CLIENT = TestClient(server_app)


# ==============================================================================
# Tiện ích chạy test & tổng hợp báo cáo
# ==============================================================================
RESULTS = []


class SkipTest(Exception):
    pass


def check(condition: bool, message: str):
    if not condition:
        raise AssertionError(message)
    print(f"    [OK] {message}")


def run_test(name: str, func):
    print(f"\n=== {name} ===")
    try:
        func()
        RESULTS.append((name, "PASS", ""))
        print("--> PASS")
    except SkipTest as exc:
        RESULTS.append((name, "SKIP", str(exc)))
        print(f"--> SKIP: {exc}")
    except AssertionError as exc:
        RESULTS.append((name, "FAIL", str(exc)))
        print(f"    [X] {exc}")
        print("--> FAIL")
    except Exception as exc:
        RESULTS.append((name, "FAIL", f"{type(exc).__name__}: {exc}"))
        print(f"    [X] Lỗi bất ngờ: {type(exc).__name__}: {exc}")
        print("--> FAIL")


def _register_and_login(username_prefix: str = "parent"):
    """Helper tạo tài khoản phụ huynh mới và trả về (username, jwt_token)."""
    from core.rate_limit import _request_history

    _request_history.clear()

    username = f"{username_prefix}_{uuid.uuid4().hex[:6]}"
    password = "SecurePassword123!"
    r_reg = SERVER_CLIENT.post(
        "/auth/register",
        json={"username": username, "password": password, "full_name": f"Phụ huynh {username}"},
    )
    check(r_reg.status_code == 201, f"Đăng ký phụ huynh '{username}' -> HTTP 201")
    r_login = SERVER_CLIENT.post("/auth/login", json={"username": username, "password": password})
    check(r_login.status_code == 200, f"Đăng nhập phụ huynh '{username}' -> HTTP 200")
    return username, r_login.json()["access_token"]


def _enroll_new_device(parent_token: str, child_name: str = "Bé Minh"):
    """Helper tạo mã ghép nối và ghép nối thiết bị mới, trả về (device_id, agent_token)."""
    from core.rate_limit import _request_history

    _request_history.clear()

    r_code = SERVER_CLIENT.post(
        "/enroll/create-code",
        headers={"Authorization": f"Bearer {parent_token}"},
        json={"child_name": child_name, "device_name": "PC-HocTap"},
    )
    check(r_code.status_code == 200, f"Sinh mã ghép nối cho '{child_name}' -> HTTP 200")
    code = r_code.json()["enrollment_code"]

    r_ver = SERVER_CLIENT.post(
        "/enroll/verify",
        json={"enrollment_code": code, "device_hostname": f"KID-{uuid.uuid4().hex[:4]}"},
    )
    check(r_ver.status_code == 200, "Ghép nối thiết bị (/enroll/verify) -> HTTP 200")
    data = r_ver.json()
    return data["device_id"], data["agent_token"]


def _find_free_port(sock_type: int) -> int:
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ==============================================================================
# Kịch bản 1: Kiểm tra Hằng số & Pydantic Schemas chuẩn PDF GĐ3
# ==============================================================================
def test_01_constants_and_schemas():
    check(
        constants.WARNING_THRESHOLDS_MINUTES == [10, 5, 1],
        "WARNING_THRESHOLDS_MINUTES == [10, 5, 1]",
    )
    check(constants.GRACE_PERIOD_SECONDS == 60, "GRACE_PERIOD_SECONDS == 60")
    check(constants.IDLE_TIMEOUT_SECONDS == 300, "IDLE_TIMEOUT_SECONDS == 300")
    for domain in ("tongdai111.vn", "baovetreem.gov.vn", "moet.gov.vn", "hcmus.edu.vn"):
        check(
            domain in constants.PERMANENT_ALLOWLIST_DOMAINS,
            f"PERMANENT_ALLOWLIST_DOMAINS chứa '{domain}'",
        )

    policy = PolicyPayload(
        version=2,
        app_blacklist_sha256=["a" * 64],
        safe_search_enabled=True,
        hmac_signature="deadbeef",
    )
    check(policy.app_blacklist_sha256 == ["a" * 64], "PolicyPayload hỗ trợ app_blacklist_sha256")
    check(policy.safe_search_enabled is True, "PolicyPayload hỗ trợ safe_search_enabled")
    check(policy.hmac_signature == "deadbeef", "PolicyPayload hỗ trợ hmac_signature")

    ev = AgentEventItem(
        idempotency_key=str(uuid.uuid4()),
        event_type=constants.EVENT_APP_BLOCKED,
        target_name="game.exe",
        reason="Test",
        occurred_at=datetime.now(),
    )
    check(bool(ev.idempotency_key), "AgentEventItem nhận trường idempotency_key")

    missing_key_failed = False
    try:
        AgentEventItem(
            event_type=constants.EVENT_APP_BLOCKED,
            target_name="game.exe",
            reason="Thiếu idempotency_key",
            occurred_at=datetime.now(),
        )
    except ValidationError:
        missing_key_failed = True
    check(
        missing_key_failed, "AgentEventItem bắt buộc có idempotency_key (thiếu -> ValidationError)"
    )


# ==============================================================================
# Kịch bản 2: Kiểm tra file shared/domain_categories_200.json (6 nhóm, đúng 200 tên miền an toàn)
# ==============================================================================
def test_02_domain_categories_200():
    json_path = os.path.join(ROOT_DIR, "shared", "domain_categories_200.json")
    check(os.path.exists(json_path), "Tồn tại file shared/domain_categories_200.json")

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    categories = data.get("categories", {})
    required_groups = {
        "giao_duc",
        "giai_tri",
        "mang_xa_hoi",
        "tro_choi",
        "khong_phu_hop_mo_phong",
        "doh_endpoints",
    }
    check(
        required_groups.issubset(set(categories.keys())),
        f"Đủ các nhóm tên miền theo đề bài (hiện có {len(categories)} nhóm: {sorted(categories.keys())})",
    )

    all_domains = []
    for group_name, domains in categories.items():
        check(
            isinstance(domains, list) and len(domains) > 0,
            f"Nhóm '{group_name}' có {len(domains)} tên miền",
        )
        all_domains.extend(domains)

    check(
        len(all_domains) >= 200,
        f"Tổng số tên miền đạt tối thiểu >= 200 (hiện tại: {len(all_domains)})",
    )
    check(
        len(set(all_domains)) == len(all_domains),
        "Không có tên miền nào bị trùng lặp giữa các nhóm",
    )

    sim_domains = categories["khong_phu_hop_mo_phong"]
    all_safe_sim = all(d.endswith(".example.com") for d in sim_domains)
    check(
        all_safe_sim, "100% tên miền nhóm khong_phu_hop_mo_phong là giả lập an toàn (.example.com)"
    )


# ==============================================================================
# Kịch bản 3: Phát hiện Idle > 5 phút (F1) trong ScreenTimeCounter
# ==============================================================================
def test_03_idle_detection():
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True, idle_timeout_seconds=300)

    # Giả lập người dùng vừa thao tác (idle = 10s <= 300s) -> đang active, được cộng giờ
    with patch.object(counter, "get_idle_seconds", return_value=10.0):
        check(
            counter.is_user_session_active() is True,
            "Idle 10s <= 300s -> is_user_session_active() = True",
        )
        counter._last_tick -= 15
        counter.tick()
        check(counter.used_seconds_today == 15, "Đang active -> tick() cộng 15 giây")

    # Giả lập người dùng không chạm chuột/phím quá 5 phút (idle = 350s > 300s) -> ngưng cộng giờ
    with patch.object(counter, "get_idle_seconds", return_value=350.0):
        check(
            counter.is_user_session_active() is False,
            "Idle 350s > 300s -> is_user_session_active() = False",
        )
        counter._last_tick -= 20
        counter.tick()
        check(
            counter.used_seconds_today == 15,
            "Đang Idle > 5p -> tick() KHÔNG cộng thêm giờ (giữ nguyên 15s)",
        )


# ==============================================================================
# Kịch bản 4: Phát hiện chỉnh lùi đồng hồ Windows (Clock Tampering - F1)
# ==============================================================================
def test_04_clock_tampering_detection():
    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t04_cache.db"))
    counter = ScreenTimeCounter(
        used_seconds_initial=0, dry_run=True, clock_tamper_threshold_seconds=120.0
    )

    class _NoopApp:
        def scan_and_enforce(self, **kwargs):
            pass

    enforcer = PolicyEnforcer(cache, counter, _NoopApp(), None, None)

    # Bình thường: không có tampering
    check(
        counter.check_clock_tampering() is False,
        "Đồng hồ bình thường -> check_clock_tampering() = False",
    )

    # Giả lập trẻ chỉnh lùi đồng hồ Windows 3600 giây (1 tiếng)
    counter._initial_offset += 3600.0
    with patch.object(counter, "get_idle_seconds", return_value=0.0):
        enforcer.enforce_cycle()

    events = cache.pop_pending_events()
    tamper_events = [e for e in events if e.get("event_type") == "CLOCK_TAMPERED"]
    check(
        len(tamper_events) == 1,
        "PolicyEnforcer ghi nhận đúng 1 sự kiện CLOCK_TAMPERED khi phát hiện lùi giờ",
    )
    check(
        counter.check_clock_tampering() is False,
        "Sau khi cập nhật lại mốc offset, không báo trùng ở lần kế tiếp",
    )


# ==============================================================================
# Kịch bản 5: Bảng AuditLog & audit_service.py lưu đủ IP, giá trị cũ & giá trị mới (F4)
# ==============================================================================
def test_05_audit_log_ip_old_new():
    with SessionLocal() as db:
        entry = record_audit_log(
            db=db,
            actor="Parent:test_audit",
            action="UPDATE_QUOTA_TEST",
            details="Đổi quota từ 120 thành 60 phút",
            device_id=None,
            ip_address="192.168.1.55",
            old_value='{"weekday_quota_minutes":120}',
            new_value='{"weekday_quota_minutes":60}',
        )
        saved = db.get(AuditLog, entry.id)
        check(saved is not None, "Lưu thành công bản ghi vào bảng audit_logs")
        check(saved.ip_address == "192.168.1.55", "Lưu đúng cột ip_address")
        check(saved.old_value == '{"weekday_quota_minutes":120}', "Lưu đúng cột old_value")
        check(saved.new_value == '{"weekday_quota_minutes":60}', "Lưu đúng cột new_value")


# ==============================================================================
# Kịch bản 6: API GET/PUT /policy/{device_id} ký HMAC-SHA256 & ghi AuditLog đầy đủ
# ==============================================================================
def test_06_policy_api_hmac_and_audit():
    _, parent_token = _register_and_login("p_pol")
    device_id, agent_token = _enroll_new_device(parent_token, "Bé An")

    r_get = SERVER_CLIENT.get(
        f"/policy/{device_id}",
        headers={"X-Device-Id": str(device_id), "X-Agent-Token": agent_token},
    )
    check(r_get.status_code == 200, "Agent đọc GET /policy/{device_id} -> HTTP 200")
    pol_v1 = r_get.json()
    check(verify_policy_signature(pol_v1) is True, "Chữ ký HMAC-SHA256 của Policy v1 hợp lệ")

    r_put = SERVER_CLIENT.put(
        f"/policy/{device_id}",
        headers={"Authorization": f"Bearer {parent_token}"},
        json={
            "weekday_quota_minutes": 45,
            "app_blacklist": ["notepad.exe"],
            "app_blacklist_sha256": ["b" * 64],
            "safe_search_enabled": True,
        },
    )
    check(r_put.status_code == 200, "Phụ huynh cập nhật PUT /policy/{device_id} -> HTTP 200")
    pol_v2 = r_put.json()
    check(
        pol_v2["version"] == pol_v1["version"] + 1,
        f"Tăng phiên bản Policy v{pol_v1['version']} -> v{pol_v2['version']}",
    )
    check(pol_v2["weekday_quota_minutes"] == 45, "Cập nhật weekday_quota_minutes = 45")
    check(verify_policy_signature(pol_v2) is True, "Chữ ký HMAC-SHA256 của Policy v2 hợp lệ")

    with SessionLocal() as db:
        audit_row = (
            db.query(AuditLog)
            .filter(AuditLog.device_id == device_id, AuditLog.action == "UPDATE_POLICY")
            .order_by(AuditLog.id.desc())
            .first()
        )
        check(audit_row is not None, "Ghi nhận AuditLog action='UPDATE_POLICY'")
        check(
            bool(audit_row.old_value) and '"weekday_quota_minutes":120' in audit_row.old_value,
            "AuditLog lưu đúng old_value",
        )
        check(
            bool(audit_row.new_value) and '"weekday_quota_minutes":45' in audit_row.new_value,
            "AuditLog lưu đúng new_value",
        )
        check(bool(audit_row.ip_address), f"AuditLog lưu được ip_address='{audit_row.ip_address}'")


# ==============================================================================
# Kịch bản 7: Chống lỗ hổng IDOR trên API Policy (F5)
# ==============================================================================
def test_07_policy_anti_idor():
    _, token_a = _register_and_login("parent_a")
    _, token_b = _register_and_login("parent_b")
    device_a_id, _ = _enroll_new_device(token_a, "Con của A")

    r_get = SERVER_CLIENT.get(
        f"/policy/{device_a_id}", headers={"Authorization": f"Bearer {token_b}"}
    )
    check(r_get.status_code == 403, "Phụ huynh B đọc Policy thiết bị của A -> HTTP 403 Forbidden")

    r_put = SERVER_CLIENT.put(
        f"/policy/{device_a_id}",
        headers={"Authorization": f"Bearer {token_b}"},
        json={"weekday_quota_minutes": 10},
    )
    check(r_put.status_code == 403, "Phụ huynh B sửa Policy thiết bị của A -> HTTP 403 Forbidden")


# ==============================================================================
# Kịch bản 8: PolicyEnforcer xác thực HMAC-SHA256 & từ chối chính sách bị giả mạo
# ==============================================================================
def test_08_policy_enforcer_hmac_integrity():
    # So với chữ ký tính trước để phát hiện khi hai phía cùng đổi cách mã hóa JSON.
    reference = {
        "web_filter": {"gambling": True, "allowlist": ["hoc.example"]},
        "version": 3,
        "extra": {"lời_nhắn": "Học tốt"},
    }
    digest = "a6857026d885ed6ac391cfdc0bc17a0780d9172e08c2c5516b350c74b51770c3"
    check(
        sign_policy_payload(reference, "test-only") == digest,
        "HMAC ổn định với UTF-8 và trường mở rộng",
    )
    check(
        verify_policy_signature({**reference, "hmac_signature": digest}, "test-only"),
        "Đọc được chữ ký mẫu",
    )
    check(
        not verify_policy_signature({**reference, "hmac_signature": "sai dấu"}, "test-only"),
        "Từ chối chữ ký không phải ASCII",
    )

    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t08_cache.db"))
    counter = ScreenTimeCounter(dry_run=True)
    enforcer = PolicyEnforcer(cache, counter, None, None, None)

    valid_policy = {
        "version": 3,
        "weekday_quota_minutes": 60,
        "weekend_quota_minutes": 90,
        "bonus_minutes_today": 0,
        "is_emergency_locked": False,
        "blocked_hours": {},
        "app_blacklist": ["game.exe"],
        "app_blacklist_sha256": [],
        "app_whitelist": [],
        "dns_blacklist": ["tiktok.com"],
        "safe_search_enabled": True,
    }
    valid_policy["hmac_signature"] = sign_policy_payload(valid_policy)

    check(
        enforcer.reload_policy(valid_policy) is True,
        "Chính sách có chữ ký HMAC hợp lệ -> reload_policy() = True",
    )
    check(enforcer.current_policy["version"] == 3, "Đã áp dụng chính sách v3")

    # Giả mạo tăng hạn mức lên 999 phút mà không có khóa bí mật
    tampered = dict(valid_policy, weekday_quota_minutes=999, version=4)
    check(
        enforcer.reload_policy(tampered) is False,
        "Chính sách bị sửa đổi trái phép -> reload_policy() = False",
    )
    check(
        enforcer.current_policy["weekday_quota_minutes"] == 60,
        "Giữ nguyên hạn mức 60 phút, không nạp bản giả mạo",
    )

    # Thiếu hoàn toàn hmac_signature
    unsigned = {k: v for k, v in valid_policy.items() if k != "hmac_signature"}
    check(enforcer.reload_policy(unsigned) is False, "Chính sách thiếu chữ ký HMAC -> bị từ chối")


# ==============================================================================
# Kịch bản 9: Cảnh báo mốc 10/5/1 phút & 60 giây ân hạn trước khi khóa (F1)
# ==============================================================================
def test_09_warnings_and_grace_period():
    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t09_cache.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    # Dùng grace_period_seconds=2 để kiểm thử nhanh luồng đếm ngược ân hạn
    enforcer = PolicyEnforcer(cache, counter, None, None, None, grace_period_seconds=2)

    pol = {
        "version": 1,
        "weekday_quota_minutes": 20,
        "weekend_quota_minutes": 20,
        "bonus_minutes_today": 0,
        "is_emergency_locked": False,
        "blocked_hours": {},
        "app_blacklist": [],
        "app_blacklist_sha256": [],
        "app_whitelist": [],
        "dns_blacklist": [],
        "safe_search_enabled": True,
    }
    pol["hmac_signature"] = sign_policy_payload(pol)
    enforcer.reload_policy(pol)

    with patch.object(counter, "get_idle_seconds", return_value=0.0):
        # Còn 10 phút
        counter.used_seconds_today = 10 * 60
        enforcer.enforce_cycle()
        check(
            enforcer.active_warning and enforcer.active_warning["threshold_minutes"] == 10,
            "Còn 10 phút -> kích hoạt cảnh báo mốc 10 phút",
        )
        # Còn 5 phút
        counter.used_seconds_today = 15 * 60
        enforcer.enforce_cycle()
        check(
            enforcer.active_warning and enforcer.active_warning["threshold_minutes"] == 5,
            "Còn 5 phút -> kích hoạt cảnh báo mốc 5 phút",
        )
        # Còn 1 phút
        counter.used_seconds_today = 19 * 60
        enforcer.enforce_cycle()
        check(
            enforcer.active_warning and enforcer.active_warning["threshold_minutes"] == 1,
            "Còn 1 phút -> kích hoạt cảnh báo mốc 1 phút",
        )
        # Hết giờ -> bắt đầu thời gian ân hạn, CHƯA khóa máy ngay lập tức
        counter.used_seconds_today = 20 * 60
        enforcer.enforce_cycle()
        check(
            enforcer.in_grace_period is True,
            "Hết giờ -> bật chế độ ân hạn để trẻ lưu bài (Ctrl + S)",
        )
        check(counter.lock_count == 0, "Trong thời gian ân hạn -> CHƯA gọi lock_workstation()")

        # Hết thời gian ân hạn -> gọi lock_workstation() và ghi sự kiện QUOTA_EXCEEDED
        enforcer._grace_period_start -= 3.0
        enforcer.enforce_cycle()
        check(counter.lock_count == 1, "Hết thời gian ân hạn -> gọi lock_workstation() thành công")
        ev_types = [e.get("event_type") for e in cache.pop_pending_events()]
        check("QUOTA_EXCEEDED" in ev_types, "Ghi nhận sự kiện QUOTA_EXCEEDED vào SQLite cục bộ")


# ==============================================================================
# Kịch bản 10: Chính sách hết hạn sau N=7 ngày mất kết nối (FAIL_OPEN_WITH_DEFAULT_QUOTA - F4)
# ==============================================================================
def test_10_fail_open_after_7_days_offline():
    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t10_cache.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    enforcer = PolicyEnforcer(cache, counter, None, None, None, max_offline_days=7)

    strict_pol = {
        "version": 1,
        "weekday_quota_minutes": 15,
        "weekend_quota_minutes": 15,
        "bonus_minutes_today": 0,
        "is_emergency_locked": True,
        "blocked_hours": {},
        "app_blacklist": ["notepad.exe"],
        "app_blacklist_sha256": [],
        "app_whitelist": [],
        "dns_blacklist": [],
        "safe_search_enabled": True,
    }
    strict_pol["hmac_signature"] = sign_policy_payload(strict_pol)
    enforcer.reload_policy(strict_pol)

    # Giả lập đã mất kết nối Server 8 ngày (> 7 ngày)
    enforcer.last_server_sync_at = datetime.now() - timedelta(days=8)
    check(enforcer.is_policy_expired() is True, "Mất kết nối 8 ngày -> is_policy_expired() = True")
    expected_default = 120 if datetime.now().weekday() < 5 else 180
    check(
        enforcer.get_remaining_minutes_today() == expected_default,
        f"Kích hoạt FAIL_OPEN_WITH_DEFAULT_QUOTA -> hạn mức mặc định {expected_default} phút",
    )


# ==============================================================================
# Kịch bản 11: Chặn ứng dụng bằng mã băm SHA-256 dù bị copy và đổi tên file .exe (F2 - Trang 6)
# ==============================================================================
def test_11_sha256_renamed_exe_blocking():
    if os.name != "nt":
        raise SkipTest("Chỉ chạy trên Windows")

    # Dùng ping.exe (chạy trực tiếp từ file copy, không bị Windows 11 App Alias đổi đường dẫn)
    src_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ping.exe")
    if not os.path.exists(src_exe):
        raise SkipTest(f"Không tìm thấy {src_exe}")

    renamed_exe = os.path.join(_SESSION_TMP_DIR, "game_vui.exe")
    shutil.copy2(src_exe, renamed_exe)

    # Tính mã SHA-256 thật của file trước khi chạy
    h = hashlib.sha256()
    with open(renamed_exe, "rb") as f:
        h.update(f.read())
    target_sha256 = h.hexdigest().lower()

    blocked_events = []
    controller = AppController(lambda exe, reason: blocked_events.append((exe, reason)))

    # Chạy tiến trình đã đổi tên thành game_vui.exe (ẩn cửa sổ console)
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        [renamed_exe, "127.0.0.1", "-n", "30"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )
    try:
        time.sleep(0.4)
        check(proc.poll() is None, "Đã khởi chạy file bị đổi tên 'game_vui.exe'")

        # Truyền blacklist_exes rỗng, CHỈ truyền blacklist_sha256 -> bắt buộc phát hiện qua SHA-256
        controller.scan_and_enforce(
            blacklist_exes=[],
            whitelist_exes=[],
            blacklist_sha256=[target_sha256],
        )
        time.sleep(0.3)
        check(
            proc.poll() is not None,
            "AppController đã tự động đóng 'game_vui.exe' thông qua mã băm SHA-256",
        )
        check(
            any(exe == "game_vui.exe" and "SHA-256" in reason for exe, reason in blocked_events),
            "Callback ghi nhận đúng tên 'game_vui.exe' kèm lý do SHA-256",
        )
    finally:
        if proc.poll() is None:
            proc.kill()


# ==============================================================================
# Kịch bản 12: Giao tiếp TCP IPC giữa TrayIPCClient và LocalIPCServer (Token thật & Token giả)
# ==============================================================================
def test_12_ipc_client_server_token_auth():
    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t12_cache.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    enforcer = PolicyEnforcer(cache, counter, None, None, None)

    pol = {
        "version": 2,
        "weekday_quota_minutes": 45,
        "weekend_quota_minutes": 45,
        "bonus_minutes_today": 0,
        "is_emergency_locked": False,
        "blocked_hours": {},
        "app_blacklist": ["notepad.exe"],
        "app_blacklist_sha256": [],
        "app_whitelist": [],
        "dns_blacklist": ["tiktok.com"],
        "safe_search_enabled": True,
    }
    pol["hmac_signature"] = sign_policy_payload(pol)
    enforcer.reload_policy(pol)

    ipc_port = _find_free_port(socket.SOCK_STREAM)
    token_file = os.path.join(_SESSION_TMP_DIR, "ipc_token_t12.txt")
    ipc_server = LocalIPCServer(
        policy_enforcer=enforcer,
        sync_client=None,
        host="127.0.0.1",
        port=ipc_port,
        token_file_path=token_file,
    )
    enforcer.ipc_server = ipc_server
    t = threading.Thread(target=ipc_server.start_background, daemon=True)
    t.start()
    time.sleep(0.3)

    try:
        client = TrayIPCClient(token_file_path=token_file, host="127.0.0.1", port=ipc_port)

        res_status = client.send_ipc_command("GET_STATUS")
        check(res_status.get("ok") is True, "GET_STATUS với Local Token hợp lệ -> ok=True")
        check(
            res_status.get("remaining_minutes") == 45,
            "GET_STATUS trả về đúng remaining_minutes = 45",
        )
        check(
            res_status.get("warning_thresholds") == [10, 5, 1],
            "GET_STATUS trả về đúng warning_thresholds = [10, 5, 1]",
        )

        res_trans = client.send_ipc_command("GET_TRANSPARENCY_INFO")
        check(
            res_trans.get("ok") is True and "privacy_commitment" in res_trans,
            "GET_TRANSPARENCY_INFO trả về đủ thông tin minh bạch",
        )

        res_fake = client.send_ipc_command("GET_STATUS", token_override="FAKE_INVALID_TOKEN")
        check(res_fake.get("ok") is False, "GET_STATUS với Token giả -> ok=False")
        check(
            res_fake.get("error") == "Invalid IPC Token",
            "Trả về đúng thông báo lỗi 'Invalid IPC Token'",
        )
    finally:
        ipc_server.stop()


# ==============================================================================
# Kịch bản 13: Chống lạm dụng (Anti-Stalkerware - F5): tạm dừng chặn khi Tray UI bị tắt
# ==============================================================================
def test_13_anti_stalkerware_f5():
    cache = LocalCacheDB(os.path.join(_SESSION_TMP_DIR, "t13_cache.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    token_file = os.path.join(_SESSION_TMP_DIR, "ipc_token_t13.txt")

    scan_calls = []

    class _SpyAppController:
        def scan_and_enforce(self, **kwargs):
            scan_calls.append(kwargs)

    ipc_server = LocalIPCServer(
        policy_enforcer=None,
        sync_client=None,
        port=_find_free_port(socket.SOCK_STREAM),
        token_file_path=token_file,
        tray_timeout_seconds=30.0,
        require_tray_ui=True,
    )
    enforcer = PolicyEnforcer(cache, counter, _SpyAppController(), None, ipc_server)
    ipc_server.policy_enforcer = enforcer

    # Giả lập Tray UI từng ping cách đây 65 giây (> 30s timeout) -> Service phải tự dừng chặn
    ipc_server.last_tray_ping = time.monotonic() - 65.0
    with patch.object(counter, "get_idle_seconds", return_value=0.0):
        enforcer.enforce_cycle()
    check(
        enforcer.enforcement_paused is True,
        "Tray UI mất nhịp tim > 30s -> enforcement_paused = True",
    )
    check(len(scan_calls) == 0, "Service tạm dừng việc chặn app (Anti-Stalkerware F5)")

    # Tray UI gửi ping trở lại -> khôi phục thực thi bình thường
    ipc_server.last_tray_ping = time.monotonic()
    with patch.object(counter, "get_idle_seconds", return_value=0.0):
        enforcer.enforce_cycle()
    check(enforcer.enforcement_paused is False, "Tray UI sống lại -> khôi phục thực thi chính sách")
    check(len(scan_calls) == 1, "Đã tiếp tục quét và thực thi chính sách bình thường")


# ==============================================================================
# Kịch bản 14: Đồng bộ Heartbeat 60s, Chống trùng idempotency_key & Xóa dữ liệu (Minh Nhật)
# ==============================================================================
def test_14_heartbeat_sync_and_idempotency():
    _, parent_token = _register_and_login("p_hb")
    device_id, agent_token = _enroll_new_device(parent_token, "Bé Bo")

    dup_key = str(uuid.uuid4())
    hb_body = {
        "device_id": device_id,
        "current_policy_version": 0,
        "used_minutes_today": 12,
        "active_app": "code.exe",
        "events_batch": [
            {
                "idempotency_key": dup_key,
                "event_type": constants.EVENT_APP_BLOCKED,
                "target_name": "notepad.exe",
                "reason": "Ứng dụng bị giới hạn",
                "duration_seconds": 0,
                "occurred_at": datetime.now().isoformat(),
            }
        ],
    }
    headers = {"X-Device-Id": str(device_id), "X-Agent-Token": agent_token}
    r1 = SERVER_CLIENT.post("/events/heartbeat", json=hb_body, headers=headers)
    check(r1.status_code == 200, "POST /events/heartbeat lần 1 -> HTTP 200")
    data1 = r1.json()
    check(
        data1.get("policy_updated") is True and data1.get("latest_policy") is not None,
        "Lệch version Policy -> Server trả về policy_updated=True kèm latest_policy",
    )

    # Gửi lại ĐÚNG gói tin có cùng idempotency_key (giả lập rớt mạng gửi bù lần 2)
    r2 = SERVER_CLIENT.post("/events/heartbeat", json=hb_body, headers=headers)
    check(r2.status_code == 200, "POST /events/heartbeat lần 2 (cùng idempotency_key) -> HTTP 200")

    r_list = SERVER_CLIENT.get(
        f"/events/{device_id}",
        headers={"Authorization": f"Bearer {parent_token}"},
    )
    items = r_list.json().get("items", []) if r_list.status_code == 200 else []
    check(
        len(items) == 1,
        f"Chống trùng idempotency_key: chỉ lưu đúng 1 bản ghi (hiện có {len(items)})",
    )

    # Kiểm tra nút "Xóa toàn bộ dữ liệu của con tôi" (DELETE /events/{device_id}/purge)
    r_purge = SERVER_CLIENT.delete(
        f"/events/{device_id}/purge",
        headers={"Authorization": f"Bearer {parent_token}"},
    )
    check(
        r_purge.status_code in (200, 204),
        "DELETE /events/{device_id}/purge xóa sạch dữ liệu sự kiện của trẻ",
    )


# ==============================================================================
# Kịch bản 15: DNS SafeSearch (216.239.38.120) & Miễn chặn vĩnh viễn NT6 (Minh Nhật)
# ==============================================================================
def test_15_dns_safesearch_and_nt6_allowlist():
    proxy = LocalDNSProxy(listen_host="127.0.0.1", listen_port=_find_free_port(socket.SOCK_DGRAM))
    # Thử đưa các tên miền miễn chặn vĩnh viễn NT6 vào danh sách đen
    proxy.update_blocklist(["tiktok.com", "tongdai111.vn", "hcmus.edu.vn", "moet.gov.vn"])

    check(
        proxy._is_domain_blocked("tongdai111.vn.") is False,
        "NT6: KHÔNG BAO GIỜ chặn tongdai111.vn dù nằm trong blacklist",
    )
    check(
        proxy._is_domain_blocked("hcmus.edu.vn.") is False,
        "NT6: KHÔNG BAO GIỜ chặn tên miền .edu.vn",
    )
    check(
        proxy._is_domain_blocked("moet.gov.vn.") is False,
        "NT6: KHÔNG BAO GIỜ chặn tên miền .gov.vn",
    )
    check(
        proxy._is_domain_blocked("tiktok.com.") is True,
        "Vẫn chặn bình thường tên miền giải trí tiktok.com",
    )

    # Kiểm tra cưỡng chế Google SafeSearch (216.239.38.120)
    proxy.safe_search_enabled = True
    threading.Thread(target=proxy.start_background, daemon=True).start()
    time.sleep(0.3)
    try:
        from dnslib import DNSRecord

        raw = DNSRecord.question("www.google.com", "A").send(
            "127.0.0.1", proxy.listen_port, timeout=4.0
        )
        reply = DNSRecord.parse(raw)
        answers = [str(rr.rdata) for rr in reply.rr]
        check(
            "216.239.38.120" in answers,
            f"SafeSearch: www.google.com -> IP 216.239.38.120 (nhận: {answers})",
        )
    finally:
        proxy.stop()


# ==============================================================================
def main():
    print(
        f"OpenGuard Kids — Bộ Kiểm Thử Tự Động 15 Kịch Bản Giai Đoạn 3 (DB tạm: {_SESSION_TMP_DIR})"
    )
    scenarios = [
        ("Test 01: Hằng số & Pydantic Schemas chuẩn PDF GĐ3", test_01_constants_and_schemas),
        ("Test 02: Danh mục 200 tên miền an toàn (6 nhóm)", test_02_domain_categories_200),
        ("Test 03: Phát hiện Idle > 5 phút (F1)", test_03_idle_detection),
        (
            "Test 04: Phát hiện chỉnh lùi đồng hồ hệ thống (Clock Tampering)",
            test_04_clock_tampering_detection,
        ),
        ("Test 05: AuditLog lưu đủ IP, old_value & new_value (F4)", test_05_audit_log_ip_old_new),
        (
            "Test 06: API Policy GET/PUT + Ký HMAC-SHA256 + AuditLog",
            test_06_policy_api_hmac_and_audit,
        ),
        ("Test 07: Chống lỗ hổng IDOR trên API Policy (F5)", test_07_policy_anti_idor),
        (
            "Test 08: PolicyEnforcer xác thực HMAC & từ chối giả mạo",
            test_08_policy_enforcer_hmac_integrity,
        ),
        (
            "Test 09: Cảnh báo mốc 10/5/1 phút & 60s ân hạn trước khi khóa",
            test_09_warnings_and_grace_period,
        ),
        (
            "Test 10: Chính sách hết hạn sau 7 ngày (FAIL_OPEN_WITH_DEFAULT_QUOTA)",
            test_10_fail_open_after_7_days_offline,
        ),
        (
            "Test 11: Chặn file .exe đổi tên bằng mã băm SHA-256 (F2)",
            test_11_sha256_renamed_exe_blocking,
        ),
        (
            "Test 12: Giao tiếp TCP IPC (Local Token hợp lệ & Token giả)",
            test_12_ipc_client_server_token_auth,
        ),
        (
            "Test 13: Chống lạm dụng F5 (dừng chặn khi Tray UI mất nhịp tim)",
            test_13_anti_stalkerware_f5,
        ),
        (
            "Test 14: Heartbeat 60s, idempotency_key chống trùng & Purge (Minh Nhật)",
            test_14_heartbeat_sync_and_idempotency,
        ),
        (
            "Test 15: DNS SafeSearch & Miễn chặn vĩnh viễn NT6 (Minh Nhật)",
            test_15_dns_safesearch_and_nt6_allowlist,
        ),
    ]

    try:
        for name, fn in scenarios:
            run_test(name, fn)
    finally:
        server_engine.dispose()
        shutil.rmtree(_SESSION_TMP_DIR, ignore_errors=True)

    print("\n================ TỔNG KẾT GIAI ĐOẠN 3 (15 KỊCH BẢN) ================")
    for name, status_str, note in RESULTS:
        print(f"[{status_str}] {name}" + (f"  ({note})" if note else ""))

    passed = sum(1 for _, s, _ in RESULTS if s == "PASS")
    skipped = sum(1 for _, s, _ in RESULTS if s == "SKIP")
    failed = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    print(f"\nTổng: {passed} PASS | {skipped} SKIP | {failed} FAIL / {len(RESULTS)} kịch bản")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
