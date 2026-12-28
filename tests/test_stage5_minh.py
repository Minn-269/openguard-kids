"""
FILE: tests/test_stage5_minh.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 5
MỤC TIÊU: Kiểm thử tự động toàn bộ các hạng mục Giai đoạn 5 được giao cho Quang Minh:
          1. Chuẩn cấu hình F5 (JWT 12h, Cookie Secure, cấm hardcode secret ở production).
          2. Băm mật khẩu scrypt (hỗ trợ > 72 byte) & kiểm tra độ dài tối thiểu 10 ký tự.
          3. Khóa tạm tài khoản 15 phút sau 5 lần đăng nhập sai liên tiếp (HTTP 423 + AuditLog).
          4. Phiên JWT 12h, cờ Cookie HttpOnly/Secure/SameSite và thu hồi phiên phía máy chủ khi Logout.
          5. Chống CSRF cho thao tác ghi dùng Cookie (Origin + Double-Submit X-CSRF-Token + X-Requested-With).
          6. Phân quyền RBAC 3 vai trò (parent, child-view, admin) & chống IDOR.
          7. Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh (uninstall_cli.py + /auth/verify-uninstall + AGENT_UNINSTALLED).
          8. Đóng gói Windows Service (install_service.bat) & khóa quyền NTFS ACL (set_acl.ps1).
          9. Đồng bộ NT5 trên Tray UI & IPC (GET_NT5_SERVER_DATA + transparency_window helpers).
         10. Tài liệu THREATMODEL.md (>= 8 STRIDE + ASVS) & Phụ lục M3/M5.

Cách chạy (từ thư mục gốc dự án openguard-kids):
    python tests/test_stage5_minh.py
"""

import json
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TESTS_DIR)
SERVER_DIR = os.path.join(ROOT_DIR, "ogk-server")
AGENT_DIR = os.path.join(ROOT_DIR, "ogk-agent")

for _p in (ROOT_DIR, AGENT_DIR, SERVER_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

# Cô lập DB kiểm thử trong thư mục tạm
_SESSION_TMP_DIR = tempfile.mkdtemp(prefix="ogk_stage5_minh_")
os.environ["OGK_DB_URL"] = (
    f"sqlite:///{os.path.join(_SESSION_TMP_DIR, 'test_stage5.db').replace(os.sep, '/')}"
)
os.environ["OGK_AGENT_DATA_DIR"] = os.path.join(_SESSION_TMP_DIR, "agent_data")
os.environ["OGK_ADMIN_USERNAMES"] = "admin_ogk"

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

_ORIG_CWD = os.getcwd()
os.chdir(SERVER_DIR)
try:
    from api.deps import (
        ROLE_ADMIN,
        ROLE_CHILD_VIEW,
        ROLE_PARENT,
        AuthPrincipal,
        ensure_device_access,
    )
    from core.config import _resolve_jwt_secret, settings
    from core.database import SessionLocal, init_db
    from core.database import engine as server_engine
    from core.rate_limit import (
        _account_lockouts,
        _request_history,
        clear_account_lockouts,
    )
    from core.security import (
        clear_revoked_tokens,
        decode_parent_jwt,
        hash_password,
        verify_password,
    )
    from main import app as server_app
    from models.audit_log import AuditLog
    from models.device import Device
    from models.parent import Parent
finally:
    os.chdir(_ORIG_CWD)

from installer.uninstall_cli import (  # noqa: E402
    cleanup_local_files,
    load_agent_config,
    run_uninstall,
    stop_and_remove_service,
)
from service.ipc_server import LocalIPCServer  # noqa: E402
from tray_ui.views.transparency_window import (  # noqa: E402
    extract_server_report_highlights,
    fetch_nt5_server_data,
    format_server_audit_entry_for_child,
    merge_nt5_audit_logs,
)

init_db()
HTTPS_CLIENT = TestClient(server_app, base_url="https://testserver")

RESULTS = []


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"    [OK] {message}")


def run_test(name: str, func) -> None:
    print(f"\n=== {name} ===")
    try:
        func()
        RESULTS.append((name, "PASS", ""))
        print("--> PASS")
    except AssertionError as exc:
        RESULTS.append((name, "FAIL", str(exc)))
        print(f"    [X] {exc}")
        print("--> FAIL")
    except Exception as exc:
        RESULTS.append((name, "FAIL", f"{type(exc).__name__}: {exc}"))
        print(f"    [X] Lỗi bất ngờ: {type(exc).__name__}: {exc}")
        print("--> FAIL")


def _reset_limits() -> None:
    _request_history.clear()
    clear_account_lockouts()
    clear_revoked_tokens()


def _register_and_login(prefix: str = "minh_p", password: str = "MatKhauAnToan2026!"):
    _request_history.clear()
    username = f"{prefix}_{uuid.uuid4().hex[:6]}"
    r_reg = HTTPS_CLIENT.post(
        "/auth/register",
        json={"username": username, "password": password, "full_name": f"Phụ huynh {username}"},
    )
    check(r_reg.status_code == 201, f"Đăng ký '{username}' -> HTTP 201")
    r_login = HTTPS_CLIENT.post("/auth/login", json={"username": username, "password": password})
    check(r_login.status_code == 200, f"Đăng nhập '{username}' -> HTTP 200")
    return username, password, r_login


def _enroll_device(bearer_token: str, child_name: str = "Bé Minh"):
    _request_history.clear()
    r_code = HTTPS_CLIENT.post(
        "/enroll/create-code",
        headers={"Authorization": f"Bearer {bearer_token}"},
        json={"child_name": child_name, "device_name": "PC-Minh"},
    )
    check(r_code.status_code == 200, "Sinh mã ghép nối -> HTTP 200")
    code = r_code.json()["enrollment_code"]

    r_ver = HTTPS_CLIENT.post(
        "/enroll/verify",
        json={"enrollment_code": code, "device_hostname": f"KID-{uuid.uuid4().hex[:4]}"},
    )
    check(r_ver.status_code == 200, "Ghép nối thiết bị -> HTTP 200")
    data = r_ver.json()
    return data["device_id"], data["agent_token"]


# ==============================================================================
# Test 01: Cấu hình bảo mật F5 trong config.py
# ==============================================================================
def test_01_config_f5_hardening():
    check(
        settings.ACCESS_TOKEN_EXPIRE_MINUTES == 720, "ACCESS_TOKEN_EXPIRE_MINUTES == 720 (12 giờ)"
    )
    check(settings.COOKIE_SECURE is True, "COOKIE_SECURE mặc định == True")
    check(settings.MIN_PASSWORD_LENGTH == 10, "MIN_PASSWORD_LENGTH == 10")
    check(settings.MAX_FAILED_LOGIN_ATTEMPTS == 5, "MAX_FAILED_LOGIN_ATTEMPTS == 5")
    check(settings.ACCOUNT_LOCKOUT_MINUTES == 15, "ACCOUNT_LOCKOUT_MINUTES == 15")
    check(
        settings.JWT_SECRET_KEY != "CHANGE_ME_IN_PRODUCTION_SUPER_SECRET_KEY"
        and len(settings.JWT_SECRET_KEY) >= 32,
        "JWT_SECRET_KEY không dùng chuỗi hardcode mặc định và dài >= 32 ký tự",
    )

    # Ở chế độ production mà thiếu OGK_JWT_SECRET -> bắt buộc ném RuntimeError
    old_secret = os.environ.get("OGK_JWT_SECRET")
    try:
        os.environ["OGK_JWT_SECRET"] = "CHANGE_ME_IN_PRODUCTION_SUPER_SECRET_KEY"
        raised = False
        try:
            _resolve_jwt_secret("production")
        except RuntimeError:
            raised = True
        check(raised, "Production từ chối secret yếu/placeholder bằng RuntimeError")
    finally:
        if old_secret is not None:
            os.environ["OGK_JWT_SECRET"] = old_secret


# ==============================================================================
# Test 02: Băm mật khẩu scrypt & kiểm tra tối thiểu 10 ký tự
# ==============================================================================
def test_02_scrypt_and_password_policy():
    long_pw = "DayLaMatKhauRatDaiTren72BytesDeKiemChungKhongBiCatNganNhuBcrypt_2026_OpenGuardKids!!"
    check(len(long_pw.encode("utf-8")) > 72, "Mật khẩu thử nghiệm dài hơn 72 byte")
    hashed = hash_password(long_pw)
    check(hashed.startswith("$scrypt$"), f"Chuỗi băm dùng thuật toán scrypt ({hashed[:24]}...)")
    check(verify_password(long_pw, hashed) is True, "verify_password đúng với mật khẩu > 72 byte")
    check(
        verify_password(long_pw + "x", hashed) is False, "Phân biệt chính xác ký tự sau byte thứ 72"
    )
    check(
        verify_password("any", "invalid-hash-format") is False,
        "Hash lỗi định dạng trả False an toàn",
    )

    # Mật khẩu 9 ký tự phải bị từ chối khi đăng ký
    r_short = HTTPS_CLIENT.post(
        "/auth/register",
        json={
            "username": f"short_{uuid.uuid4().hex[:6]}",
            "password": "123456789",
            "full_name": "Test",
        },
    )
    check(r_short.status_code == 400, "Đăng ký mật khẩu 9 ký tự (< 10) -> bị từ chối HTTP 400")

    r_ok = HTTPS_CLIENT.post(
        "/auth/register",
        json={
            "username": f"valid_{uuid.uuid4().hex[:6]}",
            "password": "1234567890",
            "full_name": "Test",
        },
    )
    check(r_ok.status_code == 201, "Đăng ký mật khẩu đúng 10 ký tự -> thành công HTTP 201")


# ==============================================================================
# Test 03: Khóa tạm tài khoản 15 phút sau 5 lần đăng nhập sai liên tiếp
# ==============================================================================
def test_03_account_lockout_15_minutes():
    _reset_limits()
    username = f"lock_{uuid.uuid4().hex[:6]}"
    correct_pw = "MatKhauDung2026!"
    r_reg = HTTPS_CLIENT.post(
        "/auth/register",
        json={"username": username, "password": correct_pw, "full_name": "Phụ huynh Lockout"},
    )
    check(r_reg.status_code == 201, f"Đăng ký '{username}' -> HTTP 201")

    # 4 lần sai đầu tiên -> HTTP 401
    for attempt in range(1, 5):
        _request_history.clear()
        r = HTTPS_CLIENT.post(
            "/auth/login", json={"username": username, "password": "SaiMatKhau123"}
        )
        check(r.status_code == 401, f"Đăng nhập sai lần {attempt}/5 -> HTTP 401")

    # Lần sai thứ 5 -> Khóa tạm 15 phút (HTTP 423 Locked + Retry-After)
    _request_history.clear()
    r5 = HTTPS_CLIENT.post("/auth/login", json={"username": username, "password": "SaiMatKhau123"})
    check(r5.status_code == 423, "Đăng nhập sai lần 5/5 -> khóa tạm tài khoản HTTP 423 Locked")
    check("retry-after" in {k.lower() for k in r5.headers}, "Trả kèm header Retry-After")

    # Dù nhập ĐÚNG mật khẩu khi đang bị khóa -> vẫn từ chối HTTP 423
    _request_history.clear()
    r_while_locked = HTTPS_CLIENT.post(
        "/auth/login", json={"username": username, "password": correct_pw}
    )
    check(
        r_while_locked.status_code == 423,
        "Nhập đúng mật khẩu trong thời gian khóa 15p -> vẫn HTTP 423",
    )

    # Kiểm tra AuditLog có ghi PARENT_ACCOUNT_LOCKED
    with SessionLocal() as db:
        lock_log = (
            db.query(AuditLog)
            .filter(
                AuditLog.action == "PARENT_ACCOUNT_LOCKED", AuditLog.actor == f"Parent:{username}"
            )
            .first()
        )
        check(lock_log is not None, "AuditLog đã ghi nhận sự kiện PARENT_ACCOUNT_LOCKED")

    # Giả lập đã qua 15 phút -> tự mở khóa và đăng nhập lại thành công
    _account_lockouts[username.lower()]["locked_until"] = datetime.utcnow() - timedelta(seconds=1)
    _request_history.clear()
    r_after = HTTPS_CLIENT.post("/auth/login", json={"username": username, "password": correct_pw})
    check(
        r_after.status_code == 200, "Sau khi hết 15 phút khóa -> đăng nhập đúng thành công HTTP 200"
    )


# ==============================================================================
# Test 04: JWT 12h, cờ Cookie bảo mật & Thu hồi phiên thật sự khi Logout
# ==============================================================================
def test_04_jwt_12h_cookie_flags_and_logout_revocation():
    _reset_limits()
    _, _, r_login = _register_and_login("sess")
    body = r_login.json()
    token = body["access_token"]

    check(body.get("expires_in") == 12 * 3600, "expires_in trả về đúng 43200 giây (12 giờ)")
    check(bool(body.get("csrf_token")), "Đăng nhập trả về csrf_token")

    set_cookies = [v for k, v in r_login.headers.multi_items() if k.lower() == "set-cookie"]
    access_cookie_hdr = next((c for c in set_cookies if c.startswith("access_token=")), "")
    csrf_cookie_hdr = next((c for c in set_cookies if c.startswith("ogk_csrf_token=")), "")

    check("httponly" in access_cookie_hdr.lower(), "Cookie access_token có cờ HttpOnly")
    check("secure" in access_cookie_hdr.lower(), "Cookie access_token có cờ Secure")
    check("samesite=lax" in access_cookie_hdr.lower(), "Cookie access_token có cờ SameSite=Lax")
    check("secure" in csrf_cookie_hdr.lower(), "Cookie ogk_csrf_token có cờ Secure")
    check(
        "httponly" not in csrf_cookie_hdr.lower(),
        "Cookie ogk_csrf_token cho JS đọc để gửi X-CSRF-Token",
    )

    payload = decode_parent_jwt(token)
    check(payload is not None and bool(payload.get("jti")), "JWT có trường jti duy nhất")
    check(payload.get("role") == "parent", "JWT mang vai trò role='parent'")
    ttl_seconds = int(payload["exp"]) - int(payload["iat"])
    check(ttl_seconds == 12 * 3600, f"Hạn JWT đúng 12 giờ ({ttl_seconds} giây)")

    # Trước khi logout: GET /auth/me hoạt động bình thường
    r_me_before = HTTPS_CLIENT.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    check(r_me_before.status_code == 200, "Trước logout: GET /auth/me -> HTTP 200")

    # Gọi /auth/logout -> thu hồi phiên phía máy chủ
    r_logout = HTTPS_CLIENT.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    check(
        r_logout.status_code == 200 and r_logout.json().get("revoked") is True,
        "POST /auth/logout thu hồi phiên thành công",
    )

    # Tái sử dụng token cũ sau logout -> bị chặn HTTP 401
    r_me_after = HTTPS_CLIENT.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    check(r_me_after.status_code == 401, "Sau logout: tái sử dụng JWT cũ -> bị từ chối HTTP 401")


# ==============================================================================
# Test 05: Chống tấn công CSRF cho thao tác ghi dùng Cookie
# ==============================================================================
def test_05_csrf_protection_for_cookie_writes():
    _reset_limits()
    _, _, r_login = _register_and_login("csrf")
    token = r_login.json()["access_token"]
    csrf_token = r_login.json()["csrf_token"]
    device_id, _ = _enroll_device(token, "Bé CSRF")

    cookie_client = TestClient(server_app, base_url="https://testserver")
    cookie_client.cookies.set("access_token", token)
    cookie_client.cookies.set("ogk_csrf_token", csrf_token)

    # 1. Thiếu cả X-CSRF-Token lẫn X-Requested-With -> 403 Forbidden
    r_no_csrf = cookie_client.put(f"/policy/{device_id}", json={"weekday_quota_minutes": 50})
    check(r_no_csrf.status_code == 403, "Cookie PUT thiếu header CSRF -> bị chặn HTTP 403")

    # 2. Gửi sai X-CSRF-Token -> 403 Forbidden
    r_bad_csrf = cookie_client.put(
        f"/policy/{device_id}",
        headers={"X-CSRF-Token": "wrong_csrf_token"},
        json={"weekday_quota_minutes": 50},
    )
    check(r_bad_csrf.status_code == 403, "Cookie PUT sai X-CSRF-Token -> bị chặn HTTP 403")

    # 3. Cross-Origin Origin header -> 403 Forbidden dù có X-Requested-With
    r_cross = cookie_client.put(
        f"/policy/{device_id}",
        headers={"Origin": "https://evil.example", "X-Requested-With": "XMLHttpRequest"},
        json={"weekday_quota_minutes": 50},
    )
    check(r_cross.status_code == 403, "Cookie PUT Cross-Origin -> bị chặn HTTP 403")

    # 4. Double-Submit X-CSRF-Token khớp -> 200 OK
    r_good_csrf = cookie_client.put(
        f"/policy/{device_id}",
        headers={"X-CSRF-Token": csrf_token},
        json={"weekday_quota_minutes": 55},
    )
    check(r_good_csrf.status_code == 200, "Cookie PUT khớp X-CSRF-Token -> thành công HTTP 200")

    # 5. Custom Header X-Requested-With cùng nguồn -> 200 OK
    r_good_xrw = cookie_client.put(
        f"/policy/{device_id}",
        headers={"X-Requested-With": "XMLHttpRequest"},
        json={"weekday_quota_minutes": 65},
    )
    check(
        r_good_xrw.status_code == 200,
        "Cookie PUT có X-Requested-With cùng nguồn -> thành công HTTP 200",
    )


# ==============================================================================
# Test 06: Phân quyền RBAC 3 vai trò (parent, child-view, admin) & chống IDOR
# ==============================================================================
def test_06_three_roles_rbac():
    _reset_limits()
    _, _, r_login_p = _register_and_login("rbac_p")
    parent_token = r_login_p.json()["access_token"]
    device_id, agent_token = _enroll_device(parent_token, "Bé RBAC")

    # Vai trò child-view qua Agent Headers
    r_me_agent = HTTPS_CLIENT.get(
        "/auth/me",
        headers={"X-Device-Id": str(device_id), "X-Agent-Token": agent_token},
    )
    check(
        r_me_agent.status_code == 200 and r_me_agent.json().get("role") == ROLE_CHILD_VIEW,
        "Agent Headers ánh xạ thành vai trò 'child-view'",
    )

    # Cấp JWT chỉ đọc cho child-view
    r_cv = HTTPS_CLIENT.post(
        "/auth/child-view-token",
        headers={"X-Device-Id": str(device_id), "X-Agent-Token": agent_token},
    )
    check(
        r_cv.status_code == 200 and r_cv.json().get("role") == ROLE_CHILD_VIEW,
        "Cấp JWT vai trò 'child-view' thành công",
    )
    child_jwt = r_cv.json()["access_token"]

    # child-view KHÔNG ĐƯỢC sửa chính sách (HTTP 403)
    r_child_put = HTTPS_CLIENT.put(
        f"/policy/{device_id}",
        headers={"Authorization": f"Bearer {child_jwt}"},
        json={"weekday_quota_minutes": 999},
    )
    check(
        r_child_put.status_code == 403,
        "Vai trò 'child-view' bị chặn khi gọi PUT /policy (HTTP 403)",
    )

    # Vai trò admin cấu hình qua OGK_ADMIN_USERNAMES=admin_ogk
    _request_history.clear()
    r_reg_admin = HTTPS_CLIENT.post(
        "/auth/register",
        json={
            "username": "admin_ogk",
            "password": "AdminPassword2026!",
            "full_name": "Quản trị viên",
        },
    )
    check(
        r_reg_admin.status_code == 201 and r_reg_admin.json().get("role") == ROLE_ADMIN,
        "Tài khoản admin_ogk mang vai trò 'admin'",
    )
    r_login_admin = HTTPS_CLIENT.post(
        "/auth/login",
        json={"username": "admin_ogk", "password": "AdminPassword2026!"},
    )
    check(
        r_login_admin.status_code == 200 and r_login_admin.json().get("role") == ROLE_ADMIN,
        "Đăng nhập admin nhận JWT role='admin'",
    )

    # Kiểm tra trực tiếp hàm ensure_device_access cho đủ 3 vai trò
    fake_parent_a = Parent(id=10, username="pa", password_hash="x", full_name="A")
    fake_dev_1 = Device(id=1, parent_id=10, child_name="Con A")
    fake_dev_2 = Device(id=2, parent_id=20, child_name="Con B")

    p_admin = AuthPrincipal(role=ROLE_ADMIN, username="admin_ogk")
    p_parent_a = AuthPrincipal(role=ROLE_PARENT, username="pa", parent=fake_parent_a)
    p_child_1 = AuthPrincipal(
        role=ROLE_CHILD_VIEW, username="Con A", device=fake_dev_1, device_id=1
    )

    ensure_device_access(p_admin, fake_dev_2, write=True)
    ensure_device_access(p_parent_a, fake_dev_1, write=True)
    ensure_device_access(p_child_1, fake_dev_1, write=False)
    check(True, "admin đọc/ghi mọi máy, parent quản lý máy mình, child-view đọc máy mình")

    for label, fn in (
        (
            "parent A sửa máy B (IDOR)",
            lambda: ensure_device_access(p_parent_a, fake_dev_2, write=True),
        ),
        (
            "child-view ghi máy mình",
            lambda: ensure_device_access(p_child_1, fake_dev_1, write=True),
        ),
        (
            "child-view đọc máy khác",
            lambda: ensure_device_access(p_child_1, fake_dev_2, write=False),
        ),
    ):
        denied = False
        try:
            fn()
        except HTTPException as exc:
            denied = exc.status_code == 403
        check(denied, f"Từ chối HTTP 403 với trường hợp: {label}")


# ==============================================================================
# Test 07: Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh (uninstall_cli + /auth/verify-uninstall)
# ==============================================================================
def test_07_lawful_uninstall_flow():
    _reset_limits()
    username_a, password_a, r_login_a = _register_and_login("uninst_a")
    username_b, password_b, _ = _register_and_login("uninst_b")
    device_id, agent_token = _enroll_device(r_login_a.json()["access_token"], "Bé Gỡ Cài Đặt")

    # 1. Sai mật khẩu -> từ chối
    _request_history.clear()
    r_wrong = HTTPS_CLIENT.post(
        "/auth/verify-uninstall",
        json={"username": username_a, "password": "SaiMatKhau999!", "device_id": device_id},
    )
    check(r_wrong.status_code == 401, "Gỡ cài đặt sai mật khẩu -> HTTP 401")

    # 2. Phụ huynh B cố gỡ máy của Phụ huynh A (IDOR) -> HTTP 403
    _request_history.clear()
    r_idor = HTTPS_CLIENT.post(
        "/auth/verify-uninstall",
        json={"username": username_b, "password": password_b, "device_id": device_id},
    )
    check(r_idor.status_code == 403, "Phụ huynh B gỡ máy của A -> HTTP 403 (chống IDOR)")

    # 3. Đúng mật khẩu phụ huynh A -> authorized=True, thu hồi agent_token & ghi AGENT_UNINSTALLED
    _request_history.clear()
    r_ok = HTTPS_CLIENT.post(
        "/auth/verify-uninstall",
        json={
            "username": username_a,
            "password": password_a,
            "device_id": device_id,
            "device_hostname": "PC-TEST-UNINSTALL",
            "reason": "Đổi sang máy tính học tập mới",
        },
    )
    check(
        r_ok.status_code == 200 and r_ok.json().get("authorized") is True,
        "Đúng mật khẩu -> authorized=True",
    )
    check(
        r_ok.json().get("token_revoked") is True,
        "Đã thu hồi agent_token của thiết bị khi gỡ cài đặt",
    )

    # Token Agent cũ phải mất hiệu lực ngay lập tức
    r_old_agent = HTTPS_CLIENT.get(
        "/auth/me",
        headers={"X-Device-Id": str(device_id), "X-Agent-Token": agent_token},
    )
    check(
        r_old_agent.status_code == 403,
        "agent_token cũ không còn dùng được sau khi gỡ cài đặt (HTTP 403)",
    )

    # AuditLog phải có bản ghi AGENT_UNINSTALLED
    with SessionLocal() as db:
        row = (
            db.query(AuditLog)
            .filter(AuditLog.action == "AGENT_UNINSTALLED", AuditLog.device_id == device_id)
            .first()
        )
        check(
            row is not None and row.old_value == "installed" and row.new_value == "uninstalled",
            "AuditLog ghi nhận đầy đủ AGENT_UNINSTALLED (old='installed' -> new='uninstalled')",
        )

    # 4. Kiểm thử các hàm cục bộ của uninstall_cli.py ở chế độ dry-run
    tmp_cfg_dir = os.path.join(_SESSION_TMP_DIR, "uninstall_cfg")
    os.makedirs(tmp_cfg_dir, exist_ok=True)
    cfg_path = os.path.join(tmp_cfg_dir, "agent_config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump({"server_url": "https://127.0.0.1:8443", "device_id": device_id}, f)

    loaded = load_agent_config(cfg_path)
    check(loaded.get("device_id") == device_id, "load_agent_config đọc đúng device_id")

    steps = stop_and_remove_service(dry_run=True)
    check(
        len(steps) == 4 and all(code == 0 for _, code in steps),
        "stop_and_remove_service(dry_run=True) chạy đủ 4 bước",
    )

    removed = cleanup_local_files(cfg_path, purge_data=False, dry_run=True)
    check(cfg_path in removed, "cleanup_local_files(dry_run=True) xác định đúng tệp cần dọn")

    with patch(
        "installer.uninstall_cli.verify_parent_uninstall",
        return_value=(True, "OK", {"authorized": True}),
    ):
        code = run_uninstall(
            config_path=cfg_path,
            username=username_a,
            password=password_a,
            dry_run=True,
        )
        check(code == 0, "run_uninstall(..., dry_run=True) hoàn tất với exit_code = 0")


# ==============================================================================
# Test 08: Kiểm tra script Windows Service (install_service.bat) & ACL (set_acl.ps1)
# ==============================================================================
def test_08_installer_and_acl_scripts():
    bat_path = os.path.join(AGENT_DIR, "installer", "install_service.bat")
    ps1_path = os.path.join(AGENT_DIR, "installer", "set_acl.ps1")

    with open(bat_path, "r", encoding="utf-8") as f:
        bat_content = f.read()
    with open(ps1_path, "r", encoding="utf-8") as f:
        ps1_content = f.read()

    for token in (
        "--startup auto install",
        "sc.exe failure",
        "restart/5000/restart/5000/restart/5000",
        "sc.exe failureflag",
        "set_acl.ps1",
        "net start",
        r"C:\ProgramData\OpenGuardKids",
    ):
        check(token in bat_content, f"install_service.bat chứa cấu hình bắt buộc: '{token}'")

    for token in (
        r"C:\ProgramData\OpenGuardKids",
        "/inheritance:r",
        "*S-1-5-18",
        "*S-1-5-32-544",
        "*S-1-5-32-545",
        "agent_cache.db",
        "agent_config.json",
        "ipc_token.txt",
    ):
        check(token in ps1_content, f"set_acl.ps1 chứa cấu hình NTFS ACL bắt buộc: '{token}'")


# ==============================================================================
# Test 09: Đồng bộ NT5 qua IPC (`GET_NT5_SERVER_DATA`) & Transparency Window Helpers
# ==============================================================================
def test_09_nt5_ipc_and_transparency_helpers():
    token_file = os.path.join(_SESSION_TMP_DIR, "ipc_nt5_token.txt")

    # 1. Chế độ Offline (sync_client=None)
    ipc_offline = LocalIPCServer(
        policy_enforcer=None,
        sync_client=None,
        port=0,
        token_file_path=token_file,
    )
    raw_resp = ipc_offline.handle_client_request(
        json.dumps(
            {"token": ipc_offline.local_token, "action": "GET_NT5_SERVER_DATA", "payload": {}}
        )
    )
    parsed = json.loads(raw_resp)
    check(
        parsed.get("ok") is True and parsed.get("online") is False,
        "GET_NT5_SERVER_DATA chế độ offline trả ok=True, online=False",
    )

    # 2. Chế độ Online (mock httpx.Client trả về dữ liệu giống Server /reports & /audit)
    class _FakeSyncClient:
        server_url = "https://127.0.0.1:8443"
        device_id = 7
        agent_token = "tok_secret_nt5"
        ca_cert_path = None

    mock_report = {
        "device_id": 7,
        "weekly_total_minutes": 210,
        "daily_usage_minutes": [
            {"date": "2026-11-24", "minutes": 90},
            {"date": "2026-11-25", "minutes": 120},
        ],
        "top_apps": [{"name": "code.exe", "minutes": 80}, {"name": "notepad.exe", "count": 3}],
        "top_blocked_domains": [{"domain": "tiktok.com", "count": 5}],
        "total_blocked_week": 8,
    }
    mock_audit = {
        "page": 1,
        "page_size": 25,
        "items": [
            {
                "id": 101,
                "actor": "Parent:me_an",
                "action": "UPDATE_POLICY",
                "details": "Tăng hạn mức cuối tuần lên 180 phút",
                "created_at": "2026-11-25T10:30:00",
            }
        ],
    }

    def _fake_get(url, headers=None, params=None):
        resp = MagicMock()
        resp.status_code = 200
        if "/reports/" in url:
            resp.json.return_value = mock_report
        else:
            resp.json.return_value = mock_audit
        return resp

    fake_http_client = MagicMock()
    fake_http_client.__enter__.return_value.get.side_effect = _fake_get

    ipc_online = LocalIPCServer(
        policy_enforcer=None,
        sync_client=_FakeSyncClient(),
        port=0,
        token_file_path=token_file,
    )
    with patch("httpx.Client", return_value=fake_http_client):
        raw_online = ipc_online.handle_client_request(
            json.dumps(
                {
                    "token": ipc_online.local_token,
                    "action": "GET_NT5_SERVER_DATA",
                    "payload": {"page": 1},
                }
            )
        )
    parsed_on = json.loads(raw_online)
    check(
        parsed_on.get("ok") is True and parsed_on.get("online") is True,
        "GET_NT5_SERVER_DATA online trả ok=True, online=True",
    )
    check(
        parsed_on["report_summary"]["weekly_total_minutes"] == 210,
        "Nhận đúng báo cáo tuần từ /reports/{id}/summary",
    )
    check(len(parsed_on["audit_logs"]) == 1, "Nhận đúng bản ghi Audit Log từ /audit")

    # 3. Kiểm tra các hàm xử lý dữ liệu trong transparency_window.py
    highlights = extract_server_report_highlights(mock_report)
    check(
        highlights["has_data"] is True and highlights["weekly_total_minutes"] == 210,
        "extract_server_report_highlights tính đúng tổng tuần",
    )
    check("code.exe (80 phút)" in highlights["top_apps"], "Định dạng đúng Top App kèm số phút")
    check("tiktok.com (5 lần)" in highlights["top_domains"], "Định dạng đúng Top Domain kèm số lần")

    child_entry = format_server_audit_entry_for_child(mock_audit["items"][0])
    check(
        "Bố mẹ cập nhật quy tắc" in child_entry["action"],
        "Dịch mã UPDATE_POLICY sang ngôn ngữ thân thiện cho trẻ",
    )
    check("Parent:me_an" in child_entry["detail"], "Giữ nguyên thông tin người thực hiện (NT5)")

    merged = merge_nt5_audit_logs(
        server_audit_logs=mock_audit["items"],
        ipc_history=[{"time": "10:00", "action": "Cục bộ", "detail": "Log IPC"}],
        local_change_logs=[{"time": "10:00", "action": "Cục bộ", "detail": "Log IPC"}],
    )
    check(len(merged) == 2, "merge_nt5_audit_logs gộp & khử trùng lặp chính xác")

    # Kiểm tra fetch_nt5_server_data qua đối tượng IPC giả lập
    class _FakeIPCClient:
        def send_ipc_command(self, action, payload=None):
            return parsed_on

    fetched = fetch_nt5_server_data(ipc_client=_FakeIPCClient())
    check(
        fetched["online"] is True and len(fetched["audit_logs"]) == 1,
        "fetch_nt5_server_data hoạt động chuẩn qua IPC",
    )


# ==============================================================================
# Test 10: Kiểm tra tài liệu THREATMODEL.md & Phụ lục M3/M5
# ==============================================================================
def test_10_security_docs_completeness():
    tm_path = os.path.join(ROOT_DIR, "docs", "THREATMODEL.md")
    m3_m5_path = os.path.join(ROOT_DIR, "docs", "BaoCaoKyThuatMang_M3_M5.md")
    check(os.path.exists(tm_path), "Tồn tại docs/THREATMODEL.md")
    check(os.path.exists(m3_m5_path), "Tồn tại docs/BaoCaoKyThuatMang_M3_M5.md")

    with open(tm_path, "r", encoding="utf-8") as f:
        tm_text = f.read()
    for i in range(1, 9):
        check(f"| **T0{i}** |" in tm_text, f"THREATMODEL.md chứa mối đe dọa T0{i} (>= 8 STRIDE)")
    check(
        "Stalkerware" in tm_text and "Chính trẻ" in tm_text,
        "THREATMODEL.md bao phủ đủ kịch bản 'chính trẻ' & 'stalkerware'",
    )
    check("OWASP ASVS" in tm_text, "THREATMODEL.md chứa checklist OWASP ASVS")

    with open(m3_m5_path, "r", encoding="utf-8") as f:
        m3_m5_text = f.read()
    check(
        "MỤC M3" in m3_m5_text and "MỤC M5" in m3_m5_text,
        "BaoCaoKyThuatMang_M3_M5.md đủ cả Mục M3 và Mục M5",
    )
    check(
        "Kịch bản 1" in m3_m5_text and "Kịch bản 2" in m3_m5_text and "Kịch bản 3" in m3_m5_text,
        "Mục M5 trình bày đủ 3 kịch bản chịu lỗi",
    )


def main() -> None:
    print(f"OpenGuard Kids — Bộ Kiểm Thử Giai Đoạn 5 (Quang Minh) (DB tạm: {_SESSION_TMP_DIR})")
    scenarios = [
        ("Test 01: Cấu hình bảo mật F5 (config.py)", test_01_config_f5_hardening),
        ("Test 02: Băm scrypt & mật khẩu >= 10 ký tự", test_02_scrypt_and_password_policy),
        ("Test 03: Khóa tạm tài khoản 15 phút sau 5 lần sai", test_03_account_lockout_15_minutes),
        (
            "Test 04: JWT 12h, Cookie Secure/HttpOnly & Logout Revocation",
            test_04_jwt_12h_cookie_flags_and_logout_revocation,
        ),
        (
            "Test 05: Chống tấn công CSRF cho Cookie Writes",
            test_05_csrf_protection_for_cookie_writes,
        ),
        ("Test 06: Phân quyền RBAC 3 vai trò & Anti-IDOR", test_06_three_roles_rbac),
        (
            "Test 07: Gỡ cài đặt hợp pháp (uninstall_cli + /auth/verify-uninstall)",
            test_07_lawful_uninstall_flow,
        ),
        ("Test 08: Script install_service.bat & set_acl.ps1", test_08_installer_and_acl_scripts),
        (
            "Test 09: Đồng bộ NT5 qua IPC & Transparency Window Helpers",
            test_09_nt5_ipc_and_transparency_helpers,
        ),
        (
            "Test 10: Hoàn thiện docs/THREATMODEL.md & Phụ lục M3/M5",
            test_10_security_docs_completeness,
        ),
    ]

    try:
        for name, fn in scenarios:
            run_test(name, fn)
    finally:
        server_engine.dispose()
        shutil.rmtree(_SESSION_TMP_DIR, ignore_errors=True)

    print("\n================ TỔNG KẾT GIAI ĐOẠN 5 — QUANG MINH ================")
    for name, status_str, note in RESULTS:
        print(f"[{status_str}] {name}" + (f"  ({note})" if note else ""))

    passed = sum(1 for _, s, _ in RESULTS if s == "PASS")
    failed = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    print(f"\nTổng: {passed} PASS | {failed} FAIL / {len(RESULTS)} kịch bản")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
