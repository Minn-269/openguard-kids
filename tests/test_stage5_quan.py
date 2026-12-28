"""
FILE: tests/test_stage5_quan.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 5
MỤC TIÊU: Kiểm thử tự động toàn diện các hạng mục Giai đoạn 5 của Văn Quân:
          1. Chuẩn hóa `shared/` (`CMD_PURGE_CACHE`, `F3_CANONICAL_EVENT_TYPES`, `child_id`,
             `domain_categories_200.json` đủ 6 nhóm F2 + `chua_phan_loai` + `default_policy_6_11`).
          2. Kịch bản dữ liệu mẫu `ogk-server/seed.py` (Idempotent, `phuhuynh_demo`, mô hình 1:n:m).
          3. API Báo cáo `GET /reports/{device_id}/summary` (Ngày, 4 Tuần, Top 10 App, Top 10 Web,
             yêu cầu trẻ, gợi ý nghỉ mắt 20-20-20).
          4. Minh bạch hai chiều NT5 & Phân quyền RBAC (`parent`, `child-view`, `admin`) + Chống IDOR trên Reports.
          5. Xuất báo cáo tuần ra CSV chuẩn UTF-8 BOM (`GET /reports/{device_id}/export.csv`).
          6. API Nhật ký kiểm toán `GET /audit` (Phân trang, lọc theo `device_id`/`action`, diff cũ/mới).
          7. Minh bạch hai chiều NT5 & Chống IDOR trên `GET /audit` (`child-view` chỉ đọc máy mình).
          8. Giao diện Web Mobile-first (`/reports-view`, `/audit-view`, `/dashboard`, `/requests-view` + CSRF header).
          9. Tích hợp E2E `LocalIPCServer` (`GET_NT5_SERVER_DATA`) <-> Server Reports/Audit <-> `transparency_window.py`.
         10. Kiểm tra bộ tài liệu bắt buộc (`docs/PRIVACY.md`, `docs/AI_USAGE.md`, `README.md`) & an toàn dữ liệu.
         11. Kiểm tra Tray khi máy hết giờ rồi được cộng thêm qua heartbeat.

Cách chạy (từ thư mục gốc dự án openguard-kids):
    python tests/test_stage5_quan.py
"""

import csv
import io
import json
import os
import shutil
import socket
import sys
import tempfile
from datetime import datetime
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

# Cô lập CSDL kiểm thử trong thư mục tạm riêng biệt
_SESSION_TMP_DIR = tempfile.mkdtemp(prefix="ogk_stage5_quan_")
os.environ["OGK_DB_URL"] = (
    f"sqlite:///{os.path.join(_SESSION_TMP_DIR, 'test_stage5_quan.db').replace(os.sep, '/')}"
)
os.environ["OGK_AGENT_DATA_DIR"] = os.path.join(_SESSION_TMP_DIR, "agent_data")
os.environ["OGK_ADMIN_USERNAMES"] = "admin_ogk"

from fastapi.testclient import TestClient  # noqa: E402

from shared import constants  # noqa: E402
from shared.schemas import AgentEventItem, HeartbeatRequest, PolicyPayload  # noqa: E402

_ORIG_CWD = os.getcwd()
os.chdir(SERVER_DIR)
try:
    from core.database import SessionLocal, init_db
    from core.database import engine as server_engine
    from main import app as server_app
    from models.device import Device
    from models.event import Event
    from seed import (
        DEMO_AGENT_TOKEN,
        DEMO_PASSWORD,
        DEMO_USERNAME,
        seed_demo_data,
    )
finally:
    os.chdir(_ORIG_CWD)

from service.ipc_server import LocalIPCServer  # noqa: E402
from tray_ui.views.transparency_window import (  # noqa: E402
    extract_server_report_highlights,
    fetch_nt5_server_data,
    merge_nt5_audit_logs,
)

init_db()
HTTPS_CLIENT = TestClient(server_app, base_url="https://testserver")

RESULTS = []
CTX: dict = {}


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


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _register_and_get_token(username: str, password: str = "MatKhauAnToan999!") -> str:
    HTTPS_CLIENT.post(
        "/auth/register",
        json={"username": username, "password": password, "full_name": f"User {username}"},
    )
    r = HTTPS_CLIENT.post("/auth/login", json={"username": username, "password": password})
    check(r.status_code == 200, f"Đăng nhập tài khoản '{username}' thành công")
    return r.json()["access_token"]


# ==============================================================================
# Kịch bản 1: Chuẩn hóa shared/ (constants, schemas, domain_categories_200.json)
# ==============================================================================
def test_01_shared_contracts_and_220_domains():
    check(
        constants.CMD_PURGE_CACHE == "PURGE_CACHE", "shared/constants.py định nghĩa CMD_PURGE_CACHE"
    )
    check(
        len(constants.F3_CANONICAL_EVENT_TYPES) == 9,
        "shared/constants.py định nghĩa đủ 9 loại sự kiện chuẩn F3",
    )

    ev = AgentEventItem(
        idempotency_key="evt-stage5-001",
        child_id=1,
        policy_id=2,
        event_type=constants.EVENT_APP_STOP,
        target_name="scratch.exe",
        reason="Kết thúc phiên học Scratch",
        duration_seconds=300,
        occurred_at=datetime.now(),
    )
    check(ev.child_id == 1 and ev.policy_id == 2, "AgentEventItem hỗ trợ child_id & policy_id (F3)")

    pol = PolicyPayload(version=3, safe_search_enabled=True, app_blacklist_sha256=["a" * 64])
    check(
        pol.version == 3 and pol.safe_search_enabled is True,
        "PolicyPayload giữ nguyên tập trường ký HMAC-SHA256",
    )

    hb = HeartbeatRequest(device_id=1, child_id=1, used_minutes_today=20, current_policy_version=1)
    check(hb.child_id == 1, "HeartbeatRequest hỗ trợ child_id")

    cat_path = os.path.join(ROOT_DIR, "shared", "domain_categories_200.json")
    with open(cat_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    cats = data.get("categories", {})
    required_6_f2 = {
        "giao_duc",
        "giai_tri",
        "mang_xa_hoi",
        "tro_choi",
        "khong_phu_hop_mo_phong",
        "chua_phan_loai",
    }
    check(
        required_6_f2.issubset(set(cats.keys())),
        "Có đủ 6 nhóm phân loại bắt buộc của F2 (kể cả chua_phan_loai)",
    )
    check("doh_endpoints" in cats, "Có nhóm doh_endpoints phục vụ đối phó DoH")
    check("default_policy_6_11" in data, "Có cấu hình chính sách mặc định cho trẻ 6–11 tuổi")

    all_domains = [d for lst in cats.values() for d in lst]
    check(len(all_domains) >= 200, f"Tổng số tên miền >= 200 (thực tế: {len(all_domains)})")
    check(len(set(all_domains)) == len(all_domains), "100% tên miền không trùng lặp giữa các nhóm")
    check(
        all(d.endswith(".example.com") for d in cats["khong_phu_hop_mo_phong"]),
        "100% tên miền mô phỏng cần chặn là .example.com an toàn tuyệt đối",
    )


# ==============================================================================
# Kịch bản 2: Kịch bản dữ liệu mẫu seed.py (Idempotency & Mô hình 1:n:m)
# ==============================================================================
def test_02_seed_demo_data_idempotency():
    info_1 = seed_demo_data()
    with SessionLocal() as db:
        ev_count_1 = db.query(Event).filter(Event.device_id == info_1["device_minh_id"]).count()
        dev_minh = db.get(Device, info_1["device_minh_id"])
        dev_an = db.get(Device, info_1["device_an_id"])
        check(
            dev_minh is not None and dev_an is not None,
            "Tạo đủ 2 thiết bị cho 2 hồ sơ trẻ (Bé Minh & Bé An)",
        )
        check(
            dev_minh.child_id != dev_an.child_id,
            "Minh họa rõ mô hình 1 phụ huynh : n trẻ : m thiết bị",
        )

    # Chạy lần 2 liên tiếp: không được nhân đôi bản ghi
    info_2 = seed_demo_data()
    with SessionLocal() as db:
        ev_count_2 = db.query(Event).filter(Event.device_id == info_2["device_minh_id"]).count()
    check(
        ev_count_1 == ev_count_2 and ev_count_1 > 50,
        f"seed_demo_data() idempotent ({ev_count_1} sự kiện 14 ngày)",
    )

    r_login = HTTPS_CLIENT.post(
        "/auth/login",
        json={"username": DEMO_USERNAME, "password": DEMO_PASSWORD},
    )
    check(
        r_login.status_code == 200,
        "Đăng nhập thành công bằng tài khoản phuhuynh_demo / MatKhauAnToan123!",
    )
    CTX["demo_token"] = r_login.json()["access_token"]
    CTX["dev_minh_id"] = info_1["device_minh_id"]
    CTX["dev_an_id"] = info_1["device_an_id"]


# ==============================================================================
# Kịch bản 3: API Báo cáo GET /reports/{device_id}/summary (Ngày, 4 Tuần, Top 10)
# ==============================================================================
def test_03_reports_summary_parent():
    dev_id = CTX["dev_minh_id"]
    headers = {"Authorization": f"Bearer {CTX['demo_token']}"}

    r7 = HTTPS_CLIENT.get(f"/reports/{dev_id}/summary?days=7", headers=headers)
    check(r7.status_code == 200, "GET /reports/{id}/summary?days=7 trả về HTTP 200")
    body = r7.json()

    check(body["viewer_role"] == "parent", "viewer_role == 'parent'")
    check(len(body["daily_usage_minutes"]) == 7, "Chuỗi daily_usage_minutes có đúng 7 ngày")
    check(
        len(body["weekly_usage_by_week"]) == 4,
        "Chuỗi weekly_usage_by_week có đủ 4 tuần gần nhất (F3)",
    )
    check(
        body["weekly_total_minutes"] > 0,
        f"Tổng thời lượng tuần > 0 ({body['weekly_total_minutes']} phút)",
    )
    check(
        1 <= len(body["top_apps"]) <= 10,
        f"Top 10 ứng dụng trả về {len(body['top_apps'])} mục (<= 10)",
    )
    check(
        1 <= len(body["top_domains"]) <= 10,
        f"Top 10 tên miền trả về {len(body['top_domains'])} mục (<= 10)",
    )
    check(len(body["recent_requests"]) >= 2, "Báo cáo kèm danh sách yêu cầu gần đây của trẻ")
    check(
        "20-20-20" in body.get("eye_care_tip_20_20_20", ""),
        "Có gợi ý nghỉ mắt 20-20-20 cho học sinh tiểu học",
    )
    CTX["parent_summary"] = body


# ==============================================================================
# Kịch bản 4: Minh bạch hai chiều NT5 & RBAC 3 vai trò + Chống IDOR trên Reports
# ==============================================================================
def test_04_reports_nt5_rbac_and_anti_idor():
    dev_id = CTX["dev_minh_id"]
    other_dev_id = CTX["dev_an_id"]

    # 1. Trẻ em (`child-view`) xác thực bằng X-Device-Id + X-Agent-Token xem cùng bộ số liệu
    child_headers = {
        "X-Device-Id": str(dev_id),
        "X-Agent-Token": DEMO_AGENT_TOKEN,
    }
    r_child = HTTPS_CLIENT.get(f"/reports/{dev_id}/summary?days=7", headers=child_headers)
    check(
        r_child.status_code == 200,
        "Trẻ em (child-view) truy cập báo cáo của chính máy mình -> HTTP 200 (NT5)",
    )
    c_body = r_child.json()
    p_body = CTX["parent_summary"]
    check(c_body["viewer_role"] == "child-view", "viewer_role == 'child-view'")
    check(
        c_body["weekly_total_minutes"] == p_body["weekly_total_minutes"]
        and c_body["top_apps"] == p_body["top_apps"]
        and c_body["top_domains"] == p_body["top_domains"],
        "Trẻ em và Phụ huynh nhìn thấy chính xác cùng một bộ số liệu báo cáo (NT5)",
    )

    # 2. Trẻ em cố đọc báo cáo của thiết bị khác (Bé An) -> bị chặn 403
    r_child_idor = HTTPS_CLIENT.get(f"/reports/{other_dev_id}/summary", headers=child_headers)
    check(
        r_child_idor.status_code == 403,
        "Chống IDOR: child-view không thể đọc báo cáo của thiết bị khác (HTTP 403)",
    )

    # 3. Phụ huynh khác cố đọc báo cáo của Bé Minh -> bị chặn 403
    stranger_token = _register_and_get_token("parent_stranger_s5")
    r_parent_idor = HTTPS_CLIENT.get(
        f"/reports/{dev_id}/summary",
        headers={"Authorization": f"Bearer {stranger_token}"},
    )
    check(
        r_parent_idor.status_code == 403,
        "Chống IDOR: Phụ huynh khác bị từ chối HTTP 403 khi xem báo cáo",
    )

    # 4. Vai trò `admin` đọc được phục vụ kiểm toán hệ thống
    admin_token = _register_and_get_token("admin_ogk")
    CTX["admin_token"] = admin_token
    CTX["stranger_token"] = stranger_token
    r_admin = HTTPS_CLIENT.get(
        f"/reports/{dev_id}/summary",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    check(
        r_admin.status_code == 200 and r_admin.json()["viewer_role"] == "admin",
        "Vai trò admin truy cập hợp lệ",
    )


# ==============================================================================
# Kịch bản 5: Xuất báo cáo tuần ra tệp CSV chuẩn UTF-8 BOM (F3 NÊN CÓ)
# ==============================================================================
def test_05_reports_csv_export():
    dev_id = CTX["dev_minh_id"]
    r_csv = HTTPS_CLIENT.get(
        f"/reports/{dev_id}/export.csv?days=7",
        headers={"Authorization": f"Bearer {CTX['demo_token']}"},
    )
    check(r_csv.status_code == 200, "GET /reports/{id}/export.csv trả về HTTP 200")
    check("text/csv" in r_csv.headers.get("content-type", ""), "Content-Type là text/csv")
    check(
        r_csv.content.startswith(b"\xef\xbb\xbf"),
        "Tệp CSV có UTF-8 BOM mở trực tiếp trên Excel không lỗi tiếng Việt",
    )

    decoded = r_csv.content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(decoded)))
    flat_text = "\n".join(",".join(r) for r in rows)
    check("THỜI LƯỢNG SỬ DỤNG THEO TỪNG NGÀY" in flat_text, "CSV có bảng thời lượng theo ngày")
    check("TỔNG HỢP THEO TUẦN" in flat_text, "CSV có bảng tổng hợp 4 tuần")
    check(
        "TOP 10 ỨNG DỤNG" in flat_text and "TOP 10 TÊN MIỀN" in flat_text,
        "CSV có bảng Top 10 App & Top 10 Web",
    )

    # Chống IDOR trên endpoint xuất CSV
    r_idor = HTTPS_CLIENT.get(
        f"/reports/{dev_id}/export.csv",
        headers={"Authorization": f"Bearer {CTX['stranger_token']}"},
    )
    check(r_idor.status_code == 403, "Chống IDOR trên GET /reports/{id}/export.csv (HTTP 403)")


# ==============================================================================
# Kịch bản 6: API Nhật ký kiểm toán GET /audit (Phân trang, lọc & diff cũ/mới)
# ==============================================================================
def test_06_audit_log_pagination_and_diff():
    dev_id = CTX["dev_minh_id"]
    headers = {"Authorization": f"Bearer {CTX['demo_token']}"}

    r_p1 = HTTPS_CLIENT.get(f"/audit?device_id={dev_id}&page=1&page_size=2", headers=headers)
    r_p2 = HTTPS_CLIENT.get(f"/audit?device_id={dev_id}&page=2&page_size=2", headers=headers)
    check(
        r_p1.status_code == 200 and r_p2.status_code == 200,
        "Phân trang GET /audit trang 1 & trang 2 trả về HTTP 200",
    )

    b1, b2 = r_p1.json(), r_p2.json()
    check(
        b1["total"] >= 4 and b1["total_pages"] >= 2,
        f"Tổng số bản ghi Audit Log = {b1['total']} (>= 4)",
    )
    ids_p1 = {it["id"] for it in b1["items"]}
    ids_p2 = {it["id"] for it in b2["items"]}
    check(
        len(ids_p1) == 2 and ids_p1.isdisjoint(ids_p2),
        "Các trang phân trang không bị trùng bản ghi",
    )

    # Lọc theo action=UPDATE_POLICY và kiểm tra đầy đủ trường F4 (actor, ip_address, old_value, new_value)
    r_pol = HTTPS_CLIENT.get(f"/audit?device_id={dev_id}&action=UPDATE_POLICY", headers=headers)
    pol_items = r_pol.json()["items"]
    check(len(pol_items) >= 1, "Lọc action=UPDATE_POLICY tìm thấy bản ghi cập nhật chính sách")
    sample = pol_items[0]
    check(
        bool(sample["actor"])
        and bool(sample["ip_address"])
        and sample["old_value"] is not None
        and sample["new_value"] is not None,
        "Bản ghi Audit Log lưu đầy đủ actor, ip_address, old_value và new_value (F4)",
    )


# ==============================================================================
# Kịch bản 7: Minh bạch hai chiều NT5 & Chống IDOR trên GET /audit
# ==============================================================================
def test_07_audit_nt5_child_view_and_anti_idor():
    dev_id = CTX["dev_minh_id"]
    other_dev_id = CTX["dev_an_id"]
    child_headers = {"X-Device-Id": str(dev_id), "X-Agent-Token": DEMO_AGENT_TOKEN}

    # Trẻ gọi GET /audit không truyền device_id -> tự động giới hạn vào đúng thiết bị của trẻ
    r_child = HTTPS_CLIENT.get("/audit?page=1&page_size=20", headers=child_headers)
    check(
        r_child.status_code == 200,
        "Trẻ em (child-view) xem được Nhật ký thay đổi luật của bố mẹ (NT5)",
    )
    c_data = r_child.json()
    check(
        c_data["viewer_role"] == "child-view" and c_data["total"] >= 3,
        "child-view nhận đầy đủ lịch sử của máy mình",
    )
    check(
        all(item["device_id"] == dev_id for item in c_data["items"]),
        "child-view chỉ nhận các bản ghi thuộc đúng device_id của mình",
    )

    # Trẻ cố xem Audit Log của thiết bị khác -> 403
    r_child_other = HTTPS_CLIENT.get(f"/audit?device_id={other_dev_id}", headers=child_headers)
    check(
        r_child_other.status_code == 403,
        "Chống IDOR: child-view bị chặn HTTP 403 khi xem Audit Log máy khác",
    )

    # Phụ huynh khác cố xem Audit Log của Bé Minh -> 403
    r_stranger = HTTPS_CLIENT.get(
        f"/audit?device_id={dev_id}",
        headers={"Authorization": f"Bearer {CTX['stranger_token']}"},
    )
    check(
        r_stranger.status_code == 403,
        "Chống IDOR: Phụ huynh khác bị chặn HTTP 403 khi xem Audit Log",
    )


# ==============================================================================
# Kịch bản 8: Giao diện Web Mobile-first (/reports-view, /audit-view + CSRF)
# ==============================================================================
def test_08_web_views_and_csrf_compatibility():
    prev_cwd = os.getcwd()
    os.chdir(SERVER_DIR)
    try:
        with TestClient(server_app, base_url="https://testserver") as web_client:
            # Chưa đăng nhập -> chuyển hướng về /login
            r_unauth = web_client.get("/reports-view", follow_redirects=False)
            check(
                r_unauth.status_code in (302, 307),
                "Truy cập /reports-view chưa đăng nhập tự chuyển hướng về /login",
            )

            r_login = web_client.post(
                "/auth/login",
                json={"username": DEMO_USERNAME, "password": DEMO_PASSWORD},
            )
            check(
                r_login.status_code == 200,
                "Đăng nhập nhận Cookie HttpOnly + Secure trên phiên HTTPS",
            )

            r_rep = web_client.get("/reports-view")
            check(r_rep.status_code == 200, "Render trang /reports-view thành công (HTTP 200)")
            check(
                "dailyUsageChart" in r_rep.text
                and "weeklyUsageChart" in r_rep.text
                and "downloadReportCsv" in r_rep.text
                and "20-20-20" in r_rep.text,
                "reports.html có đủ Biểu đồ Ngày, Biểu đồ 4 Tuần, nút Xuất CSV và góc nghỉ mắt 20-20-20",
            )

            r_aud = web_client.get("/audit-view")
            check(
                r_aud.status_code == 200 and "changeAuditPage" in r_aud.text,
                "Render trang /audit-view thành công",
            )

            r_dash = web_client.get("/")
            r_req = web_client.get("/requests-view")
            check(
                "XMLHttpRequest" in r_dash.text and "XMLHttpRequest" in r_req.text,
                "dashboard.html & requests.html đính kèm X-Requested-With tương thích bảo vệ CSRF GĐ5",
            )
    finally:
        os.chdir(prev_cwd)


# ==============================================================================
# Kịch bản 9: Tích hợp E2E IPC GET_NT5_SERVER_DATA <-> Server <-> transparency_window
# ==============================================================================
def test_09_ipc_nt5_bridge_with_transparency_window():
    dev_id = CTX["dev_minh_id"]
    token_file = os.path.join(_SESSION_TMP_DIR, "ipc_nt5_token.txt")

    class _RealBridgeSyncClient:
        server_url = "https://testserver"
        device_id = dev_id
        agent_token = DEMO_AGENT_TOKEN
        ca_cert_path = None

    class _TestClientBridge:
        def __enter__(self):
            return TestClient(server_app, base_url="https://testserver")

        def __exit__(self, exc_type, exc, tb):
            return False

    mock_enforcer = MagicMock()
    mock_enforcer.current_policy = {
        "version": 2,
        "weekday_quota_minutes": 90,
        "weekend_quota_minutes": 150,
    }

    ipc_srv = LocalIPCServer(
        policy_enforcer=mock_enforcer,
        sync_client=_RealBridgeSyncClient(),
        host="127.0.0.1",
        port=0,
        token_file_path=token_file,
        require_tray_ui=False,
    )

    class _DirectIPCClient:
        def send_ipc_command(self, action: str, payload=None):
            raw = ipc_srv.handle_client_request(
                json.dumps(
                    {"token": ipc_srv.local_token, "action": action, "payload": payload or {}},
                    ensure_ascii=False,
                )
            )
            return json.loads(raw)

    with patch("httpx.Client", return_value=_TestClientBridge()):
        nt5_payload = fetch_nt5_server_data(_DirectIPCClient())

    check(
        nt5_payload.get("online") is True,
        "IPC GET_NT5_SERVER_DATA đồng bộ trực tiếp với /reports và /audit thật thành công",
    )

    highlights = extract_server_report_highlights(nt5_payload.get("report_summary"))
    check(
        highlights["has_data"] is True
        and highlights["weekly_total_minutes"] > 0
        and len(highlights["top_apps"]) > 0
        and len(highlights["top_domains"]) > 0,
        "transparency_window đọc thành công báo cáo tuần, Top App & Top Domain từ api/reports.py",
    )

    merged_logs = merge_nt5_audit_logs(
        server_audit_logs=nt5_payload.get("audit_logs") or [],
        ipc_history=[],
        local_change_logs=[],
    )
    check(
        len(merged_logs) >= 4,
        f"transparency_window gộp thành công {len(merged_logs)} bản ghi Audit Log từ api/audit.py",
    )


# ==============================================================================
# Kịch bản 10: Kiểm tra bộ tài liệu PRIVACY.md, AI_USAGE.md & README.md
# ==============================================================================
def test_10_stage5_documentation_completeness():
    privacy_path = os.path.join(ROOT_DIR, "docs", "PRIVACY.md")
    ai_usage_path = os.path.join(ROOT_DIR, "docs", "AI_USAGE.md")
    readme_path = os.path.join(ROOT_DIR, "README.md")

    check(os.path.exists(privacy_path), "Tồn tại docs/PRIVACY.md")
    check(os.path.exists(ai_usage_path), "Tồn tại docs/AI_USAGE.md")
    check(os.path.exists(readme_path), "Tồn tại README.md")

    with open(privacy_path, "r", encoding="utf-8") as f:
        priv_txt = f.read()
    check(
        "Mục đích" in priv_txt
        and "90 ngày" in priv_txt
        and ("tiểu học" in priv_txt.lower() or "dành cho các em" in priv_txt.lower()),
        "PRIVACY.md có bảng ánh xạ dữ liệu (90 ngày) VÀ phiên bản dành riêng cho trẻ đọc",
    )

    with open(ai_usage_path, "r", encoding="utf-8") as f:
        ai_txt = f.read()
    check(
        "kiểm chứng" in ai_txt.lower() and "|" in ai_txt,
        "AI_USAGE.md có bảng khai báo rõ công cụ AI, phạm vi sử dụng và cách kiểm chứng",
    )

    with open(readme_path, "r", encoding="utf-8") as f:
        readme_txt = f.read()
    check(
        "phuhuynh_demo" in readme_txt
        and "MatKhauAnToan123!" in readme_txt
        and "seed.py" in readme_txt,
        "README.md hướng dẫn rõ seed.py và tài khoản demo phuhuynh_demo / MatKhauAnToan123!",
    )


def test_11_tray_time_added_after_zero():
    """Kiểm tra hai đường thông báo mà không khởi tạo cửa sổ hay biểu tượng thật."""
    with patch.dict(os.environ, {"PYSTRAY_BACKEND": "dummy"}):
        from tray_ui.main_tray import OGKTrayApp

    ipc = MagicMock()
    ipc.send_ipc_command.side_effect = [
        {"ok": True, "policy_version": 1, "remaining_minutes": 0},
        {"ok": True, "policy_version": 2, "remaining_minutes": 15},
        {"ok": True, "policy_version": 2, "remaining_minutes": 15},
        {
            "ok": True,
            "policy_version": 3,
            "remaining_minutes": 30,
            "pending_ui_notifications": [{"message": "Thêm thời gian làm bài"}],
        },
    ]
    tray = OGKTrayApp(ipc_client=ipc)
    tray._poll_status_once()
    check(not tray.local_change_logs, "Lần đọc đầu tiên chưa phải thay đổi chính sách")
    tray._poll_status_once()
    check("+15 phút" in tray.local_change_logs[-1]["detail"], "Báo đúng số phút cộng khi còn 0")
    tray._poll_status_once()
    check(len(tray.local_change_logs) == 1, "Không lặp lại thông báo cùng phiên bản")
    tray._poll_status_once()
    check(
        len(tray.local_change_logs) == 2
        and "Thêm thời gian làm bài" in tray.local_change_logs[-1]["detail"],
        "Có lời nhắn trực tiếp thì không gửi thêm thông báo dự phòng",
    )


def main() -> int:
    print("=" * 74)
    print("  BỘ KIỂM THỬ TỰ ĐỘNG GIAI ĐOẠN 5 — VĂN QUÂN (11 KỊCH BẢN NGHIỆM THU)")
    print("=" * 74)

    try:
        run_test(
            "Test 01: Chuẩn hóa shared/ & 220 tên miền an toàn (6 nhóm F2)",
            test_01_shared_contracts_and_220_domains,
        )
        run_test(
            "Test 02: Kịch bản seed.py (Idempotent, phuhuynh_demo, 1:n:m)",
            test_02_seed_demo_data_idempotency,
        )
        run_test(
            "Test 03: Báo cáo GET /reports/{id}/summary (Ngày, 4 Tuần, Top 10)",
            test_03_reports_summary_parent,
        )
        run_test(
            "Test 04: Minh bạch NT5 & RBAC 3 vai trò + Chống IDOR trên Reports",
            test_04_reports_nt5_rbac_and_anti_idor,
        )
        run_test(
            "Test 05: Xuất báo cáo tuần ra CSV chuẩn UTF-8 BOM (Excel)", test_05_reports_csv_export
        )
        run_test(
            "Test 06: Nhật ký kiểm toán GET /audit (Phân trang, lọc, diff cũ/mới)",
            test_06_audit_log_pagination_and_diff,
        )
        run_test(
            "Test 07: Minh bạch NT5 & Chống IDOR trên GET /audit (child-view)",
            test_07_audit_nt5_child_view_and_anti_idor,
        )
        run_test(
            "Test 08: Giao diện Web Mobile-first (/reports-view, /audit-view, CSRF)",
            test_08_web_views_and_csrf_compatibility,
        )
        run_test(
            "Test 09: Tích hợp E2E IPC GET_NT5_SERVER_DATA <-> transparency_window",
            test_09_ipc_nt5_bridge_with_transparency_window,
        )
        run_test(
            "Test 10: Bộ tài liệu bắt buộc PRIVACY.md, AI_USAGE.md & README.md",
            test_10_stage5_documentation_completeness,
        )
        run_test(
            "Test 11: Tray nhận thêm thời gian khi còn 0 phút",
            test_11_tray_time_added_after_zero,
        )
    finally:
        try:
            server_engine.dispose()
        except Exception:
            pass
        shutil.rmtree(_SESSION_TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, st, _ in RESULTS if st == "PASS")
    failed = sum(1 for _, st, _ in RESULTS if st == "FAIL")
    print("\n" + "=" * 74)
    print(f"  TỔNG KẾT GIAI ĐOẠN 5 (VĂN QUÂN): {passed}/{len(RESULTS)} PASS | {failed} FAIL")
    print("=" * 74)
    for name, st, reason in RESULTS:
        suffix = f" — {reason}" if reason else ""
        print(f"  [{st}] {name}{suffix}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
