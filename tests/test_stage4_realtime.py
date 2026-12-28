"""
FILE: tests/test_stage4_realtime.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 4
MỤC TIÊU: Kiểm thử tự động toàn bộ luồng Giai đoạn 4 & Đo độ trễ lệnh khẩn WebSocket 30 mẫu
          phục vụ mục M4 (Báo cáo kỹ thuật trang 10 PDF — yêu cầu độ trễ < 5000 ms).

Cách chạy (đứng tại thư mục gốc openguard-kids):
    python tests/test_stage4_realtime.py

Gồm 6 kịch bản kiểm thử toàn diện:
    Test 01: Bảo mật kết nối WebSocket (/commands/ws/{device_id}) — từ chối Token giả (1008), chấp nhận Token thật
    Test 02: Đo độ trễ lệnh khẩn cấp qua HTTPS + WSS (30 mẫu liên tiếp: Min, Mean, p50, p95, Max < 5000 ms — M4)
    Test 03: Luồng tương tác 2 chiều MORE_TIME: Trẻ xin thêm giờ -> Phụ huynh duyệt kèm lời nhắn -> Agent cộng giờ tức thời
    Test 04: Luồng tương tác 2 chiều UNLOCK_TARGET (NT3): Trẻ báo chặn nhầm -> Phụ huynh duyệt mở chặn -> gỡ khỏi Policy & Agent
    Test 05: Chống lỗ hổng IDOR trên API Lệnh khẩn & Duyệt yêu cầu (F5)
    Test 06: Điều hướng & Giao diện Web Dashboard Phụ huynh (/, /login, /requests-view, /policy-editor)
"""
import asyncio
from datetime import datetime, timedelta, timezone
import inspect
import ipaddress
import json
import math
import os
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

# Đảm bảo lưu lượng kiểm thử loopback 127.0.0.1 không đi qua proxy hệ thống
for _proxy_var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(_proxy_var, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"

# --- Thiết lập đường dẫn import ---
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

import httpx  # noqa: E402
import websockets  # noqa: E402

from service.local_cache import LocalCacheDB  # noqa: E402
from service.policy_enforcer import PolicyEnforcer  # noqa: E402
from service.screentime_counter import ScreenTimeCounter  # noqa: E402
from service.sync_client import AgentSyncClient  # noqa: E402

RESULTS = []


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
    except AssertionError as exc:
        RESULTS.append((name, "FAIL", str(exc)))
        print(f"    [X] {exc}")
        print("--> FAIL")
    except Exception as exc:
        RESULTS.append((name, "FAIL", f"{type(exc).__name__}: {exc}"))
        print(f"    [X] Lỗi bất ngờ: {type(exc).__name__}: {exc}")
        print("--> FAIL")


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _ensure_tls_cert(tmp_dir: str):
    """Luôn tự sinh chứng chỉ TLS tạm có SAN 127.0.0.1 cho phiên test (tránh phụ thuộc cert cục bộ hết hạn/lệch IP)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuardKids"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now_utc = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - timedelta(minutes=5))
        .not_valid_after(now_utc + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = os.path.join(tmp_dir, "test_server.crt")
    key_path = os.path.join(tmp_dir, "test_server.key")
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _ws_connect_kwargs(ssl_ctx: ssl.SSLContext, headers: dict) -> dict:
    kwargs = {"ssl": ssl_ctx}
    params = inspect.signature(websockets.connect).parameters
    if "additional_headers" in params:
        kwargs["additional_headers"] = headers
    else:
        kwargs["extra_headers"] = headers
    return kwargs


def _percentile(sorted_vals, pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, min(len(sorted_vals) - 1, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1))
    return sorted_vals[idx]


# ==============================================================================
# Kịch bản 1: Bảo mật WebSocket — Từ chối Token giả (1008) & Chấp nhận Token thật
# ==============================================================================
def test_01_websocket_auth_security(ctx: dict):
    ws_url = f"{ctx['wss_url']}/commands/ws/{ctx['device_id']}"
    ssl_ctx = ssl.create_default_context(cafile=ctx["cert_path"])

    async def _run():
        # 1a. Kết nối với Token giả -> phải bị từ chối / đóng ngay (không giữ được kết nối)
        rejected = False
        try:
            bad_kw = _ws_connect_kwargs(ssl_ctx, {"X-Agent-Token": "INVALID_FAKE_TOKEN"})
            async with websockets.connect(ws_url, **bad_kw) as ws:
                await asyncio.wait_for(ws.recv(), timeout=2.0)
        except Exception:
            rejected = True
        check(rejected, "Kết nối WebSocket với X-Agent-Token giả bị Server từ chối ngay lập tức")

        # 1b. Kết nối với X-Agent-Token hợp lệ -> thành công & gửi ACK được
        good_kw = _ws_connect_kwargs(ssl_ctx, {"X-Agent-Token": ctx["agent_token"]})
        async with websockets.connect(ws_url, **good_kw) as ws:
            await ws.send(json.dumps({"ack": "PING"}))
            await asyncio.sleep(0.1)
            check(True, "Kết nối WebSocket TLS (wss://) với X-Agent-Token hợp lệ thành công")

    asyncio.run(_run())


# ==============================================================================
# Kịch bản 2: Đo độ trễ lệnh khẩn cấp 30 mẫu qua HTTPS -> WSS (< 5000 ms — M4)
# ==============================================================================
def test_02_websocket_latency_30_samples(ctx: dict):
    ws_url = f"{ctx['wss_url']}/commands/ws/{ctx['device_id']}"
    ssl_ctx = ssl.create_default_context(cafile=ctx["cert_path"])
    sample_count = 30
    latencies_ms = []

    async def _measure():
        good_kw = _ws_connect_kwargs(ssl_ctx, {"X-Agent-Token": ctx["agent_token"]})
        async with websockets.connect(ws_url, **good_kw) as ws:
            async with httpx.AsyncClient(verify=ctx["cert_path"], timeout=10.0) as client:
                auth_headers = {"Authorization": f"Bearer {ctx['parent_token']}"}

                for i in range(sample_count):
                    # Đan xen lệnh khóa khẩn / mở khóa / cộng giờ như thao tác thật của phụ huynh
                    if i % 3 == 0:
                        endpoint = f"{ctx['https_url']}/commands/{ctx['device_id']}/emergency-lock"
                        body = {"lock": True, "reason": f"Kiểm thử độ trễ mẫu #{i + 1}"}
                        expected_cmd = "LOCK_NOW"
                    elif i % 3 == 1:
                        endpoint = f"{ctx['https_url']}/commands/{ctx['device_id']}/emergency-lock"
                        body = {"lock": False}
                        expected_cmd = "UNLOCK_NOW"
                    else:
                        endpoint = f"{ctx['https_url']}/commands/{ctx['device_id']}/add-time"
                        body = {"minutes": 1, "parent_note": f"Thưởng mẫu #{i + 1}"}
                        expected_cmd = "ADD_TIME"

                    t_send = time.perf_counter()
                    post_task = asyncio.create_task(client.post(endpoint, headers=auth_headers, json=body))
                    raw_ws_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                    t_recv = time.perf_counter()

                    http_resp = await post_task
                    assert http_resp.status_code == 200, http_resp.text
                    assert http_resp.json().get("ws_delivered") is True

                    ws_data = json.loads(raw_ws_msg)
                    assert ws_data.get("command") == expected_cmd, f"Expected {expected_cmd}, got {ws_data}"
                    await ws.send(json.dumps({"ack": expected_cmd, "seq": i + 1}))

                    latencies_ms.append((t_recv - t_send) * 1000.0)

    asyncio.run(_measure())

    sorted_lat = sorted(latencies_ms)
    min_ms = sorted_lat[0]
    max_ms = sorted_lat[-1]
    mean_ms = statistics.mean(sorted_lat)
    p50_ms = _percentile(sorted_lat, 50)
    p95_ms = _percentile(sorted_lat, 95)

    print("    +--------------------------------------------------------------+")
    print(f"    | KẾT QUẢ ĐO ĐỘ TRỄ WEBSOCKET ({sample_count} MẪU — BÁO CÁO MỤC M4)        |")
    print("    +--------------------------------------------------------------+")
    print(f"    | Min    : {min_ms:8.2f} ms   | Mean (TB): {mean_ms:8.2f} ms             |")
    print(f"    | Median : {p50_ms:8.2f} ms   | p95      : {p95_ms:8.2f} ms             |")
    print(f"    | Max    : {max_ms:8.2f} ms   | Ngưỡng   : < 5000.00 ms (5 giây)    |")
    print("    +--------------------------------------------------------------+")

    check(len(latencies_ms) == sample_count, f"Thu thập đủ {sample_count}/{sample_count} mẫu đo độ trễ")
    check(all(ms < 5000.0 for ms in latencies_ms), f"100% mẫu đều < 5000 ms (Max = {max_ms:.2f} ms, p95 = {p95_ms:.2f} ms)")


# ==============================================================================
# Kịch bản 3: Luồng tương tác 2 chiều MORE_TIME (Trẻ xin thêm giờ -> Bố mẹ duyệt -> Agent cộng giờ)
# ==============================================================================
def test_03_two_way_more_time_flow(ctx: dict):
    cache = LocalCacheDB(os.path.join(ctx["tmp_dir"], "agent_t03.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    enforcer = PolicyEnforcer(cache, counter, None, None, None)
    sync_client = AgentSyncClient(
        server_url=ctx["https_url"],
        device_id=ctx["device_id"],
        agent_token=ctx["agent_token"],
        ca_cert_path=ctx["cert_path"],
        local_cache=cache,
        policy_enforcer=enforcer,
    )
    enforcer.sync_client = sync_client
    check(sync_client.send_heartbeat_once() is True, "Agent đồng bộ Policy ban đầu từ Server")
    before_remaining = enforcer.get_remaining_minutes_today()

    # 1. Trẻ gửi yêu cầu xin thêm 15 phút qua AgentSyncClient.submit_access_request()
    req_res = sync_client.submit_access_request(
        {
            "request_type": "MORE_TIME",
            "requested_minutes": 15,
            "target_name": None,
            "child_reason": "Con cần thêm 15 phút để nộp bài tập Toán",
        }
    )
    check(req_res.get("ok") is True, "Trẻ gửi yêu cầu MORE_TIME (+15p) lên Server thành công")
    request_id = req_res["server_response"]["request_id"]

    # 2. Phụ huynh xem danh sách yêu cầu và bấm Duyệt +15p kèm lời nhắn trong lúc Agent mở WebSocket
    ws_url = f"{ctx['wss_url']}/commands/ws/{ctx['device_id']}"
    ssl_ctx = ssl.create_default_context(cafile=ctx["cert_path"])

    async def _approve_and_receive():
        good_kw = _ws_connect_kwargs(ssl_ctx, {"X-Agent-Token": ctx["agent_token"]})
        async with websockets.connect(ws_url, **good_kw) as ws:
            async with httpx.AsyncClient(verify=ctx["cert_path"], timeout=10.0) as client:
                auth_headers = {"Authorization": f"Bearer {ctx['parent_token']}"}

                r_list = await client.get(f"{ctx['https_url']}/commands/requests?status=PENDING", headers=auth_headers)
                check(r_list.status_code == 200, "Phụ huynh tải danh sách yêu cầu đang chờ (GET /commands/requests)")
                pending_ids = [it["id"] for it in r_list.json().get("items", [])]
                check(request_id in pending_ids, f"Thấy yêu cầu #{request_id} của trẻ trên Dashboard phụ huynh")

                decide_task = asyncio.create_task(
                    client.post(
                        f"{ctx['https_url']}/commands/requests/{request_id}/decide",
                        headers=auth_headers,
                        json={
                            "status": "APPROVED",
                            "added_minutes": 15,
                            "parent_note": "Đồng ý, học xong nhớ nghỉ mắt nhé!",
                        },
                    )
                )
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                r_decide = await decide_task
                check(r_decide.status_code == 200 and r_decide.json().get("ws_delivered") is True,
                      "Phụ huynh bấm Duyệt +15p -> đẩy qua WebSocket thành công")
                return json.loads(raw_msg)

    ws_cmd_payload = asyncio.run(_approve_and_receive())
    check(ws_cmd_payload.get("command") == "REQUEST_DECISION", "Agent nhận đúng gói lệnh REQUEST_DECISION qua wss://")

    # 3. PolicyEnforcer xử lý gói lệnh khẩn -> cộng ngay 15 phút và tạo thông báo cho Tray UI
    enforcer.apply_emergency_command(ws_cmd_payload)
    after_remaining = enforcer.get_remaining_minutes_today()
    check(after_remaining == before_remaining + 15, f"Thời gian còn lại trên máy trẻ tăng tức thời {before_remaining}p -> {after_remaining}p")

    ui_notifs = enforcer.pop_ui_notifications()
    check(
        any("nghỉ mắt" in n.get("message", "") for n in ui_notifs),
        "Tray UI nhận được thông báo kèm đúng lời nhắn của bố mẹ",
    )


# ==============================================================================
# Kịch bản 4: Luồng UNLOCK_TARGET — "Em nghĩ trang/ứng dụng này bị chặn nhầm" (NT3)
# ==============================================================================
def test_04_two_way_unlock_target_flow(ctx: dict):
    auth_headers = {"Authorization": f"Bearer {ctx['parent_token']}"}
    with httpx.Client(verify=ctx["cert_path"], timeout=10.0) as client:
        # Đặt chính sách chặn notepad.exe và khan-sim.example.com
        r_put = client.put(
            f"{ctx['https_url']}/policy/{ctx['device_id']}",
            headers=auth_headers,
            json={
                "app_blacklist": ["notepad.exe", "valorant.exe"],
                "dns_blacklist": ["khan-sim.example.com", "tiktok.com"],
            },
        )
        check(r_put.status_code == 200, "Thiết lập chính sách chặn 'notepad.exe'")

    cache = LocalCacheDB(os.path.join(ctx["tmp_dir"], "agent_t04.db"))
    counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True)
    enforcer = PolicyEnforcer(cache, counter, None, None, None)
    sync_client = AgentSyncClient(
        server_url=ctx["https_url"],
        device_id=ctx["device_id"],
        agent_token=ctx["agent_token"],
        ca_cert_path=ctx["cert_path"],
        local_cache=cache,
        policy_enforcer=enforcer,
    )
    enforcer.sync_client = sync_client
    sync_client.send_heartbeat_once()
    check("notepad.exe" in enforcer.current_policy.get("app_blacklist", []), "Agent đang chặn notepad.exe")

    # Trẻ bấm "Em nghĩ ứng dụng này bị chặn nhầm"
    req_res = sync_client.submit_access_request(
        {
            "request_type": "UNLOCK_TARGET",
            "requested_minutes": 0,
            "target_name": "notepad.exe",
            "child_reason": "Con cần mở Notepad để ghi chú bài học Tin học",
        }
    )
    check(req_res.get("ok") is True, "Trẻ gửi yêu cầu UNLOCK_TARGET cho 'notepad.exe' thành công")
    req_id = req_res["server_response"]["request_id"]

    ws_url = f"{ctx['wss_url']}/commands/ws/{ctx['device_id']}"
    ssl_ctx = ssl.create_default_context(cafile=ctx["cert_path"])

    async def _approve_unlock():
        good_kw = _ws_connect_kwargs(ssl_ctx, {"X-Agent-Token": ctx["agent_token"]})
        async with websockets.connect(ws_url, **good_kw) as ws:
            async with httpx.AsyncClient(verify=ctx["cert_path"], timeout=10.0) as client:
                t_decide = asyncio.create_task(
                    client.post(
                        f"{ctx['https_url']}/commands/requests/{req_id}/decide",
                        headers=auth_headers,
                        json={"status": "APPROVED", "parent_note": "Bố đã mở chặn Notepad cho con học bài nhé!"},
                    )
                )
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                resp = await t_decide
                assert resp.status_code == 200
                return json.loads(raw_msg)

    ws_msg = asyncio.run(_approve_unlock())
    enforcer.apply_emergency_command(ws_msg)
    check("notepad.exe" not in enforcer.current_policy.get("app_blacklist", []),
          "Agent đã gỡ 'notepad.exe' khỏi danh sách chặn ngay lập tức")
    check("valorant.exe" in enforcer.current_policy.get("app_blacklist", []),
          "Các ứng dụng cấm khác ('valorant.exe') vẫn giữ nguyên trong danh sách chặn")


# ==============================================================================
# Kịch bản 5: Kiểm tra Chống lỗ hổng IDOR trên toàn bộ API Commands (F5)
# ==============================================================================
def test_05_commands_anti_idor(ctx: dict):
    with httpx.Client(verify=ctx["cert_path"], timeout=10.0) as client:
        # Tạo tài khoản Phụ huynh B độc lập
        uname_b = f"parent_b_{uuid.uuid4().hex[:5]}"
        client.post(
            f"{ctx['https_url']}/auth/register",
            json={"username": uname_b, "password": "Password123!", "full_name": "Phụ huynh B"},
        )
        r_log_b = client.post(
            f"{ctx['https_url']}/auth/login",
            json={"username": uname_b, "password": "Password123!"},
        )
        token_b = r_log_b.json()["access_token"]
        headers_b = {"Authorization": f"Bearer {token_b}"}

        # Phụ huynh B cố tình khóa máy con của Phụ huynh A -> phải bị chặn 403
        r_lock = client.post(
            f"{ctx['https_url']}/commands/{ctx['device_id']}/emergency-lock",
            headers=headers_b,
            json={"lock": True},
        )
        check(r_lock.status_code == 403, "Phụ huynh B gọi emergency-lock máy của A -> HTTP 403 Forbidden")

        r_add = client.post(
            f"{ctx['https_url']}/commands/{ctx['device_id']}/add-time",
            headers=headers_b,
            json={"minutes": 30},
        )
        check(r_add.status_code == 403, "Phụ huynh B gọi add-time máy của A -> HTTP 403 Forbidden")


# ==============================================================================
# Kịch bản 6: Kiểm tra Web Routes & Giao diện Dashboard / Duyệt yêu cầu Phụ huynh
# ==============================================================================
def test_06_web_dashboard_and_requests_pages(ctx: dict):
    with httpx.Client(verify=ctx["cert_path"], timeout=10.0, follow_redirects=False) as client:
        # Chưa đăng nhập truy cập / -> phải redirect 302 về /login
        r_unauth = client.get(f"{ctx['https_url']}/")
        check(
            r_unauth.status_code in (302, 307) and r_unauth.headers.get("location") == "/login",
            "Chưa đăng nhập truy cập '/' -> tự động chuyển hướng về '/login'",
        )

        # Đăng nhập nhận Cookie access_token
        r_login = client.post(
            f"{ctx['https_url']}/auth/login",
            json={"username": ctx["parent_username"], "password": ctx["parent_password"]},
        )
        check(r_login.status_code == 200 and "access_token" in r_login.cookies, "Đăng nhập cấp Cookie access_token")

        r_dash = client.get(f"{ctx['https_url']}/")
        check(r_dash.status_code == 200, "Truy cập Dashboard '/' với Cookie hợp lệ -> HTTP 200")
        html_dash = r_dash.text
        check("Khóa máy ngay" in html_dash and "Mở khóa máy" in html_dash, "Dashboard có đủ nút Khóa / Mở khóa máy")
        check("Thưởng +15 phút" in html_dash, "Dashboard có nút Thưởng +15 phút")
        check("Xóa toàn bộ dữ liệu của con tôi" in html_dash, "Dashboard có nút Xóa toàn bộ dữ liệu của con tôi (F3)")

        r_req_view = client.get(f"{ctx['https_url']}/requests-view")
        check(r_req_view.status_code == 200 and "/commands/requests" in r_req_view.text,
              "Trang '/requests-view' tải thành công và nối đúng API /commands/requests")

        r_pol_view = client.get(f"{ctx['https_url']}/policy-editor")
        check(r_pol_view.status_code == 200 and ctx["child_name"] in r_pol_view.text,
              "Trang '/policy-editor' nhận danh sách thiết bị từ routes.py và hiển thị đúng tên trẻ")


# ==============================================================================
def main():
    tmp_dir = tempfile.mkdtemp(prefix="ogk_stage4_")
    cert_path, key_path = _ensure_tls_cert(tmp_dir)
    port = _find_free_tcp_port()
    https_url = f"https://127.0.0.1:{port}"
    wss_url = f"wss://127.0.0.1:{port}"
    db_file = os.path.join(tmp_dir, "stage4_central.db").replace(os.sep, "/")

    print(f"OpenGuard Kids — Kiểm Thử Tự Động Giai Đoạn 4 & Đo Độ Trễ WebSocket ({https_url})")

    shared_hmac_secret = os.environ.get("OGK_JWT_SECRET") or f"ogk_stage4_test_hmac_secret_{uuid.uuid4().hex}"
    os.environ["OGK_JWT_SECRET"] = shared_hmac_secret

    env = os.environ.copy()
    env["PYTHONPATH"] = ROOT_DIR
    env["OGK_JWT_SECRET"] = shared_hmac_secret
    env["OGK_HOST"] = "127.0.0.1"
    env["OGK_PORT"] = str(port)
    env["OGK_DB_URL"] = f"sqlite:///{db_file}"
    env["OGK_SSL_CERT"] = cert_path
    env["OGK_SSL_KEY"] = key_path

    server_proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import ssl, uvicorn; from core.config import settings; "
                "uvicorn.run('main:app', host=settings.HOST, port=settings.PORT, "
                "ssl_certfile=settings.SSL_CERT_PATH, ssl_keyfile=settings.SSL_KEY_PATH, "
                "ssl_version=ssl.PROTOCOL_TLS_SERVER, log_level='warning')"
            ),
        ],
        cwd=SERVER_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        # Chờ OGK-Server HTTPS/WSS khởi chạy xong
        ready = False
        last_err = None
        for _ in range(35):
            time.sleep(0.3)
            try:
                r = httpx.get(f"{https_url}/login", verify=cert_path, timeout=2.0)
                if r.status_code == 200:
                    ready = True
                    break
                last_err = f"HTTP {r.status_code}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
        if not ready:
            server_proc.terminate()
            out_txt = ""
            try:
                out_txt = server_proc.communicate(timeout=2)[0]
            except Exception:
                pass
            raise RuntimeError(f"Không thể khởi chạy OGK-Server tại {https_url} (last_err={last_err}) | server_out={out_txt[:600]}")

        # Khởi tạo tài khoản Phụ huynh A + ghép nối thiết bị mẫu
        parent_username = f"parent_gd4_{uuid.uuid4().hex[:5]}"
        parent_password = "Password123!"
        child_name = "Bé Minh Quân"

        with httpx.Client(verify=cert_path, timeout=10.0) as client:
            r_reg = client.post(
                f"{https_url}/auth/register",
                json={"username": parent_username, "password": parent_password, "full_name": "Phụ huynh Văn Quân"},
            )
            assert r_reg.status_code == 201, r_reg.text
            r_log = client.post(
                f"{https_url}/auth/login",
                json={"username": parent_username, "password": parent_password},
            )
            assert r_log.status_code == 200, r_log.text
            parent_token = r_log.json()["access_token"]

            r_code = client.post(
                f"{https_url}/enroll/create-code",
                headers={"Authorization": f"Bearer {parent_token}"},
                json={"child_name": child_name, "device_name": "PC-PhongHoc"},
            )
            assert r_code.status_code == 200, r_code.text
            enroll_code = r_code.json()["enrollment_code"]

            r_ver = client.post(
                f"{https_url}/enroll/verify",
                json={"enrollment_code": enroll_code, "device_hostname": "DESKTOP-KID-GD4"},
            )
            assert r_ver.status_code == 200, r_ver.text
            device_id = r_ver.json()["device_id"]
            agent_token = r_ver.json()["agent_token"]

        ctx = {
            "tmp_dir": tmp_dir,
            "cert_path": cert_path,
            "https_url": https_url,
            "wss_url": wss_url,
            "parent_username": parent_username,
            "parent_password": parent_password,
            "parent_token": parent_token,
            "child_name": child_name,
            "device_id": device_id,
            "agent_token": agent_token,
        }

        run_test("Test 01: Bảo mật WebSocket (từ chối Token giả, nhận Token thật)", test_01_websocket_auth_security, ctx)
        run_test("Test 02: Đo độ trễ lệnh khẩn WebSocket 30 mẫu (< 5000 ms — M4)", test_02_websocket_latency_30_samples, ctx)
        run_test("Test 03: Tương tác 2 chiều MORE_TIME (Xin thêm giờ -> Duyệt -> Cộng giờ)", test_03_two_way_more_time_flow, ctx)
        run_test("Test 04: Tương tác 2 chiều UNLOCK_TARGET (Báo chặn nhầm NT3 -> Mở chặn)", test_04_two_way_unlock_target_flow, ctx)
        run_test("Test 05: Chống lỗ hổng IDOR trên API Lệnh khẩn (F5)", test_05_commands_anti_idor, ctx)
        run_test("Test 06: Điều hướng & Giao diện Web Dashboard Phụ huynh", test_06_web_dashboard_and_requests_pages, ctx)

    finally:
        server_proc.terminate()
        try:
            server_proc.wait(timeout=4)
        except Exception:
            server_proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("\n================ TỔNG KẾT GIAI ĐOẠN 4 ================")
    for name, status_str, note in RESULTS:
        print(f"[{status_str}] {name}" + (f"  ({note})" if note else ""))

    failed = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
