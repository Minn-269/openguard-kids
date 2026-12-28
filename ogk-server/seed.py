"""
FILE: ogk-server/seed.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 5
MỤC TIÊU: Khởi tạo tài khoản Phụ huynh Demo và dữ liệu mẫu 14 ngày an toàn, minh bạch
          để Giảng viên / Hội đồng chấm thi đăng nhập xem ngay Dashboard, Chính sách,
          Yêu cầu 2 chiều, Biểu đồ Ngày/Tuần + Top 10 App/Web và Nhật ký Kiểm toán (Mục 8 - Trang 11 PDF).

Cách chạy:
    cd ogk-server
    python seed.py
"""

import json
import os
import sys
from datetime import datetime, timedelta

# Cho phép chạy trực tiếp từ cả thư mục gốc lẫn thư mục `ogk-server/`
_SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.dirname(_SERVER_DIR)
for _p in (_SERVER_DIR, _ROOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

# Lưu ý: chỉ chuyển CWD về `ogk-server` khi chạy trực tiếp `python ogk-server/seed.py`
if __name__ == "__main__":
    os.chdir(_SERVER_DIR)


from core.database import SessionLocal, init_db  # noqa: E402
from core.security import generate_enrollment_code, hash_password  # noqa: E402
from models.access_request import AccessRequest  # noqa: E402
from models.device import Device  # noqa: E402
from models.event import Event  # noqa: E402
from models.parent import Parent  # noqa: E402
from models.policy import Policy  # noqa: E402
from services.audit_service import record_audit_log  # noqa: E402

DEMO_USERNAME = "phuhuynh_demo"
DEMO_PASSWORD = "MatKhauAnToan123!"
DEMO_FULL_NAME = "Phụ huynh Demo (OpenGuard Kids)"
DEMO_AGENT_TOKEN = "ogk_demo_agent_token_minh_001"


def seed_demo_data() -> dict:
    """Nạp dữ liệu mẫu an toàn (idempotent: chạy lại nhiều lần không nhân đôi dữ liệu)."""
    init_db()
    now_utc = datetime.utcnow()

    with SessionLocal() as db:
        parent = db.query(Parent).filter(Parent.username == DEMO_USERNAME).first()
        created_parent = False
        if parent is None:
            parent = Parent(
                username=DEMO_USERNAME,
                password_hash=hash_password(DEMO_PASSWORD),
                full_name=DEMO_FULL_NAME,
            )
            db.add(parent)
            db.commit()
            db.refresh(parent)
            created_parent = True
            record_audit_log(
                db=db,
                actor=f"Parent:{DEMO_USERNAME}",
                action="PARENT_REGISTER",
                details="Khởi tạo tài khoản Phụ huynh Demo tự động qua seed.py",
                ip_address="127.0.0.1",
            )

        # Kiểm tra thiết bị mẫu số 1 (Bé Minh — đã ghép nối, có dữ liệu 14 ngày)
        dev_minh = (
            db.query(Device)
            .filter(Device.parent_id == parent.id, Device.child_name == "Bé Minh")
            .first()
        )
        if dev_minh is None:
            dev_minh = Device(
                parent_id=parent.id,
                child_id=1,
                child_name="Bé Minh",
                age_group="6-11",
                device_name="Laptop-HocTap-Win11",
                device_fingerprint="WIN11-DEMO-LAPTOP-MINH-01",
                agent_token_hash=hash_password(DEMO_AGENT_TOKEN),
                access_token_expires_at=now_utc + timedelta(minutes=15),
                refresh_token_hash=hash_password(DEMO_AGENT_TOKEN + "_refresh"),
                is_enrolled=True,
                used_minutes_today=42,
                last_heartbeat_at=now_utc - timedelta(seconds=25),
            )
            db.add(dev_minh)
            db.commit()
            db.refresh(dev_minh)

            pol_minh = Policy(
                device_id=dev_minh.id,
                version=2,
                weekday_quota_minutes=90,
                weekend_quota_minutes=150,
                bonus_minutes_today=15,
                is_emergency_locked=False,
                blocked_hours_json={
                    "mon": [{"start": "21:30", "end": "06:00"}],
                    "tue": [{"start": "21:30", "end": "06:00"}],
                    "wed": [{"start": "21:30", "end": "06:00"}],
                    "thu": [{"start": "21:30", "end": "06:00"}],
                    "fri": [{"start": "22:00", "end": "06:00"}],
                },
                app_blacklist_json=["valorant.exe", "robloxplayerbeta.exe", "steam.exe"],
                app_whitelist_json=["code.exe", "winword.exe", "scratch.exe"],
                dns_blacklist_json=[
                    "tiktok.com",
                    "facebook.com",
                    "roblox.com",
                    "adult-test-sim-01.example.com",
                    "gambling-test-sim-01.example.com",
                    "dns.google",
                ],
                safe_search_enabled=True,
            )
            db.add(pol_minh)
            db.commit()

            # Sinh dữ liệu sự kiện 14 ngày (chỉ dùng ứng dụng học tập & tên miền an toàn/mô phỏng .example.com)
            edu_apps = [
                ("code.exe", 1500),
                ("winword.exe", 1140),
                ("chrome.exe", 1320),
                ("scratch.exe", 960),
                ("powerpnt.exe", 720),
                ("mspaint.exe", 540),
                ("calc.exe", 300),
                ("acrobat.exe", 420),
            ]
            queried_domains = [
                "hcmus.edu.vn",
                "khanacademy.org",
                "wikipedia.org",
                "duolingo.com",
                "olm.vn",
                "scratch.mit.edu",
                "vietjack.com",
            ]
            blocked_domains = [
                "tiktok.com",
                "facebook.com",
                "roblox.com",
                "adult-test-sim-01.example.com",
            ]
            blocked_apps = ["valorant.exe", "robloxplayerbeta.exe", "steam.exe"]

            seeded_events = []
            for day_back in range(13, -1, -1):
                day_dt = (now_utc - timedelta(days=day_back)).replace(
                    hour=16, minute=0, second=0, microsecond=0
                )
                # Sự kiện sử dụng ứng dụng hợp lệ
                for idx, (app_name, base_sec) in enumerate(edu_apps):
                    if (day_back + idx) % 2 == 0 or day_back == 0:
                        dur = base_sec + ((day_back * 37 + idx * 53) % 420)
                        if day_back == 0:
                            dur = min(dur, 360)  # giữ tổng hôm nay khớp thực tế ~42 phút
                        seeded_events.append(
                            Event(
                                device_id=dev_minh.id,
                                idempotency_key=f"seed-usage-{dev_minh.id}-d{day_back}-{app_name}",
                                event_type="HEARTBEAT_USAGE",
                                target_name=app_name,
                                reason="Thống kê thời lượng sử dụng ứng dụng định kỳ",
                                duration_seconds=dur,
                                occurred_at=day_dt + timedelta(minutes=idx * 8),
                            )
                        )

                # Sự kiện truy vấn tên miền học tập
                for j, dom in enumerate(queried_domains):
                    if (day_back + j) % 2 == 0:
                        seeded_events.append(
                            Event(
                                device_id=dev_minh.id,
                                idempotency_key=f"seed-dom-{dev_minh.id}-d{day_back}-{dom}",
                                event_type="domain_query",
                                target_name=dom,
                                reason="Truy cập trang học tập hợp lệ",
                                duration_seconds=0,
                                occurred_at=day_dt + timedelta(minutes=15 + j * 4),
                            )
                        )

                # Sự kiện tạm chặn tên miền / ứng dụng nằm trong danh sách giới hạn
                b_dom = blocked_domains[day_back % len(blocked_domains)]
                seeded_events.append(
                    Event(
                        device_id=dev_minh.id,
                        idempotency_key=f"seed-webblk-{dev_minh.id}-d{day_back}",
                        event_type="WEB_BLOCKED",
                        target_name=b_dom,
                        reason="Trang web nằm trong danh sách giới hạn theo độ tuổi 6–11",
                        duration_seconds=0,
                        occurred_at=day_dt + timedelta(hours=2),
                    )
                )
                if day_back % 2 == 0:
                    b_app = blocked_apps[day_back % len(blocked_apps)]
                    seeded_events.append(
                        Event(
                            device_id=dev_minh.id,
                            idempotency_key=f"seed-appblk-{dev_minh.id}-d{day_back}",
                            event_type="APP_BLOCKED",
                            target_name=b_app,
                            reason="Ứng dụng trò chơi bị giới hạn trong khung giờ học",
                            duration_seconds=0,
                            occurred_at=day_dt + timedelta(hours=2, minutes=12),
                        )
                    )

            db.add_all(seeded_events)

            # Yêu cầu tương tác 2 chiều mẫu (1 đã duyệt, 1 đang chờ duyệt để phụ huynh bấm thử ngay)
            db.add_all(
                [
                    AccessRequest(
                        device_id=dev_minh.id,
                        request_type="MORE_TIME",
                        requested_minutes=15,
                        target_name=None,
                        child_reason="Con xin thêm 15 phút để hoàn thành bài thực hành Scratch ạ!",
                        status="APPROVED",
                        parent_note="Bố đồng ý +15 phút, con làm xong nhớ lưu bài nhé!",
                        created_at=now_utc - timedelta(hours=3),
                        resolved_at=now_utc - timedelta(hours=2, minutes=58),
                    ),
                    AccessRequest(
                        device_id=dev_minh.id,
                        request_type="MORE_TIME",
                        requested_minutes=15,
                        target_name=None,
                        child_reason="Con đang làm dở bài trắc nghiệm Toán trên OLM, cho con xin thêm 15 phút ạ.",
                        status="PENDING",
                        parent_note=None,
                        created_at=now_utc - timedelta(minutes=12),
                    ),
                ]
            )
            db.commit()

            record_audit_log(
                db=db,
                actor=f"Parent:{DEMO_USERNAME}",
                action="DEVICE_ENROLLED",
                details=f"Ghép nối thiết bị '{dev_minh.device_name}' cho hồ sơ '{dev_minh.child_name}' (ghi nhận đồng ý của phụ huynh theo Nghị định 13/2023)",
                device_id=dev_minh.id,
                ip_address="127.0.0.1",
                old_value=json.dumps({"is_enrolled": False}, ensure_ascii=False),
                new_value=json.dumps(
                    {"is_enrolled": True, "device_name": dev_minh.device_name}, ensure_ascii=False
                ),
            )
            record_audit_log(
                db=db,
                actor=f"Parent:{DEMO_USERNAME}",
                action="UPDATE_POLICY",
                details=f"Thiết lập chính sách độ tuổi 6–11 cho thiết bị #{dev_minh.id} ('Bé Minh')",
                device_id=dev_minh.id,
                ip_address="127.0.0.1",
                old_value=json.dumps(
                    {"version": 1, "weekday_quota_minutes": 120}, ensure_ascii=False
                ),
                new_value=json.dumps(
                    {"version": 2, "weekday_quota_minutes": 90, "safe_search_enabled": True},
                    ensure_ascii=False,
                ),
            )
            record_audit_log(
                db=db,
                actor=f"Parent:{DEMO_USERNAME}",
                action="ADD_TIME",
                details="Thưởng thêm +15 phút hoàn thành bài tập Toán cho 'Bé Minh'",
                device_id=dev_minh.id,
                ip_address="127.0.0.1",
                old_value=json.dumps({"bonus_minutes_today": 0}, ensure_ascii=False),
                new_value=json.dumps({"bonus_minutes_today": 15}, ensure_ascii=False),
            )
            record_audit_log(
                db=db,
                actor=f"Parent:{DEMO_USERNAME}",
                action="DECIDE_REQUEST_APPROVED",
                details="Phụ huynh APPROVED yêu cầu MORE_TIME (+15p) của 'Bé Minh' — lời nhắn: 'Bố đồng ý +15 phút, con làm xong nhớ lưu bài nhé!'",
                device_id=dev_minh.id,
                ip_address="127.0.0.1",
                old_value=json.dumps({"status": "PENDING"}, ensure_ascii=False),
                new_value=json.dumps(
                    {"status": "APPROVED", "added_minutes": 15}, ensure_ascii=False
                ),
            )

        # Kiểm tra thiết bị mẫu số 2 (Bé An — minh họa 1 phụ huynh : n trẻ : m thiết bị, sẵn mã ghép đôi 10 phút)
        dev_an = (
            db.query(Device)
            .filter(Device.parent_id == parent.id, Device.child_name == "Bé An")
            .first()
        )
        enroll_code_an = None
        if dev_an is None:
            enroll_code_an = generate_enrollment_code()
            dev_an = Device(
                parent_id=parent.id,
                child_id=2,
                child_name="Bé An",
                age_group="6-11",
                device_name="PC-PhongKhach",
                enrollment_code=enroll_code_an,
                enrollment_expires_at=now_utc + timedelta(minutes=10),
                is_enrolled=False,
            )
            db.add(dev_an)
            db.commit()
            db.refresh(dev_an)
            db.add(
                Policy(
                    device_id=dev_an.id,
                    version=1,
                    weekday_quota_minutes=90,
                    weekend_quota_minutes=150,
                    safe_search_enabled=True,
                )
            )
            db.commit()
        else:
            enroll_code_an = dev_an.enrollment_code

        return {
            "username": DEMO_USERNAME,
            "password": DEMO_PASSWORD,
            "created_parent": created_parent,
            "enrolled_device_id": dev_minh.id,
            "pending_device_id": dev_an.id,
            "device_minh_id": dev_minh.id,
            "device_an_id": dev_an.id,
            "pending_enrollment_code": enroll_code_an,
        }


if __name__ == "__main__":
    info = seed_demo_data()
    print("==================================================================")
    print("  OPENGUARD KIDS — ĐÃ KHỞI TẠO DỮ LIỆU MẪU (SEED DATA) THÀNH CÔNG")
    print("==================================================================")
    print(f"  • Tài khoản Phụ huynh Demo : {info['username']}")
    print(f"  • Mật khẩu                 : {info['password']}")
    print(
        f"  • Thiết bị #1 (đã ghép nối): ID = {info['enrolled_device_id']} (Bé Minh — có sẵn 14 ngày biểu đồ)"
    )
    if info["pending_enrollment_code"]:
        print(
            f"  • Thiết bị #2 (chờ ghép)   : ID = {info['pending_device_id']} | Mã 8 ký tự (10p): {info['pending_enrollment_code']}"
        )
    print("  • Truy cập Web Dashboard   : https://127.0.0.1:8443/login")
    print("==================================================================")
