"""Standalone integration test. Uses a private SQLite database and the demo fixture."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from fastapi.testclient import TestClient


def main():
    root = Path(__file__).resolve().parents[1]
    server = root / "ogk-server"
    sys.path[:0] = [str(root), str(server), str(root / "ogk-agent")]
    os.chdir(server)
    with TemporaryDirectory() as tmp:
        os.environ["OGK_DB_URL"] = "sqlite:///" + (Path(tmp) / "web.db").as_posix()
        from core.config import settings
        from core.database import engine, init_db
        from main import app
        from seed import DEMO_AGENT_TOKEN, seed_demo_data
        from service.dns_proxy import LocalDNSProxy
        from service.policy_enforcer import PolicyEnforcer

        try:
            fixture = seed_demo_data()
            device = fixture["enrolled_device_id"]
            with engine.begin() as conn:
                conn.exec_driver_sql("ALTER TABLE policies DROP COLUMN web_filter_json")
                conn.exec_driver_sql("ALTER TABLE devices DROP COLUMN feed_status_json")
            init_db()
            init_db()
            with TestClient(app, base_url="https://testserver") as client:
                agent = {"X-Agent-Token": DEMO_AGENT_TOKEN, "X-Device-Id": str(device)}
                login = client.post(
                    "/auth/login", json={k: fixture[k] for k in ("username", "password")}
                )
                parent = {
                    "Authorization": "Bearer " + login.json()["access_token"],
                    "X-Requested-With": "XMLHttpRequest",
                }
                path = f"/policy/{device}"
                original = client.get(path, headers=parent).json()
                assert not any(original["web_filter"].values())
                for bad in ({"allowlist": ["https://a.example/path"]}, {"unexpected": "abc"}):
                    assert (
                        client.put(path, headers=parent, json={"web_filter": bad}).status_code
                        == 422
                    )
                options = {
                    "ai": True,
                    "gambling": True,
                    "auto_update": True,
                    "allowlist": ["Study.Example.", "study.example"],
                }
                result = client.put(path, headers=parent, json={"web_filter": options})
                assert result.status_code == 200, result.text
                assert result.json()["web_filter"]["allowlist"] == ["study.example"]
                result = client.put(path, headers=parent, json={"web_filter": {"threats": True}})
                assert result.json()["web_filter"]["gambling"]
                snapshot = {"gambling": {"count": 2222, "updated_at": 1750000000}}
                beat = client.post(
                    "/events/heartbeat",
                    headers=agent,
                    json={
                        "device_id": device,
                        "current_policy_version": 0,
                        "used_minutes_today": 1,
                        "feed_status": snapshot,
                        "events_batch": [
                            {
                                "idempotency_key": "web-01",
                                "target_name": "casino.example",
                                "reason": "Cảnh báo thử nghiệm",
                                "event_type": "WEB_WARNING",
                                "occurred_at": datetime.now(timezone.utc).isoformat(),
                            }
                        ],
                    },
                )
                assert beat.status_code == 200, beat.text
                policy = beat.json()["latest_policy"]
                proxy = LocalDNSProxy()
                counter = SimpleNamespace(used_seconds_today=60)
                enforcer = PolicyEnforcer(
                    None, counter, None, proxy, None, hmac_secret=settings.JWT_SECRET_KEY
                )
                assert enforcer.reload_policy(policy)
                assert proxy._is_domain_blocked("casino-jackpot.example")
                assert not enforcer.verify_policy_signature({**policy, "web_filter": {}})
                events = client.get(f"/events/{device}?web_only=true", headers=parent).json()
                assert events["feed_status"] == snapshot
                assert any(x["event_type"] == "WEB_WARNING" for x in events["items"])
                assert all(
                    x["event_type"] in ("WEB_BLOCKED", "WEB_WARNING", "blocked_domain")
                    for x in events["items"]
                )
                request = client.post(
                    f"/commands/{device}/request-access",
                    headers=agent,
                    json={
                        "request_type": "UNLOCK_TARGET",
                        "target_name": "casino-jackpot.example",
                        "child_reason": "Xin bố mẹ kiểm tra lại.",
                    },
                )
                assert request.status_code == 201, request.text
                rid = request.json()["request_id"]
                decision = client.post(
                    f"/commands/requests/{rid}/decide", headers=parent, json={"status": "APPROVED"}
                )
                assert decision.status_code == 200, decision.text
                updated = client.get(path, headers=agent).json()
                assert enforcer.reload_policy(updated)
                assert not proxy._is_domain_blocked("casino-jackpot.example")
                assert proxy._is_domain_blocked("sub.casino-jackpot.example")
                assert "study.example" in updated["web_filter"]["allowlist"]
                print(
                    "PASS migration, validation, signed policy, feed status, reasons and exact approval"
                )
        finally:
            engine.dispose()


if __name__ == "__main__":
    main()
