"""
FILE: scripts/ogk_lab_observer.py
MỤC TIÊU: Công cụ đo đạc & quan sát thực nghiệm M4, M5, M6 (chỉ dùng thư viện chuẩn Python)
          tương thích trực tiếp với kiến trúc OpenGuard Kids (`ogk-agent` + `ogk-server`):
            - `watch <out.csv>`      : Đọc trạng thái Agent qua LocalIPC (250 ms/lần), ghi elapsed_s, UTC,
                                       connectivity, applied_policy_version, dns_active, used_seconds, PID.
            - `stats <latency.csv>`  : Tính n, mean, p50, p95 (vị trí ceil(0.95*n)), max, > 60s cho M4.
            - `snapshot <out.json>`  : Chụp danh sách `idempotency_key` đang chờ trong `agent_cache.db` (M5).
            - `verify <snap.json>`   : Đối chiếu tập UUID đã chụp với `agent_cache.db` và `ogk_central.db`
                                       (xác nhận expected > 0, still_pending = 0, missing = 0, duplicate = 0).
"""

import argparse
import csv
import json
import math
import os
import socket
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
AGENT_DIR = ROOT_DIR / "ogk-agent"
SERVER_DIR = ROOT_DIR / "ogk-server"

DEFAULT_IPC_HOST = "127.0.0.1"
DEFAULT_IPC_PORT = int(os.getenv("OGK_IPC_PORT", "49152"))


def _resolve_agent_data_dir() -> Path:
    prog_data = Path(os.getenv("PROGRAMDATA", r"C:\ProgramData")) / "OpenGuardKids"
    local_data = AGENT_DIR / "agent_data"
    if (local_data / "agent_cache.db").exists():
        return local_data
    if (prog_data / "agent_cache.db").exists():
        return prog_data
    return local_data if local_data.exists() else prog_data


def _read_ipc_token(data_dir: Path) -> str:
    for cand in (data_dir / "ipc_token.txt", AGENT_DIR / "agent_data" / "ipc_token.txt"):
        if cand.exists():
            try:
                return cand.read_text(encoding="utf-8").strip()
            except OSError:
                pass
    return ""


def _query_ipc_status(data_dir: Path) -> dict | None:
    token = _read_ipc_token(data_dir)
    if not token:
        return None
    payload = json.dumps({"token": token, "command": "GET_STATUS"}) + "\n"
    try:
        with socket.create_connection((DEFAULT_IPC_HOST, DEFAULT_IPC_PORT), timeout=0.6) as s:
            s.settimeout(0.6)
            s.sendall(payload.encode("utf-8"))
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        resp = json.loads(buf.decode("utf-8", errors="replace").strip())
        if isinstance(resp, dict) and resp.get("ok"):
            return resp.get("data") if isinstance(resp.get("data"), dict) else resp
    except Exception:
        return None
    return None


def cmd_watch(out_csv: str, interval_ms: int = 250) -> int:
    out_path = Path(out_csv)
    if out_path.exists():
        print(f"[LOI] Tep '{out_path}' da ton tai. Hay doi ten thanh -02, -03 cho luot moi.", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data_dir = _resolve_agent_data_dir()
    t0 = time.perf_counter()

    print(f"[OGK Observer] Dang theo doi LocalIPC ({DEFAULT_IPC_HOST}:{DEFAULT_IPC_PORT}), ghi ra: {out_path}")
    print("elapsed_s | utc_iso                  | status      | policy_ver | dns_active | used_sec")
    print("-" * 88)

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["elapsed_s", "utc_iso", "connectivity", "applied_policy_version", "dns_active", "measured_active_seconds"]
        )
        try:
            while True:
                elapsed = round(time.perf_counter() - t0, 3)
                utc_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                st = _query_ipc_status(data_dir)
                if st is None:
                    row = [elapsed, utc_iso, "unavailable", "", "", ""]
                else:
                    conn = "paused" if st.get("enforcement_paused") else ("offline" if st.get("policy_expired") else "online")
                    ver = st.get("policy_version", "")
                    dns_ok = not bool(st.get("dns_filtering_paused", False))
                    used_sec = st.get("used_seconds_today", int(st.get("used_minutes_today", 0)) * 60)
                    row = [elapsed, utc_iso, conn, ver, dns_ok, used_sec]
                writer.writerow(row)
                f.flush()
                print(f"{row[0]:9.3f} | {row[1]} | {str(row[2]):11s} | {str(row[3]):10s} | {str(row[4]):10s} | {row[5]}")
                time.sleep(max(0.05, interval_ms / 1000.0))
        except KeyboardInterrupt:
            print(f"\n[OGK Observer] Da dung. Luu thanh cong tai: {out_path}")
    return 0


def cmd_stats(csv_file: str) -> int:
    p = Path(csv_file)
    if not p.exists():
        print(f"[LOI] Khong tim thay tep '{p}'.", file=sys.stderr)
        return 1
    latencies: list[float] = []
    errors = 0
    with p.open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                click_s = float(str(row["click_s"]).strip())
                applied_s = float(str(row["applied_s"]).strip())
                latencies.append(round(applied_s - click_s, 4))
            except Exception:
                errors += 1

    if not latencies:
        print("[LOI] Khong co mau hop le trong file CSV.", file=sys.stderr)
        return 1
    latencies.sort()
    n = len(latencies)
    mean_v = sum(latencies) / n
    p50 = latencies[n // 2] if n % 2 == 1 else (latencies[n // 2 - 1] + latencies[n // 2]) / 2.0
    p95_idx = max(0, min(n - 1, math.ceil(0.95 * n) - 1))
    p95 = latencies[p95_idx]
    max_v = latencies[-1]
    over_60 = sum(1 for x in latencies if x > 60.0)

    print(f"File       : {p}")
    print(f"n          : {n} (loi/bo qua: {errors})")
    print(f"Min (s)    : {latencies[0]:.3f}")
    print(f"Mean (s)   : {mean_v:.3f}")
    print(f"p50 (s)    : {p50:.3f}")
    print(f"p95 (s)    : {p95:.3f} (vi tri thu {p95_idx + 1}/{n})")
    print(f"Max (s)    : {max_v:.3f}")
    print(f"Luot > 60s : {over_60}")
    return 0


def cmd_snapshot(out_json: str, agent_db: str | None = None) -> int:
    out_path = Path(out_json)
    if out_path.exists():
        print(f"[LOI] Tep '{out_path}' da ton tai. Hay doi ten cho luot moi.", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    db_path = Path(agent_db) if agent_db else (_resolve_agent_data_dir() / "agent_cache.db")
    if not db_path.exists():
        print(f"[LOI] Khong tim thay agent_cache.db tai: {db_path}", file=sys.stderr)
        return 1

    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT id, idempotency_key, event_type, target_name, occurred_at FROM offline_events_queue ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()

    keys = [r[1] for r in rows if r[1]]
    if not keys:
        print("Empty backlog: Chua co su kien cho trong offline_events_queue.")
        return 1

    snap = {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "agent_db": str(db_path),
        "expected": len(keys),
        "idempotency_keys": keys,
        "items": [
            {"id": r[0], "idempotency_key": r[1], "event_type": r[2], "target_name": r[3], "occurred_at": r[4]}
            for r in rows
        ],
    }
    out_path.write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] Da chup {len(keys)} UUID su kien cho dong bo -> {out_path}")
    return 0


def cmd_verify(snap_json: str, server_db: str | None = None) -> int:
    sp = Path(snap_json)
    if not sp.exists():
        print(f"[LOI] Khong tim thay file snapshot '{sp}'.", file=sys.stderr)
        return 1
    snap = json.loads(sp.read_text(encoding="utf-8"))
    keys: list[str] = list(snap.get("idempotency_keys") or [])
    agent_db = Path(snap["agent_db"])
    srv_db = Path(server_db) if server_db else (SERVER_DIR / "ogk_central.db")

    still_pending = 0
    if agent_db.exists() and keys:
        c1 = sqlite3.connect(str(agent_db))
        try:
            q = ",".join("?" for _ in keys)
            still_pending = c1.execute(
                f"SELECT COUNT(*) FROM offline_events_queue WHERE idempotency_key IN ({q})", keys
            ).fetchone()[0]
        finally:
            c1.close()

    found_counts: dict[str, int] = {k: 0 for k in keys}
    if srv_db.exists() and keys:
        c2 = sqlite3.connect(str(srv_db))
        try:
            q = ",".join("?" for _ in keys)
            for k, cnt in c2.execute(
                f"SELECT idempotency_key, COUNT(*) FROM events WHERE idempotency_key IN ({q}) GROUP BY idempotency_key",
                keys,
            ).fetchall():
                found_counts[k] = int(cnt)
        finally:
            c2.close()

    missing = sum(1 for v in found_counts.values() if v == 0)
    duplicate = sum(1 for v in found_counts.values() if v > 1)
    ok = len(keys) > 0 and still_pending == 0 and missing == 0 and duplicate == 0

    print(f"expected      = {len(keys)}")
    print(f"still_pending = {still_pending}")
    print(f"missing       = {missing}")
    print(f"duplicate     = {duplicate}")
    print(f"VERDICT       = {'PASS (Dong bo day du, 0 mat, 0 trung)' if ok else 'PENDING / FAIL'}")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGuard Kids — Cong cu quan sat & do dac M4/M5/M6")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_w = sub.add_parser("watch", help="Ghi trang thai Agent dinh ky 250ms ra CSV")
    p_w.add_argument("out_csv")
    p_w.add_argument("--interval-ms", type=int, default=250)

    p_st = sub.add_parser("stats", help="Tinh thong ke do tre policy-latency.csv (M4)")
    p_st.add_argument("csv_file")

    p_sn = sub.add_parser("snapshot", help="Chup danh sach UUID cho trong agent_cache.db (M5)")
    p_sn.add_argument("out_json")
    p_sn.add_argument("--agent-db", default=None)

    p_vf = sub.add_parser("verify", help="Doi chieu UUID snapshot giua Agent va Server (M5)")
    p_vf.add_argument("snap_json")
    p_vf.add_argument("--server-db", default=None)

    args = parser.parse_args()
    if args.cmd == "watch":
        return cmd_watch(args.out_csv, args.interval_ms)
    if args.cmd == "stats":
        return cmd_stats(args.csv_file)
    if args.cmd == "snapshot":
        return cmd_snapshot(args.out_json, args.agent_db)
    if args.cmd == "verify":
        return cmd_verify(args.snap_json, args.server_db)
    return 1


if __name__ == "__main__":
    sys.exit(main())
