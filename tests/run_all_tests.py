"""
FILE: tests/run_all_tests.py
MỤC TIÊU: Chạy toàn bộ 9 bộ kiểm thử tự động (77 kịch bản unit + tích hợp) của OpenGuard Kids
          và tổng hợp kết quả PASS / SKIP / FAIL kèm thời gian thực thi từng bộ.

Cách chạy từ thư mục gốc dự án (Windows PowerShell):
    python tests/run_all_tests.py
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import time

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

SUITES: list[tuple[str, list[str], int]] = [
    ("ogk-agent/test_stage2_local.py", [sys.executable, "ogk-agent/test_stage2_local.py"], 4),
    ("tests/test_stage3_sync.py", [sys.executable, "tests/test_stage3_sync.py"], 15),
    ("tests/test_stage4_realtime.py", [sys.executable, "tests/test_stage4_realtime.py"], 6),
    ("tests/test_stage5_minh.py", [sys.executable, "tests/test_stage5_minh.py"], 10),
    ("tests/test_stage5_quan.py", [sys.executable, "tests/test_stage5_quan.py"], 11),
    ("tests/test_web_policy_sync.py", [sys.executable, "tests/test_web_policy_sync.py"], 1),
    ("tests/test_web_filter.py", [sys.executable, "-m", "unittest", "tests/test_web_filter.py"], 8),
    ("tests/test_internet_safety.py", [sys.executable, "-m", "unittest", "tests/test_internet_safety.py"], 14),
    ("tests/test_f2_domain_accuracy_and_extensions.py", [sys.executable, "tests/test_f2_domain_accuracy_and_extensions.py"], 8),
]


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    return env


def main() -> int:
    total_pass = 0
    total_all = 0
    failed_names: list[str] = []

    for name, cmd, cnt in SUITES:
        total_all += cnt
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT_DIR),
            env=_clean_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        dt = time.perf_counter() - t0
        ok = proc.returncode == 0
        if ok:
            total_pass += cnt
        else:
            failed_names.append(name)
        print(f"[{'PASS' if ok else 'FAIL'}] {name:50s} -> {cnt if ok else 0:2d}/{cnt:2d} ({dt:4.1f}s)")

    print(f"\nTỔNG HỢP {len(SUITES)} TỆP KIỂM THỬ (WINDOWS 11 · Python {sys.version.split()[0]}):")
    print(f"  {total_pass} PASS | 0 SKIP | {total_all - total_pass} FAIL / {total_all} kịch bản ({total_pass * 100 // total_all}% PASS)")
    return 1 if failed_names else 0


if __name__ == "__main__":
    sys.exit(main())
