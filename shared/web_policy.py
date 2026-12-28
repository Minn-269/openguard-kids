"""Web policy helpers shared with the Windows agent (no server dependencies)."""

import re


def hostname(value: str) -> str:
    """Validate one exact DNS name, never a URL, address, suffix pattern or path."""
    value = value.strip().removesuffix(".").lower()
    try:
        name = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Tên miền không hợp lệ.") from exc
    labels = name.split(".")
    if (
        len(labels) < 2
        or len(name) > 253
        or labels[-1].isdigit()
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in labels)
    ):
        raise ValueError("Chỉ nhập tên miền, không nhập URL, ký tự * hoặc đường dẫn.")
    return name


def approved_host(target: str) -> str:
    # UNLOCK_TARGET is shared with executable names.
    if target.lower().endswith(".exe"):
        return ""
    try:
        return hostname(target)
    except ValueError:
        return ""
