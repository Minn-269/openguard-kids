"""Fixed HTTPS sources, validated local snapshots and a single background updater."""

import logging
import os
import re
import tempfile
import threading
import time
from pathlib import Path

import httpx

SOURCES = {
    "adult": "nsfw",
    "gambling": "gambling.mini",
    "threats": "tif.mini",
}
BASE_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/"
MAX_BYTES = 12 * 1024 * 1024
DAY = 86400
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
log = logging.getLogger("OGKFeeds")


def parse_feed(data):
    if not data or len(data) > MAX_BYTES:
        raise ValueError("Invalid list size")
    names = set()
    total = 0
    for raw in data.decode("utf-8-sig").splitlines():
        name = raw.strip().lower()
        if not name or name.startswith("#"):
            continue
        total += 1
        if len(name) <= 253 and DOMAIN.fullmatch(name):
            names.add(name)
    if len(names) < 1000 or len(names) < 0.95 * total:
        raise ValueError("Incomplete or unrecognized domain list")
    return frozenset(names)


def download(category):
    url = BASE_URL + SOURCES[category] + "-onlydomains.txt"
    data = bytearray()
    # No user-supplied URLs, redirects, device credentials or queried names.
    with httpx.stream("GET", url, timeout=15, follow_redirects=False, trust_env=False) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes(65536):
            if len(data) + len(chunk) > MAX_BYTES:
                raise ValueError("List too large")
            data.extend(chunk)
    return data


class DomainFeeds:
    def __init__(self, directory):
        self.directory = Path(directory) if directory else None
        self.domains = {}
        self.updated = {}
        self._enabled = ()
        self._wake = threading.Event()
        self._stop = threading.Event()

    def configure(self, options):
        # A strict policy must not create an implicit exception for the CDN.
        enabled = tuple(
            key
            for key in SOURCES
            if options.get(key) and options.get("auto_update") and not options.get("strict")
        )
        if enabled != self._enabled:
            self._enabled = enabled
            self._wake.set()

    def load_cache(self):
        if not self.directory:
            return
        for key in SOURCES:
            path = self.directory / (key + ".txt")
            try:
                with path.open("rb") as file:
                    self.domains[key] = parse_feed(file.read(MAX_BYTES + 1))
                self.updated[key] = path.stat().st_mtime
            except FileNotFoundError:
                continue
            except (ValueError, OSError) as exc:
                log.warning("Không đọc được bộ lọc %s (%s)", key, type(exc).__name__)

    def refresh(self, key):
        data = download(key)
        names = parse_feed(data)
        if len(names) < len(self.domains.get(key, ())) * 0.5:
            raise ValueError("Unexpectedly short list")
        if self.directory:
            self.directory.mkdir(parents=True, exist_ok=True)
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as file:
                    tmp = Path(file.name)
                    file.write(data)
                    file.flush()
                    os.fsync(file.fileno())
                os.replace(tmp, self.directory / (key + ".txt"))
            finally:
                if tmp:
                    tmp.unlink(missing_ok=True)
        self.domains[key] = names
        self.updated[key] = time.time()
        log.info("Đã nạp %d tên miền cho nhóm %s", len(names), key)

    def run(self):
        while not self._stop.is_set():
            self._wake.clear()
            for key in SOURCES:
                if self._stop.is_set():
                    return
                if key not in self._enabled or 0 <= time.time() - self.updated.get(key, 0) < DAY:
                    continue
                try:
                    self.refresh(key)
                except (ValueError, OSError, httpx.HTTPError) as exc:
                    log.warning("Cập nhật %s thất bại, giữ bản trước (%s)", key, type(exc).__name__)
            self._wake.wait(3600)

    def stop(self):
        self._stop.set()
        self._wake.set()
