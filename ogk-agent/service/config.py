"""
FILE: ogk-agent/service/config.py
Cấu hình đường dẫn và tham số hoạt động của OGK-Agent Service trên máy trẻ.
"""

import os

_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.abspath(os.path.join(_SERVICE_DIR, "..", ".."))
_DEFAULT_SERVER_CERT = os.path.join(_ROOT_DIR, "certs", "server.crt")

DATA_DIR = os.getenv("OGK_AGENT_DATA_DIR", "./agent_data")
os.makedirs(DATA_DIR, exist_ok=True)

LOCAL_DB_PATH = os.path.join(DATA_DIR, "agent_cache.db")
LOCAL_TOKEN_FILE = os.path.join(DATA_DIR, "ipc_token.txt")
LOCAL_IPC_PORT_FILE = os.path.join(DATA_DIR, "ipc_port.txt")
AGENT_CONFIG_FILE = os.path.join(DATA_DIR, "agent_config.json")
SERVER_CERT_PATH = os.getenv("OGK_SERVER_CERT", _DEFAULT_SERVER_CERT)
