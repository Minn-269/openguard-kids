"""
FILE: ogk-agent/service/config.py
Cấu hình đường dẫn và tham số hoạt động của OGK-Agent Service trên máy trẻ.
"""

import os

DATA_DIR = os.getenv("OGK_AGENT_DATA_DIR", "./agent_data")
os.makedirs(DATA_DIR, exist_ok=True)

LOCAL_DB_PATH = os.path.join(DATA_DIR, "agent_cache.db")
LOCAL_TOKEN_FILE = os.path.join(DATA_DIR, "ipc_token.txt")
AGENT_CONFIG_FILE = os.path.join(DATA_DIR, "agent_config.json")
SERVER_CERT_PATH = os.getenv("OGK_SERVER_CERT", "../certs/server.crt")
