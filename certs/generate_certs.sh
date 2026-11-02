#!/usr/bin/env bash
# ==============================================================================
# PHỤ TRÁCH: Văn Quân - Giai đoạn 1
# MỤC TIÊU: Sinh cặp khóa bí mật (server.key) và Chứng chỉ số tự ký (server.crt)
#           hỗ trợ TLS 1.2+ kèm Subject Alternative Name (SAN) cho IP LAN và localhost.
# ==============================================================================

set -e

# Tắt tính năng tự động đổi dấu '/' thành đường dẫn ổ C:/ của Git Bash trên Windows (MINGW64)
export MSYS_NO_PATHCONV=1

LAN_IP=${1:-127.0.0.1}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[Thông báo] Đang bắt đầu tạo khóa bí mật (server.key) và chứng chỉ số (server.crt) cho địa chỉ IP: ${LAN_IP}..."

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout server.key \
  -out server.crt \
  -days 365 \
  -subj "/C=VN/ST=HCM/L=HCM/O=OpenGuardKids/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${LAN_IP}"

echo "[Thông báo] Thông tin chứng chỉ vừa khởi tạo:"
openssl x509 -in server.crt -noout -subject -ext subjectAltName

echo "[Hoàn tất] Đã tạo thành công 2 file certs/server.key và certs/server.crt!"