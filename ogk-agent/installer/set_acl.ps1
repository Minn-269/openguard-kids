# ==============================================================================
# FILE: ogk-agent/installer/set_acl.ps1
# PHỤ TRÁCH: Sinh viên 3 (Windows System Lead) - Tuần 4
# MỤC TIÊU: Bảo vệ file cơ sở dữ liệu SQLite cục bộ và file cấu hình Token khỏi bị
#           tài khoản Standard User của trẻ xóa hoặc chỉnh sửa.
# ==============================================================================

$DataDir = "C:\ProgramData\OpenGuardKids"

# TODO [SV3 - Tuần 4]: Sử dụng `icacls` hoặc `Get-Acl` / `Set-Acl` trong PowerShell
# Yêu cầu cần làm:
#   1. Tạo thư mục `$DataDir` nếu chưa tồn tại.
#   2. Vô hiệu hóa quyền kế thừa (Disable Inheritance) trên thư mục `$DataDir`.
#   3. Cấp quyền FullControl (`F`) duy nhất cho `NT AUTHORITY\SYSTEM` và `BUILTIN\Administrators`.
#   4. Cấp quyền Read-Only (`R`) cho file chứa `local_ipc_token.txt` (nếu cần cho Tray UI đọc),
#      nhưng tuyệt đối chặn quyền Modify/Write của nhóm `BUILTIN\Users` lên file `agent_cache.db`.

# --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
