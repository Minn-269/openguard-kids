# ==============================================================================
# FILE: ogk-agent/installer/set_acl.ps1
# PHỤ TRÁCH: Quang Minh - Giai đoạn 5 (Khóa quyền NTFS ACL cho ProgramData - F5)
# MỤC TIÊU: Bảo vệ cơ sở dữ liệu SQLite cục bộ (`agent_cache.db`) và cấu hình
#           Token (`agent_config.json`) khỏi bị tài khoản Standard User của trẻ
#           xóa, sửa hoặc đọc trộm; chỉ cho phép nhóm Users đọc duy nhất `ipc_token.txt`
#           để Tray UI giao tiếp hợp lệ với Windows Service.
# ==============================================================================

param(
    [string]$DataDir = "C:\ProgramData\OpenGuardKids"
)

$ErrorActionPreference = "Stop"

# Dùng Well-Known SIDs chuẩn của Windows để chạy chính xác trên mọi ngôn ngữ hệ điều hành:
#   *S-1-5-18      = NT AUTHORITY\SYSTEM
#   *S-1-5-32-544  = BUILTIN\Administrators
#   *S-1-5-32-545  = BUILTIN\Users (Tài khoản Standard User của trẻ)
#   *S-1-1-0       = Everyone
$SidSystem   = "*S-1-5-18"
$SidAdmins   = "*S-1-5-32-544"
$SidUsers    = "*S-1-5-32-545"
$SidEveryone = "*S-1-1-0"

function Invoke-Icacls {
    param([string[]]$Arguments)
    & icacls.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Lệnh icacls thất bại (ExitCode=$LASTEXITCODE): icacls $($Arguments -join ' ')"
    }
}

Write-Host "[OGK-ACL] Đang thiết lập quyền bảo vệ NTFS cho: $DataDir"

# Bước 1: Tạo thư mục dữ liệu nếu chưa tồn tại
if (-not (Test-Path -LiteralPath $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    Write-Host "[OGK-ACL] Đã tạo mới thư mục: $DataDir"
}

# Bước 2: Vô hiệu hóa kế thừa (Disable Inheritance) trên thư mục gốc và chỉ cấp FullControl
# cho SYSTEM và Administrators; gỡ bỏ hoàn toàn quyền của Users và Everyone trên thư mục gốc.
Invoke-Icacls -Arguments @(
    $DataDir,
    "/inheritance:r",
    "/grant:r", "${SidSystem}:(OI)(CI)F",
    "/grant:r", "${SidAdmins}:(OI)(CI)F",
    "/remove:g", $SidUsers,
    "/remove:g", $SidEveryone
)
Write-Host "[OGK-ACL] Đã tắt kế thừa và giới hạn toàn quyền thư mục cho SYSTEM & Administrators."

# Bước 3: Khóa chặt các tệp nhạy cảm (SQLite cache + cấu hình token Agent)
# Chặn tuyệt đối quyền Modify/Write/Delete của nhóm Users (tài khoản Standard User của trẻ)
$ProtectedFiles = @(
    "agent_cache.db",
    "agent_cache.db-wal",
    "agent_cache.db-shm",
    "agent_config.json",
    "agent_master.key",
    "dns_backup.json",
    "server.crt"
)
foreach ($FileName in $ProtectedFiles) {
    $TargetPath = Join-Path -Path $DataDir -ChildPath $FileName
    if (Test-Path -LiteralPath $TargetPath) {
        Invoke-Icacls -Arguments @(
            $TargetPath,
            "/inheritance:r",
            "/grant:r", "${SidSystem}:(F)",
            "/grant:r", "${SidAdmins}:(F)",
            "/remove:g", $SidUsers,
            "/remove:g", $SidEveryone,
            "/deny", "${SidUsers}:(M,W,D)"
        )
        Write-Host "[OGK-ACL] Đã khóa chống sửa/xóa cho tệp nhạy cảm: $FileName"
    }
}

# Bước 4: Cấp quyền CHỈ ĐỌC (Read-Only) cho `ipc_token.txt` để Tray UI (Standard User)
# đọc được Local Token kết nối IPC 127.0.0.1:49152 nhưng không thể sửa hoặc xóa tệp này.
$IpcTokenPath = Join-Path -Path $DataDir -ChildPath "ipc_token.txt"
if (-not (Test-Path -LiteralPath $IpcTokenPath)) {
    New-Item -ItemType File -Path $IpcTokenPath -Force | Out-Null
}
Invoke-Icacls -Arguments @(
    $IpcTokenPath,
    "/inheritance:r",
    "/grant:r", "${SidSystem}:(F)",
    "/grant:r", "${SidAdmins}:(F)",
    "/grant:r", "${SidUsers}:(R)",
    "/remove:g", $SidEveryone
)
Write-Host "[OGK-ACL] Đã cấu hình chỉ đọc (Read-Only) cho ipc_token.txt đối với nhóm Users."

$IpcPortPath = Join-Path -Path $DataDir -ChildPath "ipc_port.txt"
if (Test-Path -LiteralPath $IpcPortPath) {
    Invoke-Icacls -Arguments @(
        $IpcPortPath,
        "/inheritance:r",
        "/grant:r", "${SidSystem}:(F)",
        "/grant:r", "${SidAdmins}:(F)",
        "/grant:r", "${SidUsers}:(R)",
        "/remove:g", $SidEveryone
    )
    Write-Host "[OGK-ACL] Đã cấu hình chỉ đọc (Read-Only) cho ipc_port.txt đối với nhóm Users."
}

# Bước 5: In bảng kiểm chứng ACL sau khi áp dụng
Write-Host "[OGK-ACL] Kết quả quyền NTFS hiện tại trên ${DataDir}:"
& icacls.exe $DataDir
Write-Host "[OGK-ACL] Hoàn tất khóa quyền NTFS bảo vệ dữ liệu OGK-Agent."
