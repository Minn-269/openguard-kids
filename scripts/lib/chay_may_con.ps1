# ==============================================================================
# OpenGuard Kids — Trình setup & khởi chạy nhanh MÁY CON (OGK-Agent + Tray UI)
# Tự động xin quyền Administrator, tải chứng chỉ TLS từ Máy Cha, ghép nối mã
# 8 ký tự, mở Tray UI (NT1) và chạy Agent kèm --manage-dns (tự khôi phục DNS).
# ==============================================================================

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# 1. Tự nâng quyền Administrator để mở DNS Proxy cổng 53 & WindowsDNSGuard
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "[OGK] Dang yeu cau quyen Administrator de chay DNS Proxy cong 53..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`""
    )
    exit 0
}

$RootDir = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$AgentDir = Join-Path $RootDir "ogk-agent"
$CertsDir = Join-Path $RootDir "certs"
$ConfigFile = Join-Path $AgentDir "agent_data\agent_config.json"

# 2. Tìm Python hợp lệ (ưu tiên .venv nếu có, sau đó Python 3.13 / PATH)
$Py = $null
foreach ($cand in @(
    (Join-Path $RootDir ".venv\Scripts\python.exe"),
    "C:\Users\tran van quan\AppData\Local\Programs\Python\Python313\python.exe",
    (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
)) {
    if ($cand -and (Test-Path $cand)) {
        $Py = $cand
        break
    }
}
if (-not $Py) {
    Write-Host "[LOI] Khong tim thay Python 3.11+. Hay cai Python roi chay lai." -ForegroundColor Red
    Read-Host "Nhan Enter de thoat"
    exit 1
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  OPENGUARD KIDS — KHOI CHAY MAY CON (OGK-AGENT + TRAY UI)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  Python : $Py"
Write-Host "  Thu muc: $RootDir"
Write-Host ""

# 3. Kiểm tra xem đã ghép nối chưa (cho phép ghép nối lại nếu muốn đổi Máy Cha)
$needEnroll = -not (Test-Path $ConfigFile)
if (-not $needEnroll) {
    Write-Host "[OK] Tim thay cau hinh da ghep noi tai: $ConfigFile" -ForegroundColor Green
    $re = Read-Host "Ban muon dung cau hinh cu (Enter) hay ghep noi lai voi May Cha moi? (nhap 'y' de ghep lai)"
    if ($re -match "^[yY]") {
        $needEnroll = $true
    }
}

if ($needEnroll) {
    Write-Host ""
    Write-Host "Ho tro CA 2 CHE DO:" -ForegroundColor Cyan
    Write-Host "  - Khac mang Internet : Dan link HTTPS tu May Cha (VD: https://abc-xyz.trycloudflare.com)"
    Write-Host "  - Cung mang LAN/WiFi : Nhap IP May Cha (VD: 172.20.10.2 hoac nhan Enter = 127.0.0.1)"
    $rawServer = Read-Host "Nhap Link HTTPS hoac IP May Cha"
    if ([string]::IsNullOrWhiteSpace($rawServer)) { $rawServer = "127.0.0.1" }
    $rawServer = $rawServer.Trim().TrimEnd("/")

    $isPublicDomain = $false
    if ($rawServer -match "^https?://") {
        $serverUrl = $rawServer
        $uri = [System.Uri]$serverUrl
        $serverIp = $uri.Host
        $serverPort = if ($uri.IsDefaultPort) { if ($uri.Scheme -eq "https") { "443" } else { "80" } } else { [string]$uri.Port }
        if ($uri.Scheme -eq "https" -and $serverIp -notmatch "^(localhost|\d+\.\d+\.\d+\.\d+)$") {
            $isPublicDomain = $true
        }
    } else {
        $serverIp = $rawServer
        $serverPort = Read-Host "Nhap cong HTTPS May Cha (nhan Enter de mac dinh 8443)"
        if ([string]::IsNullOrWhiteSpace($serverPort)) { $serverPort = "8443" }
        $serverPort = $serverPort.Trim()
        $serverUrl = "https://${serverIp}:${serverPort}"
    }

    Write-Host "[1/3] Kiem tra ket noi mang toi ${serverIp}:${serverPort}..." -ForegroundColor Cyan
    $tcp = Test-NetConnection -ComputerName $serverIp -Port ([int]$serverPort) -WarningAction SilentlyContinue
    if (-not $tcp.TcpTestSucceeded) {
        Write-Host "[LOI] Khong ket noi duoc toi ${serverIp}:${serverPort}!" -ForegroundColor Red
        Write-Host "      Hay kiem tra:" -ForegroundColor Yellow
        Write-Host "      - Neu chay khac mang: May Cha dang mo scripts\chay_may_cha_internet.bat va link https://*.trycloudflare.com con hoat dong?"
        Write-Host "      - Neu chay cung mang LAN: 2 may chung Hotspot va May Cha da mo Firewall cong 8443 chua?"
        Read-Host "Nhan Enter de thoat"
        exit 1
    }
    Write-Host "      -> Ket noi thong mang (TCP OK)!" -ForegroundColor Green

    if ($isPublicDomain) {
        $certPath = "system"
        Write-Host "[2/3] Ten mien HTTPS cong khai -> Tu dong dung kho chung chi CA he thong (khong can file server.crt)!" -ForegroundColor Green
    } else {
        # Tự động tải chứng chỉ công khai (public .crt) từ Server HTTPS LAN để ghim TLS phòng Lab
        New-Item -ItemType Directory -Force -Path $CertsDir | Out-Null
        $certPath = Join-Path $CertsDir "server_from_parent.crt"
        Write-Host "[2/3] Dang tai chung chi cong khai (server.crt) tu May Cha LAN..." -ForegroundColor Cyan
        $env:OGK_FETCH_HOST = $serverIp
        $env:OGK_FETCH_PORT = $serverPort
        $env:OGK_FETCH_OUT = $certPath
        & $Py -c "import os, ssl; pem = ssl.get_server_certificate((os.environ['OGK_FETCH_HOST'], int(os.environ['OGK_FETCH_PORT']))); open(os.environ['OGK_FETCH_OUT'], 'w', encoding='utf-8').write(pem); print('      -> Da luu chung chi cong khai:', os.environ['OGK_FETCH_OUT'])"
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $certPath)) {
            $fallbackCert = Join-Path $CertsDir "server.crt"
            if (Test-Path $fallbackCert) { $certPath = $fallbackCert } else { $certPath = "" }
        }
    }

    Write-Host "[3/3] Ghep noi thiet bi bang ma 8 ky tu tu Dashboard May Cha" -ForegroundColor Cyan
    $code = Read-Host "Nhap ma ghep noi 8 ky tu (lay tu nut 'Them thiet bi' tren May Cha)"
    if ([string]::IsNullOrWhiteSpace($code)) {
        Write-Host "[LOI] Ban chua nhap ma 8 ky tu." -ForegroundColor Red
        Read-Host "Nhan Enter de thoat"
        exit 1
    }

    Set-Location $AgentDir
    & $Py "installer\enroll_cli.py" --server $serverUrl --code $code.Trim().ToUpper() --cert $certPath
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[LOI] Ghep noi that bai! Kiem tra lai ma 8 ky tu (hieu luc 10 phut)." -ForegroundColor Red
        Read-Host "Nhan Enter de thoat"
        exit 1
    }
}

Write-Host ""
$lockChoice = Read-Host "Che do khoa man hinh: Nhan Enter de KHOA WINDOWS THAT (quay clip) hoac nhap 'd' cho --dry-run (khong khoa man hinh)"
$agentArgs = @("service\win_service.py", "debug", "--manage-dns")
if ($lockChoice -match "^[dD]") {
    $agentArgs = @("service\win_service.py", "debug", "--dry-run", "--manage-dns")
    Write-Host "-> Dang chay che do: --dry-run --manage-dns (Chan Web/App that, khong khoa man hinh)" -ForegroundColor Yellow
} else {
    Write-Host "-> Dang chay che do: THUC THI THAT 100% (--manage-dns + Khoa man hinh that)" -ForegroundColor Green
}

# 4. Mở cửa sổ Tray UI hiển thị biểu tượng khay hệ thống (Bắt buộc theo NT1)
Write-Host ""
Write-Host "[Tray UI] Dang mo bieu tuong khay he thong OpenGuard Kids (NT1)..." -ForegroundColor Cyan
Start-Process -FilePath $Py -WorkingDirectory $AgentDir -ArgumentList "tray_ui\main_tray.py"

Start-Sleep -Milliseconds 1200

# 5. Chạy OGK-Agent trực tiếp trong cửa sổ Admin này (Ctrl+C hoặc nút X tự khôi phục DNS!)
Set-Location $AgentDir
$env:OGK_POLICY_HMAC_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Green
Write-Host "  MAY CON DANG CHAY! (Bieu tuong khien hien o goc duoi phai)" -ForegroundColor Green
Write-Host "  Nhan Ctrl + C trong cua so nay de DUNG va TU DONG KHOI PHUC DNS." -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Green
Write-Host ""

& $Py @agentArgs

Write-Host ""
Write-Host "[OGK] Da dung Agent va khoi phuc cau hinh DNS goc." -ForegroundColor Cyan
Read-Host "Nhan Enter de dong cua so"
