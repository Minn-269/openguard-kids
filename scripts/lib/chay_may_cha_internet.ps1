# ==============================================================================
# OpenGuard Kids — Khởi chạy MÁY CHA XUYÊN MẠNG INTERNET (Cloudflare Tunnel HTTPS)
# Giúp 2 máy ở 2 mạng hoàn toàn khác nhau (Wi-Fi nhà / 4G / Wi-Fi trường)
# kết nối HTTPS + WebSocket thời gian thực mà KHÔNG cần mở port Router,
# KHÔNG cần chung mạng LAN và KHÔNG cần tài khoản Cloud.
# ==============================================================================

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$RootDir = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$ServerDir = Join-Path $RootDir "ogk-server"
$ToolsDir = Join-Path $RootDir "tools"
$Port = 8080

# 1. Tìm Python hợp lệ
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
    Write-Host "[LOI] Khong tim thay Python 3.11+." -ForegroundColor Red
    Read-Host "Nhan Enter de thoat"
    exit 1
}

# 2. Tìm hoặc tự tải cloudflared chính chủ từ Cloudflare GitHub Releases (miễn phí, không cần đăng nhập)
$Cloudflared = Get-Command cloudflared -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
$LocalCf = Join-Path $ToolsDir "cloudflared.exe"
if (-not $Cloudflared -and (Test-Path $LocalCf)) {
    $Cloudflared = $LocalCf
}
if (-not $Cloudflared) {
    New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
    Write-Host "[1/3] Dang tai cloudflared chinh chu tu Cloudflare (chi tai 1 lan ~35MB)..." -ForegroundColor Cyan
    $downloadUrl = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $downloadUrl -OutFile $LocalCf -UseBasicParsing
        $Cloudflared = $LocalCf
        Write-Host "      -> Da tai thanh cong: $LocalCf" -ForegroundColor Green
    } catch {
        Write-Host "[LOI] Khong tai duoc cloudflared tu Internet: $_" -ForegroundColor Red
        Write-Host "      Ban co the cai thu cong bang lenh: winget install Cloudflare.cloudflared" -ForegroundColor Yellow
        Read-Host "Nhan Enter de thoat"
        exit 1
    }
}

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  OPENGUARD KIDS — MAY CHA XUYEN MANG INTERNET (HTTPS + WEBSOCKET)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 3. Khởi động OGK-Server ở chế độ Tunnel (HTTP nội bộ 127.0.0.1:8080, HTTPS do Cloudflare kết cuối)
Write-Host "[2/3] Dang khoi dong OGK-Server (che do Reverse Proxy Tunnel)..." -ForegroundColor Cyan
$env:OGK_HOST = "127.0.0.1"
$env:OGK_PORT = "$Port"
$env:OGK_TUNNEL_MODE = "true"
$env:OGK_COOKIE_SECURE = "auto"
if (-not $env:OGK_JWT_SECRET) {
    $env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
}

Set-Location $ServerDir
& $Py seed.py | Out-Null

$serverProc = Start-Process -FilePath $Py -WorkingDirectory $ServerDir `
    -ArgumentList "main.py" -PassThru -WindowStyle Minimized

Start-Sleep -Seconds 2

# 4. Mở Cloudflare Quick Tunnel và lấy URL công khai https://xxxx.trycloudflare.com
Write-Host "[3/3] Dang mo Cloudflare Tunnel HTTPS cong khai..." -ForegroundColor Cyan
Write-Host "      (Giu cua so nay mo suot qua trinh su dung; nhan Ctrl + C de dung ca Server + Tunnel)" -ForegroundColor Yellow
Write-Host ""

try {
    & $Cloudflared tunnel --url "http://127.0.0.1:$Port" --no-autoupdate 2>&1 | ForEach-Object {
        $line = [string]$_
        if ($line -match "https://[a-zA-Z0-9\-]+\.trycloudflare\.com") {
            $pubUrl = $Matches[0]
            Write-Host ""
            Write-Host "======================================================================" -ForegroundColor Green
            Write-Host "  MAY CHA DA SAN SANG TREN INTERNET!" -ForegroundColor Green
            Write-Host "  • Link Quan ly (mo tren Chrome/DT) : $pubUrl/login" -ForegroundColor Green
            Write-Host "  • Link nhap tren May Con           : $pubUrl" -ForegroundColor Green
            Write-Host "  • Tai khoan Demo                   : phuhuynh_demo / MatKhauAnToan123!" -ForegroundColor Green
            Write-Host "  • Khong can chung Wi-Fi, khong can copy file server.crt!" -ForegroundColor Green
            Write-Host "======================================================================" -ForegroundColor Green
            Write-Host ""
        } else {
            Write-Host $line
        }
    }
} finally {
    Write-Host ""
    Write-Host "[OGK] Dang tat OGK-Server noi bo..." -ForegroundColor Cyan
    if ($serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
}
