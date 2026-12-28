# Tắt sạch OGK-Agent + Tray UI và khôi phục DNS card mạng về tự động (DHCP)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`""
    )
    exit 0
}

Write-Host "[1/3] Dang dung OGK-Agent va Tray UI..." -ForegroundColor Cyan
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" | ForEach-Object {
    if ($_.CommandLine -match "win_service\.py|main_tray\.py|mo_giao_dien_may_con\.py") {
        Write-Host "  -> Dung PID $($_.ProcessId): $($_.CommandLine)"
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[2/3] Dang khoi phuc DNS mang Wi-Fi / Ethernet ve tu dong..." -ForegroundColor Cyan
Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "WSL|Hyper-V|vEthernet|Bluetooth" } | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses -ErrorAction SilentlyContinue
    Write-Host "  -> Da tra DNS goc cho card: $($_.Name)" -ForegroundColor Green
}

Write-Host "[3/3] Xoa bo dem DNS Windows..." -ForegroundColor Cyan
ipconfig /flushdns | Out-Null

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  DA TAT SACH OPENGUARD KIDS VA KHOI PHUC INTERNET XONG!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Get-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-Table -AutoSize
Read-Host "Nhan Enter de dong cua so"
