@echo off
chcp 65001 >nul
set "CHROME=C:\Program Files\Google\Chrome\Application\chrome.exe"
if not exist "%CHROME%" set "CHROME=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if not exist "%CHROME%" set "CHROME=%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"

if not exist "%CHROME%" (
    echo Khong tim thay Google Chrome. Hay mo trinh duyet thu cong:
    echo   1. Quan ly : http://127.0.0.1:8080/login
    echo   2. May con : http://127.0.0.1:8080/child-demo?autoconnect=minh
    pause
    exit /b 1
)

echo Dang mo 2 cua so Chrome (Trai: Quan ly - Phai: May Con)...
start "" "%CHROME%" --new-window --window-position=0,0 --window-size=860,980 "http://127.0.0.1:8080/login"
timeout /t 1 /nobreak >nul
start "" "%CHROME%" --incognito --new-window --window-position=860,0 --window-size=860,980 "http://127.0.0.1:8080/child-demo?autoconnect=minh"
