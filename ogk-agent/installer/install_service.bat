@echo off
setlocal EnableExtensions
REM ==============================================================================
REM FILE: ogk-agent/installer/install_service.bat
REM PHU TRACH: Quang Minh - Giai doan 5 (Dong goi Windows Service, SCM Recovery & ACL)
REM MUC TIEU: Cai dat OGK-Agent thanh Windows Service chay duoi quyen LocalSystem,
REM           cau hinh SCM tu khoi dong lai sau 5 giay neu bi tat trai phep,
REM           khoa quyen NTFS ACL cho C:\ProgramData\OpenGuardKids va khoi chay dich vu.
REM ==============================================================================

set "SERVICE_NAME=OGKAgentService"
set "DATA_DIR=C:\ProgramData\OpenGuardKids"
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "AGENT_DIR=%%~fI"
for %%I in ("%AGENT_DIR%\..") do set "ROOT_DIR=%%~fI"

echo ==============================================================================
echo [OGK-Installer] Dang cai dat OGK-Agent Windows Service (%SERVICE_NAME%)...
echo ==============================================================================

REM Kiem tra quyen Administrator (bat buoc de dang ky Windows Service & dat ACL)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [LOI] Vui long chay file nay bang quyen Administrator ^(Run as Administrator^).
    exit /b 1
)

REM Uu tien dung Python trong .venv cua du an, neu khong co thi dung python trong PATH
set "PYTHON_EXE=python"
if exist "%ROOT_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%ROOT_DIR%\.venv\Scripts\python.exe"
)
echo [OGK-Installer] Su dung Python: "%PYTHON_EXE%"
echo [OGK-Installer] Thu muc du lieu bao ve: "%DATA_DIR%"

REM Thiet lap bien moi truong he thong de Service LocalSystem luon luu du lieu trong ProgramData
set "OGK_AGENT_DATA_DIR=%DATA_DIR%"
setx /M OGK_AGENT_DATA_DIR "%DATA_DIR%" >nul 2>&1
if %errorlevel% neq 0 (
    echo [CANH BAO] Khong the ghi bien moi truong he thong OGK_AGENT_DATA_DIR.
)

REM Buoc 1: Tao thu muc du lieu & khoa quyen NTFS ACL truoc khi khoi chay Service
echo.
echo [Buoc 1/4] Tao va khoa quyen NTFS ACL cho "%DATA_DIR%"...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%set_acl.ps1" -DataDir "%DATA_DIR%"
if %errorlevel% neq 0 (
    echo [LOI] Khong the ap dung quyen ACL qua set_acl.ps1.
    exit /b 1
)

REM Buoc 2: Dang ky Windows Service tu service\win_service.py voi co --startup auto
echo.
echo [Buoc 2/4] Dang ky Windows Service "%SERVICE_NAME%" ^(tu dong chay cung Windows^)...
"%PYTHON_EXE%" "%AGENT_DIR%\service\win_service.py" --startup auto install
if %errorlevel% neq 0 (
    echo [LOI] Dang ky Windows Service that bai. Hay kiem tra da cai dat pywin32 chua.
    exit /b 1
)

REM Buoc 3: Cau hinh Windows SCM Recovery Options tu khoi dong lai sau 5 giay (5000 ms)
echo.
echo [Buoc 3/4] Cau hinh SCM Recovery ^(tu khoi dong lai sau 5 giay neu bi dung dot ngot^)...
sc.exe failure "%SERVICE_NAME%" reset= 60 actions= restart/5000/restart/5000/restart/5000
if %errorlevel% neq 0 (
    echo [LOI] Khong the cau hinh sc.exe failure cho "%SERVICE_NAME%".
    exit /b 1
)
sc.exe failureflag "%SERVICE_NAME%" 1
if %errorlevel% neq 0 (
    echo [CANH BAO] Khong the bat failureflag=1 cho "%SERVICE_NAME%".
)

REM Buoc 4: Khoi chay dich vu va ap dung lai ACL cho các tep DB/Token vua duoc tao
echo.
echo [Buoc 4/4] Dang khoi chay dich vu "%SERVICE_NAME%"...
net start "%SERVICE_NAME%"
if %errorlevel% neq 0 (
    echo [LOI] Khong the khoi chay "%SERVICE_NAME%". Hay kiem tra Event Viewer hoac log Service.
    exit /b 1
)

timeout /t 2 /nobreak >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%set_acl.ps1" -DataDir "%DATA_DIR%" >nul 2>&1

echo.
echo ==============================================================================
echo [OGK-Installer] CAI DAT THANH CONG!
echo   - Dich vu     : %SERVICE_NAME% ^(Auto-start, SCM restart/5000ms^)
echo   - Du lieu ACL : %DATA_DIR% ^(Chi SYSTEM va Administrators co quyen ghi/xoa^)
echo ==============================================================================
exit /b 0
