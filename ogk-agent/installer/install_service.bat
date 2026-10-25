@echo off
REM ==============================================================================
REM FILE: ogk-agent/installer/install_service.bat
REM PHỤ TRÁCH: Sinh viên 3 (Windows System Lead) - Tuần 4
REM MỤC TIÊU: Cài đặt OGK-Agent thành Windows Service chạy dưới quyền LocalSystem
REM           và cấu hình SCM Recovery Options tự khởi động lại nếu bị tắt trái phép.
REM ==============================================================================

echo [OGK-Installer] Dang cai dat OGK-Agent Windows Service (Yeu cau quyen Administrator)...

REM TODO [SV3 - Tuần 4]: Hoàn thiện các lệnh đăng ký và chống vượt rào (Tamper Resistance)
REM Yêu cầu cần làm (Mục 3 & Mục 5 trong Đặc tả):
REM   Bước 1: Cài đặt Windows Service từ file `service\win_service.py` với cờ `--startup auto`:
REM           python service\win_service.py --startup auto install
REM   Bước 2: Cấu hình Windows Service Control Manager (SCM) tự động khởi động lại dịch vụ
REM           sau 5 giây (5000 ms) nếu tiến trình bị crash hoặc bị kill bằng lệnh `sc.exe failure`:
REM           sc failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000
REM           sc failureflag OGKAgentService 1
REM   Bước 3: Gọi script PowerShell `set_acl.ps1` để khóa quyền sửa/xóa thư mục dữ liệu SQLite cục bộ.
REM   Bước 4: Khởi chạy dịch vụ: `net start OGKAgentService`

REM --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
