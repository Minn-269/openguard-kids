@echo off
chcp 65001 >nul
for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
set "PYW=%ROOT_DIR%\.venv\Scripts\pythonw.exe"
if not exist "%PYW%" set "PYW=C:\Users\tran van quan\AppData\Local\Programs\Python\Python313\pythonw.exe"
if not exist "%PYW%" set "PYW=pythonw"
start "" "%PYW%" "%~dp0lib\mo_giao_dien_may_con.py"

