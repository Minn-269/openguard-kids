@echo off
chcp 65001 >nul
set "PYW=C:\Users\tran van quan\AppData\Local\Programs\Python\Python313\pythonw.exe"
if not exist "%PYW%" set "PYW=pythonw"
start "" "%PYW%" "%~dp0mo_giao_dien_may_con.py"

