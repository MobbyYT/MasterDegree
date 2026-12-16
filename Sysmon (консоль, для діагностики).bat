@echo off
chcp 65001 >nul
"%~dp0runtime\python.exe" -E -s "%~dp0app\launcher.py" --data "%~dp0data" --console
pause
