@echo off
chcp 65001 >nul
echo ============================================================
echo Phishing URL Detector
echo ============================================================
echo.

cd /d "%~dp0"

python cli.py

pause
