@echo off
chcp 65001 >nul
echo ============================================================
echo Phishing URL Detector
echo ============================================================
echo.

cd /d "%~dp0"

python src\phishing_detector.py

if %errorlevel% equ 0 (
    echo.
    echo Model trained successfully!
    echo.
    echo To use the detector, run: python cli.py
) else (
    echo.
    echo Error training model.
)

pause
