@echo off
chcp 65001 >nul
cd /d "%~dp0"

title Scankey - AI API Key Scanner

echo.
echo ============================================
echo   Scankey - AI API Key Scanner
echo   Scanning GitHub / Gitee / GitLab ...
echo ============================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found! Please install Python 3.10+
    pause
    exit /b 1
)

:: Create venv if not exists
if not exist "venv\" (
    echo [*] Creating virtual environment...
    python -m venv venv
)

:: Activate venv and install deps
call venv\Scripts\activate.bat
pip install -q -r requirements.txt

:: Load env vars from .env
if exist ".env" (
    for /f "tokens=1,2 delims==" %%a in (.env) do (
        set "%%a=%%b"
    )
)

:: Run scan with plaintext keys
echo.
echo [*] Starting scan (--no-redact)...
echo.
python -m scankey.cli scan --no-redact -V

echo.
echo ============================================
echo   Scan complete! Check scankey_results/
echo ============================================
echo.
pause
