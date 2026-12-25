@echo off
setlocal EnableExtensions

:: Homestead Discord Zip Installer Wrapper
:: Automatically elevates via UAC, strips Mark-of-the-Web, and runs install.ps1.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b %errorlevel%
)

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

echo Removing Windows download block attributes (Mark-of-the-Web)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%SCRIPT_DIR%' -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue"

powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\install.ps1" -LocalBundleDir "%SCRIPT_DIR%"
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo Press any key to close this window...
) else (
    echo Installation encountered an error (exit code %EXIT_CODE%).
    echo Press any key to close this window...
)
pause >nul
exit /b %EXIT_CODE%
