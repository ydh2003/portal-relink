@echo off
setlocal
set "ROOT=%~dp0.."
set "PYTHONPATH=%ROOT%\src"
set "PYTHON=%ROOT%\.venv\Scripts\python.exe"
set "PORTAL=http://10.253.0.237/srun_portal_pc?ac_id=1&theme=pro"

if not exist "%PYTHON%" (
    echo The local Python environment was not found: "%PYTHON%"
    if /I not "%~1"=="--no-pause" pause
    exit /b 1
)

echo Checking the campus portal. Keep the Ethernet cable connected.
"%PYTHON%" -m internet_guard inspect-srun --srun-portal "%PORTAL%"
set "RESULT=%ERRORLEVEL%"
if /I not "%~1"=="--no-pause" pause
exit /b %RESULT%
