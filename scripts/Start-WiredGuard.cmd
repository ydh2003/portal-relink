@echo off
setlocal
set "ROOT=%~dp0.."
set "PYTHONPATH=%ROOT%\src"
set "PYTHON=%ROOT%\.venv\Scripts\python.exe"
set "PORTAL=http://10.253.0.237/srun_portal_pc?ac_id=1&theme=pro"

if not exist "%PYTHON%" (
    echo Local Python environment missing: "%PYTHON%"
    pause
    exit /b 1
)

if /I "%~1"=="--setup" goto setup
if not exist "%LOCALAPPDATA%\InternetGuard\srun-binding.json" goto setup
goto watch

:setup
"%PYTHON%" -m internet_guard srun-setup --srun-portal "%PORTAL%"
if errorlevel 1 (
    pause
    exit /b 1
)

:watch
"%PYTHON%" -m internet_guard srun-watch
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" pause
exit /b %RESULT%
