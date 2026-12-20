@echo off
setlocal
set "APP_ROOT=%~dp0"
set "PATH=%APP_ROOT%runtime;%APP_ROOT%runtime\DLLs;%APP_ROOT%build;%PATH%"
cd /d "%APP_ROOT%"
"%APP_ROOT%runtime\python.exe" "%APP_ROOT%launcher.py"
if errorlevel 1 (
    echo.
    echo AppMon stopped with an error. Read the message above.
    pause
)
endlocal
