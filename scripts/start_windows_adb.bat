@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "REPO_ROOT=%%~fI"

set "CONFIG_PATH=config.json"
set "PORT=8787"
set "SERIAL=%ADB_SERIAL%"
set "EXTRA_ARGS="

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="-h" goto show_help
if /I "%~1"=="--help" goto show_help
if /I "%~1"=="-c" (
    if "%~2"=="" goto missing_arg
    set "CONFIG_PATH=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--config" (
    if "%~2"=="" goto missing_arg
    set "CONFIG_PATH=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="-s" (
    if "%~2"=="" goto missing_arg
    set "SERIAL=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--serial" (
    if "%~2"=="" goto missing_arg
    set "SERIAL=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="-p" (
    if "%~2"=="" goto missing_arg
    set "PORT=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--port" (
    if "%~2"=="" goto missing_arg
    set "PORT=%~2"
    shift
    shift
    goto parse_args
)
set "EXTRA_ARGS=!EXTRA_ARGS! "%~1""
shift
goto parse_args

:missing_arg
echo [ERROR] Missing argument value for %~1
exit /b 1

:show_help
echo Usage: scripts\start_windows_adb.bat [OPTIONS] [EXTRA_RUN_ARGS...]
echo.
echo Verify ADB device connectivity, forward tcp:8787 via `adb reverse`,
echo and launch `potato-rejoin run --config config.json --backend adb`.
echo.
echo Options:
echo   -c, --config ^<path^>    Path to config JSON (default: config.json)
echo   -s, --serial ^<serial^>  Target ADB device serial (or set ADB_SERIAL)
echo   -p, --port ^<port^>      Dashboard port to reverse-forward (default: 8787)
echo   -h, --help             Show this help message
exit /b 0

:args_done
where adb >nul 2>&1
if errorlevel 1 if exist "C:\platform-tools\adb.exe" set "PATH=C:\platform-tools;%PATH%"
where adb >nul 2>&1
if errorlevel 1 if defined LOCALAPPDATA if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" set "PATH=%LOCALAPPDATA%\Android\Sdk\platform-tools;%PATH%"
where adb >nul 2>&1
if errorlevel 1 if defined USERPROFILE if exist "%USERPROFILE%\platform-tools\adb.exe" set "PATH=%USERPROFILE%\platform-tools;%PATH%"
where adb >nul 2>&1
if errorlevel 1 (
    echo [ERROR] `adb` was not found in PATH or standard Platform-Tools folders. Install Android Platform-Tools and add it to PATH.
    exit /b 1
)

echo === Potato Rejoin - Windows ADB Runner ===
echo [STEP] Checking connected ADB devices...
adb devices
if errorlevel 1 (
    echo [ERROR] Failed to query `adb devices`.
    exit /b 1
)

set "ADB_TARGET_ARGS="
if not "%SERIAL%"=="" set "ADB_TARGET_ARGS=-s "%SERIAL%""

adb %ADB_TARGET_ARGS% get-state >nul 2>&1
if errorlevel 1 (
    echo [ERROR] No ready ADB device found ^(check USB debugging, `adb connect`, or --serial^).
    exit /b 1
)

echo [STEP] Forwarding tcp:%PORT% so mobile Lua bridge reaches Windows dashboard...
adb %ADB_TARGET_ARGS% reverse tcp:%PORT% tcp:%PORT%
if errorlevel 1 (
    echo [ERROR] `adb reverse tcp:%PORT% tcp:%PORT%` failed.
    exit /b 1
)

if not exist "%CONFIG_PATH%" (
    if exist "%REPO_ROOT%\%CONFIG_PATH%" (
        set "CONFIG_PATH=%REPO_ROOT%\%CONFIG_PATH%"
    ) else (
        echo [ERROR] Config file not found: %CONFIG_PATH%
        echo         Run `potato-rejoin auto-setup --output config.json --backend adb` first.
        exit /b 1
    )
)

set "RUN_SERIAL_ARG="
if not "%SERIAL%"=="" set "RUN_SERIAL_ARG=--adb-serial "%SERIAL%""

where potato-rejoin >nul 2>&1
if not errorlevel 1 (
    echo [STEP] Launching potato-rejoin --backend adb...
    potato-rejoin run --config "%CONFIG_PATH%" --backend adb %RUN_SERIAL_ARG% %EXTRA_ARGS%
    exit /b %ERRORLEVEL%
)

echo [INFO] `potato-rejoin` script not in PATH; falling back to `python -m potato_rejoin`.
set "PYTHONPATH=%REPO_ROOT%\src;%PYTHONPATH%"
python -m potato_rejoin run --config "%CONFIG_PATH%" --backend adb %RUN_SERIAL_ARG% %EXTRA_ARGS%
exit /b %ERRORLEVEL%
