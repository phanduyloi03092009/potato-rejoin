@echo off
setlocal EnableExtensions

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
if not defined EXTRA_ARGS goto first_extra_arg
set EXTRA_ARGS=%EXTRA_ARGS% "%~1"
shift
goto parse_args

:first_extra_arg
set EXTRA_ARGS="%~1"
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
chcp 65001 >nul 2>&1
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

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

if exist "%CONFIG_PATH%" goto config_found
if exist "%REPO_ROOT%\%CONFIG_PATH%" set "CONFIG_PATH=%REPO_ROOT%\%CONFIG_PATH%"
if exist "%CONFIG_PATH%" goto config_found
echo [ERROR] Config file not found: %CONFIG_PATH%
echo         Run `potato-rejoin auto-setup --output config.json --backend adb` first.
exit /b 1

:config_found
set "RUN_SERIAL_ARG="
if not "%SERIAL%"=="" set "RUN_SERIAL_ARG=--adb-serial "%SERIAL%""

where potato-rejoin >nul 2>&1
if not errorlevel 1 goto launch_global

call :find_python
if errorlevel 1 exit /b 1

if exist "%REPO_ROOT%\dist\potato-rejoin.pyz" goto launch_pyz
goto launch_module

:launch_global
echo [STEP] Launching potato-rejoin --backend adb...
potato-rejoin run --config "%CONFIG_PATH%" --backend adb %RUN_SERIAL_ARG% %EXTRA_ARGS%
exit /b %ERRORLEVEL%

:launch_pyz
echo [STEP] Launching dist\potato-rejoin.pyz --backend adb...
%PY_CMD% "%REPO_ROOT%\dist\potato-rejoin.pyz" run --config "%CONFIG_PATH%" --backend adb %RUN_SERIAL_ARG% %EXTRA_ARGS%
exit /b %ERRORLEVEL%

:launch_module
echo [INFO] `potato-rejoin` script not in PATH; falling back to `%PY_CMD% -m potato_rejoin`.
if defined PYTHONPATH goto prepend_pythonpath
set "PYTHONPATH=%REPO_ROOT%\src"
goto run_module_cmd

:prepend_pythonpath
set "PYTHONPATH=%REPO_ROOT%\src;%PYTHONPATH%"

:run_module_cmd
%PY_CMD% -m potato_rejoin run --config "%CONFIG_PATH%" --backend adb %RUN_SERIAL_ARG% %EXTRA_ARGS%
exit /b %ERRORLEVEL%

:find_python
set "PY_CMD="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "PY_CMD=py -3"
        exit /b 0
    )
)
where python >nul 2>&1
if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "PY_CMD=python"
        exit /b 0
    )
)
where python3 >nul 2>&1
if not errorlevel 1 (
    python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 (
        set "PY_CMD=python3"
        exit /b 0
    )
)
echo [ERROR] Python 3.10+ was not found ^(checked `py -3`, `python`, `python3`^).
exit /b 1
