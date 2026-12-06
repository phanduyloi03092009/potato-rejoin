@echo off
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "REPO_ROOT=%SCRIPT_DIR:~0,-1%"
if not defined REPO_ROOT set "REPO_ROOT=%SCRIPT_DIR%"

if /I "%~1"=="-h" goto show_help
if /I "%~1"=="--help" goto show_help
if "%~1"=="/?" goto show_help

chcp 65001 >nul 2>&1
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

call :find_python
if errorlevel 1 exit /b 1
call :ensure_adb_in_path

if not "%~1"=="" (
    call :run_potato %*
    exit /b %ERRORLEVEL%
)

:menu
echo.
echo ==============================================================
echo   Potato Rejoin - Windows 11 Launcher
echo ==============================================================
echo   [1] Interactive Menu (potato-rejoin menu)
echo   [2] Run Windows ADB + Web Dashboard (scripts\start_windows_adb.bat)
echo   [3] Run Offline --mock Demo + Open Web Dashboard
echo   [4] Build Portable dist\potato-rejoin.pyz
echo   [5] Host 1-Line Termux LAN Installer (scripts\serve_termux.py)
echo   [0] Exit
echo.

set "CHOICE="
set /p "CHOICE=Select option [1/2/3/4/5/0] (default 1): "
setlocal EnableDelayedExpansion
if not defined CHOICE set "CHOICE=1"
set "CHOICE=!CHOICE:"=!"
set "CHOICE=!CHOICE: =!"
if not defined CHOICE set "CHOICE=1"

if "!CHOICE!"=="0" (
    endlocal
    echo Exited.
    exit /b 0
)
if "!CHOICE!"=="1" (
    endlocal
    goto opt_menu
)
if "!CHOICE!"=="2" (
    endlocal
    goto opt_adb
)
if "!CHOICE!"=="3" (
    endlocal
    goto run_mock_demo
)
if "!CHOICE!"=="4" (
    endlocal
    goto opt_build_pyz
)
if "!CHOICE!"=="5" (
    endlocal
    goto host_lan_installer
)

echo [ERROR] Invalid selection: !CHOICE!
endlocal
exit /b 1

:opt_menu
call :run_potato menu
exit /b %ERRORLEVEL%

:opt_adb
call "%REPO_ROOT%\scripts\start_windows_adb.bat"
exit /b %ERRORLEVEL%

:opt_build_pyz
echo [STEP] Building standalone dist\potato-rejoin.pyz...
%PY_CMD% "%REPO_ROOT%\scripts\build_zipapp.py"
exit /b %ERRORLEVEL%

:host_lan_installer
echo [STEP] Starting 1-Line Termux LAN Installer (scripts\serve_termux.py)...
%PY_CMD% "%REPO_ROOT%\scripts\serve_termux.py"
exit /b %ERRORLEVEL%

:run_mock_demo
set "DEMO_CFG=%REPO_ROOT%\config.json"
if not exist "%DEMO_CFG%" (
    echo [INFO] config.json not found; creating default config...
    call :run_potato init-config --output "%DEMO_CFG%"
    if errorlevel 1 exit /b %ERRORLEVEL%
)
call :run_potato run --config "%DEMO_CFG%" --mock --open-browser
exit /b %ERRORLEVEL%

:show_help
echo Usage: PotatoRejoin.bat [OPTIONS ^| CLI_SUBCOMMAND ...]
echo.
echo Windows launcher for Potato Rejoin (prefers dist\potato-rejoin.pyz,
echo falling back to `python -m potato_rejoin`).
echo.
echo Interactive menu options when run without arguments:
echo   [1] Interactive Menu
echo   [2] Run Windows ADB + Web Dashboard (scripts\start_windows_adb.bat)
echo   [3] Run Offline --mock Demo + Open Web Dashboard
echo   [4] Build Portable dist\potato-rejoin.pyz
echo   [5] Host 1-Line Termux LAN Installer (scripts\serve_termux.py)
echo   [0] Exit
echo.
echo Examples:
echo   PotatoRejoin.bat
echo   PotatoRejoin.bat menu
echo   PotatoRejoin.bat --mock
echo   PotatoRejoin.bat run --config config.json --mock --open-browser
echo   PotatoRejoin.bat run --config config.json --backend adb --open-browser
exit /b 0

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
echo [ERROR] Python 3.10+ was not found (checked `py -3`, `python`, `python3`).
exit /b 1

:ensure_adb_in_path
where adb >nul 2>&1
if not errorlevel 1 exit /b 0
if exist "C:\platform-tools\adb.exe" (
    set "PATH=C:\platform-tools;%PATH%"
    exit /b 0
)
if defined LOCALAPPDATA if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" (
    set "PATH=%LOCALAPPDATA%\Android\Sdk\platform-tools;%PATH%"
    exit /b 0
)
if defined USERPROFILE if exist "%USERPROFILE%\platform-tools\adb.exe" (
    set "PATH=%USERPROFILE%\platform-tools;%PATH%"
    exit /b 0
)
exit /b 0

:prepend_pythonpath
if defined PYTHONPATH (
    set "PYTHONPATH=%REPO_ROOT%\src;%PYTHONPATH%"
) else (
    set "PYTHONPATH=%REPO_ROOT%\src"
)
exit /b 0

:run_potato
if exist "%REPO_ROOT%\dist\potato-rejoin.pyz" (
    %PY_CMD% "%REPO_ROOT%\dist\potato-rejoin.pyz" %*
    exit /b %ERRORLEVEL%
)
if exist "%REPO_ROOT%\src\potato_rejoin\__init__.py" call :prepend_pythonpath
%PY_CMD% -m potato_rejoin %*
exit /b %ERRORLEVEL%
