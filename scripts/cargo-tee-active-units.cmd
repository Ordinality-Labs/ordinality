@echo off
if "%ORD_REAL_CARGO%"=="" (
    echo cargo-tee-active-units.cmd: ORD_REAL_CARGO is not set 1>&2
    exit /b 2
)
if not "%~1"=="test" (
    "%ORD_REAL_CARGO%" %*
    exit /b %ERRORLEVEL%
)
if "%ORD_ACTIVE_UNITS_FILE%"=="" (
    "%ORD_REAL_CARGO%" %*
    exit /b %ERRORLEVEL%
)
if not "%ORD_TEE_PYTHON%"=="" (
    "%ORD_TEE_PYTHON%" "%~dp0cargo_tee_active_units.py" %*
    exit /b %ERRORLEVEL%
)
python "%~dp0cargo_tee_active_units.py" %*
exit /b %ERRORLEVEL%
