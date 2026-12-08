@echo off
:: ============================================================
:: Socket protocol self-test (module 2): starts the listener,
:: sends two real frames and prints what was parsed.
:: Uses port 18080 so it never clashes with a running backend.
:: ============================================================

setlocal
SET SRC_DIR=src
SET OUT_DIR=out
SET LIB_DIR=lib

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

echo.
echo [1/2] Compiling Java sources...
javac -encoding UTF-8 -cp "%LIB_DIR%\*" -d "%OUT_DIR%" "%SRC_DIR%\*.java"
IF %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Compilation failed.
    pause
    exit /b 1
)

echo [2/2] Running socket protocol self-test...
java -Dinsiderthreat.port=18080 -cp "%OUT_DIR%;%LIB_DIR%\*" com.insiderthreat.ProtocolSelfTest

pause
endlocal
