@echo off
:: ============================================================
:: Access-control self-test (authentication, grants, misuse,
:: administrator notification + explanation). No MySQL needed.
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
    echo.
    echo [ERROR] Compilation failed.
    pause
    exit /b 1
)

echo [OK] Compilation successful.
echo.
echo [2/2] Running access-control self-test...
java -cp "%OUT_DIR%;%LIB_DIR%\*" com.insiderthreat.AuthSelfTest

pause
endlocal
