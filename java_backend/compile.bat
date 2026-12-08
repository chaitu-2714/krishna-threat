@echo off
:: ============================================================
:: Compile & Run — Insider Threat Detection System (Java SE)
:: ============================================================
:: Prerequisites:
::   • Java JDK 11+ on PATH
::   • mysql-connector-j-x.x.x.jar in lib\
::   • gson-x.x.x.jar in lib\
:: ============================================================

setlocal

SET SRC_DIR=src
SET OUT_DIR=out
SET LIB_DIR=lib

:: Create output directory
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

echo.
echo [1/2] Compiling Java sources...
javac -encoding UTF-8 ^
      -cp "%LIB_DIR%\*" ^
      -d "%OUT_DIR%" ^
      "%SRC_DIR%"\*.java

IF %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Compilation failed. Check the errors above.
    pause
    exit /b 1
)

echo [OK] Compilation successful.
echo.
echo [2/3] Starting Python Endpoint Agent (Port 18080)...
if exist "..\python_agent\agent.py" (
    where py >nul 2>&1
    if %ERRORLEVEL% EQU 0 (
        start "ITDS Python Endpoint Agent" /MIN cmd /c "cd /d ""%~dp0..\python_agent"" && py -3.14 agent.py"
    ) else (
        start "ITDS Python Endpoint Agent" /MIN cmd /c "cd /d ""%~dp0..\python_agent"" && python agent.py"
    )
)
echo.
echo [3/3] Launching dashboard (Port 18080)...
java -cp "%OUT_DIR%;%LIB_DIR%\*" com.insiderthreat.Main

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo Application exited with error code %ERRORLEVEL%.
    pause
)

endlocal
