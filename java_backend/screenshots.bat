@echo off
:: ============================================================
:: Render dashboard screenshots for the report
:: Builds the real Swing UI headless and writes PNG files into
:: the "screenshots" folder. No MySQL and no display needed.
:: ============================================================

setlocal

SET SRC_DIR=src
SET OUT_DIR=out
SET LIB_DIR=lib
SET SHOT_DIR=screenshots

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%SHOT_DIR%" mkdir "%SHOT_DIR%"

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
echo [2/2] Rendering screenshots into %SHOT_DIR% ...
java -cp "%OUT_DIR%;%LIB_DIR%\*" com.insiderthreat.DashboardSnapshot "%SHOT_DIR%"

echo.
echo Done. Open %SHOT_DIR% to see the images.
pause
endlocal
