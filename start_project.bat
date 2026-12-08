@echo off
:: ============================================================
:: One-Click Launcher — AI Insider Threat Detection System
:: Compiles Java backend, starts Python Endpoint Agent (Port 18080),
:: and launches the Dashboard UI.
:: ============================================================
setlocal
cd /d "%~dp0java_backend"
call compile.bat
endlocal
