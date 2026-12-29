@echo off
setlocal
title VMHarden - zapusk ot administratora

:: --- Proverka prav administratora ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Nuzhny prava administratora. Zapuskayu UAC...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

:: --- Uzhe administrator: zapusk hardening ---
cd /d "%~dp0"
echo ============================================
echo   VMHarden -All  (ExecutionPolicy Bypass)
echo ============================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0VMHarden.ps1" -All

echo.
echo Gotovo. Perezagruzi VM i progoni VMCheck.ps1 dlya sverki.
pause
