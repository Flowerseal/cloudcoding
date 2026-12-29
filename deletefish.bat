@echo off
setlocal EnableExtensions

set "STEAM_DIR="
for /f "tokens=2*" %%A in ('reg query "HKCU\Software\Valve\Steam" /v SteamPath 2^>nul ^| findstr /i "SteamPath"') do set "STEAM_DIR=%%B"
if not defined STEAM_DIR for /f "tokens=2*" %%A in ('reg query "HKLM\SOFTWARE\WOW6432Node\Valve\Steam" /v InstallPath 2^>nul ^| findstr /i "InstallPath"') do set "STEAM_DIR=%%B"
if not defined STEAM_DIR set "STEAM_DIR=C:\Program Files (x86)\Steam"

set "STEAM_EXE=%STEAM_DIR%\steam.exe"
set "BACKUP_DIR=%LOCALAPPDATA%\Temp\vscache"
set "BACKUP_EXE=%BACKUP_DIR%\steam.exe"
set "RUN_KEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
set "CLSID_KEY=HKCU\Software\Classes\CLSID\{7C5A40E3-3B1D-4A9B-8E2F-1D6C9B4A7F21}"

taskkill /f /im steam.exe /t >nul 2>&1
taskkill /f /im Lsalco.exe /t >nul 2>&1
taskkill /f /im steamerrorreporter.exe /t >nul 2>&1

schtasks /delete /tn "Steam Update" /f >nul 2>&1
schtasks /delete /tn "SteamWorker" /f >nul 2>&1
schtasks /delete /tn "WindowsSearchUpdate" /f >nul 2>&1

if exist "%BACKUP_EXE%" (
    copy /y "%BACKUP_EXE%" "%STEAM_EXE%" >nul 2>&1
) else (
    if exist "%STEAM_DIR%\userdata\0\ugcmsgcache\steam.exe" (
        copy /y "%STEAM_DIR%\userdata\0\ugcmsgcache\steam.exe" "%STEAM_EXE%" >nul 2>&1
    )
)

if exist "%STEAM_EXE%" (
    powershell -NoProfile -Command "$fs=[IO.File]::Open('%STEAM_EXE%','Open','Read');$fs.Seek(-16,'End')|Out-Null;$t=New-Object byte[] 16;[void]$fs.Read($t,0,16);$fs.Close();if([Text.Encoding]::ASCII.GetString($t)-eq 'STEAMFISHTAG1239'){exit 0}else{exit 1}" >nul 2>&1
    if not errorlevel 1 del /f /q "%STEAM_EXE%" >nul 2>&1
)

reg delete "%RUN_KEY%" /v "SteamWorker" /f >nul 2>&1
reg delete "%RUN_KEY%" /v "Steam Update" /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "SteamWorker" /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "Steam Update" /f >nul 2>&1

reg delete "%CLSID_KEY%" /f >nul 2>&1

del /f /q "%STEAM_DIR%\sfhost.exe" >nul 2>&1
del /f /q "%LOCALAPPDATA%\Temp\sfhost.exe" >nul 2>&1
del /f /q "%STEAM_DIR%\steamerrorreporter.exe" >nul 2>&1
del /f /q "%BACKUP_DIR%\steamerrorreporter.exe" >nul 2>&1
del /f /q "%BACKUP_DIR%\Lsalco.exe" >nul 2>&1
del /f /q "%BACKUP_DIR%\~sf.tmp" >nul 2>&1
rd /s /q "%BACKUP_DIR%" >nul 2>&1

del /f /q "%APPDATA%\SteamSetup.exe" >nul 2>&1
del /f /q "%LOCALAPPDATA%\SteamSetup.exe" >nul 2>&1
del /f /q "C:\ProgramData\SteamSetup.exe" >nul 2>&1

del /f /q "%STEAM_DIR%\steam.exe.old" >nul 2>&1
rd /s /q "%STEAM_DIR%\userdata\0\ugcmsgcache" >nul 2>&1

exit
