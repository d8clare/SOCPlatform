@echo off
:: ============================================================
:: SOC Platform — Database Backup Script
:: Set up in Windows Task Scheduler to run daily at 02:00
:: ============================================================
setlocal enabledelayedexpansion

set PLATFORM_DIR=%~dp0
set BACKUP_DIR=%PLATFORM_DIR%backups
set DB_FILE=%PLATFORM_DIR%soc_platform.db
set LOG=%BACKUP_DIR%\backup.log

:: Create backup directory
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%"

:: Timestamp: YYYYMMDD_HHMM
for /f "tokens=1-5 delims=/ " %%a in ('echo %date% %time%') do (
  set DATESTR=%%c%%a%%b
  set TIMESTR=%%d%%e
)
set TIMESTR=%TIMESTR::=%
set TIMESTAMP=%DATESTR%_%TIMESTR:~0,4%

:: Backup
set DEST=%BACKUP_DIR%\soc_platform_%TIMESTAMP%.db
copy "%DB_FILE%" "%DEST%" /Y >nul 2>&1

if %errorlevel%==0 (
  :: Restrict backup file permissions — only Administrators can read
  icacls "%DEST%" /inheritance:r /grant:r Administrators:F >nul 2>&1
  :: Compute SHA-256 hash for integrity verification
  certutil -hashfile "%DEST%" SHA256 >> "%LOG%" 2>nul
  echo [%date% %time%] SUCCESS: %DEST% >> "%LOG%"
  echo Backup created: soc_platform_%TIMESTAMP%.db
) else (
  echo [%date% %time%] FAILED: could not copy %DB_FILE% >> "%LOG%"
  echo ERROR: Backup failed. Is the platform running? Is the DB path correct?
  exit /b 1
)

:: Keep only last 30 backups
set COUNT=0
for /f "delims=" %%f in ('dir /b /o-d "%BACKUP_DIR%\soc_platform_*.db" 2^>nul') do (
  set /a COUNT+=1
  if !COUNT! GTR 30 del "%BACKUP_DIR%\%%f"
)
echo Backup rotation complete. Keeping last 30 backups.
