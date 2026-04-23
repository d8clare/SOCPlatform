@echo off
REM Generate self-signed TLS certificate for SOC Playbook Platform
REM Run this once before starting nginx

if not exist "certs" mkdir certs

echo.
echo Generating self-signed TLS certificate...
echo.

REM Generate private key and self-signed certificate (valid 365 days, RSA 4096-bit)
openssl req -x509 -nodes -days 365 -newkey rsa:4096 ^
  -keyout certs\soc-platform.key ^
  -out certs\soc-platform.crt ^
  -subj "/C=US/ST=SOC/L=SOC/O=SOC Platform/CN=soc.yourdomain.internal" ^
  -addext "subjectAltName=DNS:soc.yourdomain.internal,DNS:localhost,IP:127.0.0.1"

if %errorlevel% neq 0 (
    echo.
    echo ERROR: openssl not found. Install OpenSSL:
    echo   - Download: https://slproweb.com/products/Win32OpenSSL.html
    echo   - Or install via: winget install OpenSSL
    echo.
    pause
    exit /b 1
)

REM Restrict private key permissions — only Administrators
icacls certs\soc-platform.key /inheritance:r /grant:r Administrators:F >nul 2>&1

echo.
echo Certificate generated:
echo   certs\soc-platform.crt  (certificate)
echo   certs\soc-platform.key  (private key)
echo.
echo Next steps:
echo   1. Update nginx.conf with your hostname (replace soc.yourdomain.internal)
echo   2. Copy nginx.conf to C:\nginx\conf\nginx.conf
echo   3. Copy certs\ folder to C:\nginx\certs\
echo   4. Start nginx: C:\nginx\nginx.exe
echo   5. Access platform at: https://localhost
echo.
pause
