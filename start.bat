@echo off
chcp 65001 >nul 2>&1
title 月落 YUELuo v0.4.0
color 0B
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=yueluo.exe"
if not exist "%BIN%" (
    echo [!] 找不到 %BIN%
    pause & exit /b 1
)

:: ===== 自动启动便携 PostgreSQL（如果存在且未运行）=====
set "PG_DIR=%~dp0pgsql"
set "PG_DATA=%PG_DIR%\data"
set "PG_PORT=5433"
if exist "%PG_DIR%\bin\pg_ctl.exe" (
    "%PG_DIR%\bin\pg_isready.exe" -h 127.0.0.1 -p %PG_PORT% >nul 2>&1
    if %errorlevel% neq 0 (
        echo [PG] 正在启动 PostgreSQL...
        if not exist "%PG_DATA%\PG_VERSION" (
            echo [PG] 初始化数据库...
            "%PG_DIR%\bin\initdb.exe" -D "%PG_DATA%" -U ycode -A trust --encoding=UTF8 --locale=C >nul 2>&1
        )
        "%PG_DIR%\bin\pg_ctl.exe" -D "%PG_DATA%" -l "%PG_DIR%\pg.log" -o "-p %PG_PORT% -c listen_addresses=127.0.0.1" start >nul 2>&1
        timeout /t 3 /nobreak >nul
        "%PG_DIR%\bin\pg_isready.exe" -h 127.0.0.1 -p %PG_PORT% >nul 2>&1
        if %errorlevel% equ 0 (
            echo [PG] ✓ 运行中
        ) else (
            echo [PG] 启动失败，artex 可能连不上数据库
        )
    ) else (
        echo [PG] ✓ 已在运行
    )
)

:: ===== Docker PostgreSQL（如果用 Docker 模式）=====
docker ps | findstr ycode-pg >nul 2>&1
if %errorlevel% equ 0 (
    echo [Docker PG] ✓ 运行中
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
    echo [artex] 正常退出
    exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
    echo [artex] 请求重启（应用新版本）…
    set /a delay=1
    goto loop
)

echo [artex] 异常退出 ^(code=!code!^)，!delay!s 后重启 1>&2
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
