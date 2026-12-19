@echo off
chcp 65001 >nul 2>&1
title 月落 YUELuo v0.4.0 零环境一键部署
color 0B
setlocal enabledelayedexpansion
cd /d "%~dp0"

:: ===== 管理员权限检查 =====
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] 需要管理员权限，正在提权...
    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d %~dp0 && %~f0' -Verb RunAs"
    exit /b
)

echo ============================================================
echo   月落 YUELuo v0.4.0 — AI 自主渗透测试平台
echo   零环境一键部署 · Windows 10/11 x64
echo ============================================================
echo.

:: ===== [1/7] 杀软排除（Windows Defender + 通用）=====
echo [1/7] 添加杀软排除...
powershell -Command "try{Add-MpPreference -ExclusionPath '%~dp0' -ErrorAction Stop; echo '  [OK] Windows Defender 目录排除已添加'}catch{echo '  [i] Defender 排除跳过（可能已添加或非 Defender）'}" 2>nul
powershell -Command "try{Add-MpPreference -ExclusionProcess 'artex.exe' -ErrorAction Stop; echo '  [OK] artex.exe 进程排除已添加'}catch{}" 2>nul
echo   [i] 360/火绒/卡巴斯基请手动添加本目录为信任区

:: ===== [2/7] Docker Desktop 检测与安装 =====
echo [2/7] Docker 检测...
docker info >nul 2>&1
if %errorlevel% equ 0 (
    echo   [OK] Docker 运行中
    goto :pg_ready
)
:: 检查 Docker Desktop 已安装但未运行
if exist "C:\Program Files\Docker\Docker\Docker Desktop.exe" (
    echo   [*] Docker Desktop 已安装，正在启动...
    start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    echo   [*] 等待 Docker 就绪（首次启动可能需要 30-60 秒）...
    set /a wait=0
    :wait_docker
    timeout /t 5 /nobreak >nul
    docker info >nul 2>&1
    if %errorlevel% equ 0 goto :docker_ok
    set /a wait+=5
    if !wait! lss 90 goto :wait_docker
)
echo   [!] Docker Desktop 未安装，正在自动下载并安装...
echo       下载 Docker Desktop Installer（约 500MB）...
curl -L -o "%TEMP%\DockerDesktopInstaller.exe" "https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe" 2>nul
if not exist "%TEMP%\DockerDesktopInstaller.exe" (
    echo   [✗] 下载失败。请手动安装 Docker Desktop 后重新运行本脚本。
    echo       https://www.docker.com/products/docker-desktop/
    pause & exit /b 1
)
echo   [*] 安装 Docker Desktop（可能需要重启后重新运行本脚本）...
start /wait "" "%TEMP%\DockerDesktopInstaller.exe" install --quiet --accept-license
del /f "%TEMP%\DockerDesktopInstaller.exe" 2>nul
echo   [*] Docker Desktop 安装完成。如需要重启，请重启后再运行本脚本。
start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"
echo   [*] 等待 Docker 就绪...
timeout /t 30 /nobreak >nul
:docker_ok
echo   [OK] Docker 就绪

:pg_ready
:: ===== [3/7] PostgreSQL 容器 =====
echo [3/7] PostgreSQL 数据库...
docker ps | findstr ycode-pg >nul 2>&1
if %errorlevel% equ 0 (
    echo   [OK] ycode-pg 容器运行中
) else (
    docker ps -a | findstr ycode-pg >nul 2>&1
    if %errorlevel% equ 0 (
        docker start ycode-pg >nul
        echo   [OK] ycode-pg 容器已启动
    ) else (
        echo   [*] 创建 PostgreSQL 16 容器...
        docker run -d --name ycode-pg --restart unless-stopped ^
            -p 127.0.0.1:5433:5432 ^
            -e POSTGRES_USER=ycode -e POSTGRES_PASSWORD=yueluo2026 -e POSTGRES_DB=ycode ^
            postgres:16-alpine >nul 2>nul
        echo   [OK] ycode-pg 容器已创建
    )
    timeout /t 3 /nobreak >nul
)

:: ===== [4/7] config.json =====
echo [4/7] 配置文件...
if exist config.json (
    echo   [OK] config.json 已存在（保留）
) else (
    (
        echo {"server": {"addr": ":8787"}, "database": {"host": "127.0.0.1", "port": 5433, "user": "ycode", "password": "yueluo2026", "dbname": "ycode", "sslmode": "disable"}}
    ) > config.json
    echo   [OK] config.json 已生成
)

:: ===== [5/7] Python 检测（脚本工具依赖）=====
echo [5/7] Python 检测...
python3 --version >nul 2>&1 || python --version >nul 2>&1
if %errorlevel% equ 0 (
    echo   [OK] Python 已安装
) else (
    echo   [!] Python 未安装（脚本工具如 kev_epss_monitor 不可用，其余功能不受影响）
    echo       安装：winget install Python.Python.3.12 或 https://python.org/downloads
)

:: ===== [6/7] 浏览器检测（browser 工具依赖）=====
echo [6/7] 无头浏览器检测...
if exist "browser\chrome-headless-shell" (
    echo   [OK] chrome-headless-shell 已存在
) else (
    echo   [*] 下载 chrome-headless-shell（约 120MB）...
    if not exist browser mkdir browser
    curl -L -o browser\chs.zip "https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip" 2>nul
    if exist browser\chs.zip (
        powershell -Command "Expand-Archive -Path 'browser\chs.zip' -DestinationPath 'browser' -Force"
        for /f %%f in ('dir /b /s browser\chrome-headless-shell.exe 2^>nul') do set "CHS_PATH=%%f"
        if defined CHS_PATH copy /y "!CHS_PATH!" "browser\chrome-headless-shell.exe" >nul
        del /f browser\chs.zip 2>nul
        echo   [OK] chrome-headless-shell 就绪
    ) else (
        echo   [!] 浏览器下载失败（browser 工具不可用，其余功能不受影响）
    )
)

:: ===== [7/7] 启动 artex.exe =====
echo [7/7] 启动月落服务...
if not exist artex.exe (
    echo [✗] 找不到 artex.exe
    pause & exit /b 1
)
start "" http://127.0.0.1:8787
start /b "" artex.exe
echo.
echo ============================================================
echo   部署完成！
echo   访问地址: http://127.0.0.1:8787
echo   首次打开会要求设置管理员密码（用户名 YUELuo）
echo   然后进 设置→LLM 填入 API 即可开始使用
echo ============================================================
echo.
echo 按任意键打开浏览器...
pause >nul
start "" http://127.0.0.1:8787
