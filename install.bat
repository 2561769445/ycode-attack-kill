@echo off
chcp 65001 >nul 2>&1
title 月落 YUELuo v0.4.0 一键部署
color 0A

echo ============================================================
echo   月落 YUELuo v0.4.0 — AI 自主渗透测试平台
echo   ARTEX 0.3.23 增强版 · Windows 一键部署
echo ============================================================
echo.
echo [!] 杀软提示：本工具会被 Windows Defender / 360 / 火绒 误报为黑客工具。
echo     首次运行前请将本目录加入杀软信任区/白名单，否则会被自动删除。
echo     方法：Windows 安全中心 → 病毒和威胁防护 → 排除项 → 添加文件夹 → 选择本目录
echo.
echo [!] 前置条件：需要 Docker Desktop 在运行（用于 PostgreSQL 数据库）。
echo     如果没有 Docker，请先安装 Docker Desktop 并启动。
echo.

if not exist "artex.exe" (
    echo [✗] 找不到 artex.exe，请确认解压完整。
    pause & exit /b 1
)

:: 检查 Docker
docker info >nul 2>&1
if %errorlevel% neq 0 (
    echo [✗] Docker 未运行。请先启动 Docker Desktop，然后重新运行本脚本。
    echo     下载地址：https://www.docker.com/products/docker-desktop/
    pause & exit /b 1
)
echo [✓] Docker 运行中

:: 启动 PostgreSQL（如果没在跑）
docker ps | findstr ycode-pg >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] 启动 PostgreSQL 16 容器...
    docker run -d --name ycode-pg --restart unless-stopped -p 127.0.0.1:5433:5432 ^
        -e POSTGRES_USER=ycode -e POSTGRES_PASSWORD=yueluo2026 -e POSTGRES_DB=ycode ^
        postgres:16-alpine 2>nul || echo [i] 容器已存在，跳过创建
    timeout /t 3 /nobreak >nul
)
echo [✓] PostgreSQL 就绪

:: 生成 config.json（如果不存在）
if not exist "config.json" (
    echo [*] 生成配置文件 config.json...
    (
        echo {"server": {"addr": ":8787"}, "database": {"host": "127.0.0.1", "port": 5433, "user": "ycode", "password": "yueluo2026", "dbname": "ycode", "sslmode": "disable"}}
    ) > config.json
    echo [✓] config.json 已生成
)
echo [✓] 配置就绪

:: 启动 artex.exe
echo.
echo ============================================================
echo   启动月落服务...
echo   首次打开浏览器会要求设置管理员密码（用户名固定 YUELuo）
echo ============================================================
echo.
start "" http://127.0.0.1:8787
call start.bat
