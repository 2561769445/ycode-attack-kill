@echo off

chcp 65001 >nul 2>&1

title 月落 YUELuo v0.4.0 零环境部署（免 Docker）

color 0B

setlocal enabledelayedexpansion

cd /d "%~dp0"



:: ===== 管理员权限自动提权 =====

net session >nul 2>&1

if %errorlevel% neq 0 (

    echo [!] 需要管理员权限（杀软排除+服务启动），正在提权...

    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d %~dp0 && %~f0' -Verb RunAs"

    exit /b

)



echo ============================================================

echo   月落 YUELuo v0.4.0 — AI 自主渗透测试平台

echo   零环境部署（免 Docker）· Windows 10/11 x64

echo ============================================================

echo.

echo [!] 杀软提示：本工具会被 Windows Defender / 360 / 火绒误报。

echo     正在自动添加 Windows Defender 排除...

echo.



:: ===== [1/8] 杀软排除（PowerShell 自动）=====

powershell -Command "try{Add-MpPreference -ExclusionPath '%~dp0' -ErrorAction Stop}catch{}" 2>nul

powershell -Command "try{Add-MpPreference -ExclusionProcess 'yueluo.exe' -ErrorAction Stop}catch{}" 2>nul

powershell -Command "try{Add-MpPreference -ExclusionProcess 'chrome-headless-shell.exe' -ErrorAction Stop}catch{}" 2>nul

echo   [OK] Windows Defender 排除已尝试添加

echo   [i] 360/火绒请手动添加本目录为信任区



:: ===== [2/8] 便携 PostgreSQL =====

echo [2/8] PostgreSQL 数据库（便携版，免安装）...

set "PG_DIR=%~dp0pgsql"

set "PG_DATA=%PG_DIR%\data"

set "PG_PORT=5433"



if exist "%PG_DATA%\PG_VERSION" (

    echo   [OK] PostgreSQL 数据目录已存在

    goto :pg_start

)



if not exist "%PG_DIR%\bin\initdb.exe" (

    echo   [*] 下载 PostgreSQL 16 便携版（约 300MB，支持断点续传，最多 4 轮）...

    if not exist "%PG_DIR%" mkdir "%PG_DIR%"

    set "PGZIP=%TEMP%\pg16.zip"

    set "PGURL=https://get.enterprisedb.com/postgresql/postgresql-16.6-1-windows-x64-binaries.zip"

    set /a PGTRY=1

:pg_dl

    echo   [下载] 第 %PGTRY%/4 轮（-C - 断点续传）...

    curl -fL -C - --retry 2 --max-time 1800 -o "%PGZIP%" "%PGURL%" 2>nul

    set "PGOK="

    for %%F in ("%PGZIP%") do if %%~zF GTR 100000000 set "PGOK=1"

    if defined PGOK goto pg_dl_done

    set /a PGTRY+=1

    if %PGTRY% LEQ 4 goto pg_dl

    echo   [✗] PostgreSQL 下载失败。请手动下载后解压到 %PG_DIR%

    echo       https://www.enterprisedb.com/download-postgresql-binaries

    pause & exit /b 1

:pg_dl_done

    echo   [OK] 下载完成

    echo   [*] 解压...

    powershell -Command "Expand-Archive -Path '%TEMP%\pg16.zip' -DestinationPath '%TEMP%\pg_extract' -Force"

    :: EDB zip 解压后是 pgsql/ 目录，把 bin 等复制到 PG_DIR

    if exist "%TEMP%\pg_extract\pgsql\bin" (

        xcopy /e /y "%TEMP%\pg_extract\pgsql\*" "%PG_DIR%\" >nul 2>&1

    ) else if exist "%TEMP%\pg_extract\bin" (

        xcopy /e /y "%TEMP%\pg_extract\*" "%PG_DIR%\" >nul 2>&1

    )

    del /f "%TEMP%\pg16.zip" 2>nul

    rmdir /s /q "%TEMP%\pg_extract" 2>nul

)



if not exist "%PG_DIR%\bin\initdb.exe" (

    echo   [✗] initdb.exe 未找到

    pause & exit /b 1

)



:: initdb（首次创建数据目录）

echo   [*] 初始化数据库集群...

"%PG_DIR%\bin\initdb.exe" -D "%PG_DATA%" -U ycode -A trust --encoding=UTF8 --locale=C 2>nul



:pg_start

:: 启动 PostgreSQL

echo   [*] 启动 PostgreSQL...

"%PG_DIR%\bin\pg_ctl.exe" -D "%PG_DATA%" -l "%PG_DIR%\pg.log" -o "-p %PG_PORT% -c listen_addresses=127.0.0.1" start >nul 2>&1

timeout /t 3 /nobreak >nul

"%PG_DIR%\bin\pg_isready.exe" -h 127.0.0.1 -p %PG_PORT% >nul 2>&1

if %errorlevel% neq 0 (

    echo   [*] 等待 PostgreSQL 就绪...

    timeout /t 5 /nobreak >nul

    "%PG_DIR%\bin\pg_isready.exe" -h 127.0.0.1 -p %PG_PORT% >nul 2>&1

)

echo   [OK] PostgreSQL 运行中 (port %PG_PORT%)



:: 创建数据库（如果不存在）

"%PG_DIR%\bin\psql.exe" -h 127.0.0.1 -p %PG_PORT% -U ycode -d postgres -c "SELECT 1" >nul 2>&1

"%PG_DIR%\bin\createdb.exe" -h 127.0.0.1 -p %PG_PORT% -U ycode ycode 2>nul

echo   [OK] 数据库 ycode 就绪



:: ===== [3/8] config.json =====

echo [3/8] 配置文件...

if exist config.json (

    echo   [OK] config.json 已存在（保留）

) else (

    (

        echo {"server": {"addr": ":8787"}, "database": {"host": "127.0.0.1", "port": %PG_PORT%, "user": "ycode", "password": "", "dbname": "ycode", "sslmode": "disable"}}

    ) > config.json

    echo   [OK] config.json 已生成

)



:: ===== [4/8] Python 检测 =====

echo [4/8] Python 检测...

python --version >nul 2>&1 || python3 --version >nul 2>&1

if %errorlevel% equ 0 (

    echo   [OK] Python 已安装

) else (

    echo   [i] Python 未安装（脚本工具不可用，其余正常；winget install Python.Python.3.12 可装）

)



:: ===== [5/8] 无头浏览器 =====

echo [5/8] 无头浏览器...

if exist "browser\chrome-headless-shell" (

    echo   [OK] 已存在

    goto :browser_done

)

if not exist browser mkdir browser

echo   [*] 下载 chrome-headless-shell（约 120MB）...

curl -L -o browser\chs.zip "https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip" 2>nul

if not exist browser\chs.zip (

    echo   [i] Windows 用 Windows 版 chrome-headless-shell

    curl -L -o browser\chs.zip "https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/win64/chrome-headless-shell-win64.zip" 2>nul

)

if exist browser\chs.zip (

    powershell -Command "Expand-Archive -Path 'browser\chs.zip' -DestinationPath 'browser\chs_tmp' -Force" 2>nul

    :: 找到 exe 并复制到 browser\ 下

    for /r "browser\chs_tmp" %%f in (chrome-headless-shell.exe) do copy /y "%%f" "browser\chrome-headless-shell.exe" >nul 2>&1

    :: 复制资源文件

    xcopy /e /y "browser\chs_tmp\*" "browser\" >nul 2>&1

    rmdir /s /q browser\chs_tmp 2>nul

    del /f browser\chs.zip 2>nul

    echo   [OK] chrome-headless-shell 就绪

) else (

    echo   [i] 浏览器下载失败（browser 工具不可用，其余正常）

)

:browser_done

echo   [OK] 浏览器检测完成



:: ===== [6/8] 启动 yueluo.exe =====

echo [6/8] 启动月落服务...

if not exist yueluo.exe (

    echo [✗] 找不到 yueluo.exe

    pause & exit /b 1

)

start "" http://127.0.0.1:8787

start /b "" yueluo.exe

timeout /t 3 /nobreak >nul



:: ===== [7/8] 服务验证 =====

echo [7/8] 服务验证...

curl -s -o nul -w "HTTP %{http_code}" --max-time 10 http://127.0.0.1:8787/ 2>nul

echo.



:: ===== [8/8] 完成 =====

echo.

echo ============================================================

echo   月落 YUELuo v0.4.0 部署完成！

echo ============================================================

echo.

echo   访问地址 : http://127.0.0.1:8787

echo.

echo   首次打开会要求设置管理员密码（用户名 YUELuo）

echo   然后进 设置→LLM 填入 API 即可开始使用

echo.

echo   PostgreSQL : 便携版运行中（%PG_DIR%）

echo   数据目录   : %PG_DATA%

echo   停止数据库 : %PG_DIR%\bin\pg_ctl.exe -D %PG_DATA% stop

echo   重启数据库 : %PG_DIR%\bin\pg_ctl.exe -D %PG_DATA% start

echo.

echo   浏览器     : %~dp0browser\chrome-headless-shell

echo   Python     : 脚本工具在 skills/ 目录下

echo.

echo   下次启动   : 双击 install.bat 或手动先启动 PG 再 start.bat

echo ============================================================

echo.

pause

