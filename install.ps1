# 月落 YUELuo 一键安装（Windows）
# 用法：管理员 PowerShell 执行
#   irm https://raw.githubusercontent.com/2561769445/ycode-attack-kill/main/install.ps1 | iex
# 自动：下载 Release 部署包（自动切镜像）→ 解压到当前目录 → 运行 install.bat 完成零环境部署
# 参数：-Dest <目录>   默认当前目录

param(
    [string]$Dest = (Get-Location).Path
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "2561769445/ycode-attack-kill"
$Version = "v0.4.1-docx-1224"
$Arch = "amd64"   # yueluo 当前仅发布 windows/amd64
$Zip = "yueluo-$Version-windows-$Arch.zip"

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  月落 YUELuo $Version — AI 自主渗透测试" -ForegroundColor Cyan
Write-Host "  windows/$Arch · 安装目录 $Dest" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan

# 管理员检查（install.bat 需要：杀软排除 + 便携 PG 启动）
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] 需要管理员权限，正在提权重跑..." -ForegroundColor Yellow
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm https://raw.githubusercontent.com/$Repo/main/install.ps1 | iex`""
    exit
}

if (-not (Test-Path $Dest)) { New-Item -ItemType Directory -Path $Dest | Out-Null }
Set-Location $Dest

# ---- 下载（多镜像自动切换）----
$mirrors = @(
    "https://github.com/$Repo/releases/download/$Version/$Zip",
    "https://ghp.ci/https://github.com/$Repo/releases/download/$Version/$Zip",
    "https://mirror.ghproxy.com/https://github.com/$Repo/releases/download/$Version/$Zip"
)

if (-not (Test-Path $Zip)) {
    Write-Host "[1/2] 下载部署包 $Zip ..."
    $ok = $false
    foreach ($url in $mirrors) {
        Write-Host "  尝试: $url"
        try {
            curl.exe -fSL --retry 2 -o "$Zip.dl" $url 2>$null
            if ((Test-Path "$Zip.dl") -and ((Get-Item "$Zip.dl").Length -gt 10MB)) { Move-Item "$Zip.dl" $Zip -Force; $ok = $true; Write-Host "  ✓ 成功" -ForegroundColor Green; break }
        } catch { Write-Host "  失败，换下一个源..." }
        Remove-Item "$Zip.dl" -ErrorAction SilentlyContinue
    }
    if (-not $ok) {
        Write-Host "[✗] 下载失败。请手动从 https://github.com/$Repo/releases/tag/$Version 下载 $Zip 放到 $Dest 后重跑" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[1/2] $Zip 已存在，跳过下载"
}

# ---- 解压 ----
Write-Host "[2/2] 解压并启动安装..."
Expand-Archive -Path $Zip -DestinationPath $Dest -Force
$extractDir = Join-Path $Dest "yueluo-$Version-windows-$Arch"
if (Test-Path $extractDir) {
    Copy-Item (Join-Path $extractDir "*") $Dest -Force -Recurse
    Remove-Item $extractDir -Recurse -Force
}
Remove-Item $Zip -ErrorAction SilentlyContinue

# ---- 交给 install.bat 完成零环境部署（便携 PG + 配置 + 启动 + 开浏览器）----
if (-not (Test-Path (Join-Path $Dest "install.bat"))) {
    Write-Host "[✗] 解压后未找到 install.bat，包不完整" -ForegroundColor Red
    exit 1
}
& (Join-Path $Dest "install.bat")
