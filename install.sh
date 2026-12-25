#!/usr/bin/env bash
# =============================================================================
# 月落 YUELuo — 一键安装（自动下 Release 部署包 + 自动切国内镜像）
#
# 用法（root / sudo）：
#   curl -fsSL https://raw.githubusercontent.com/2561769445/ycode-attack-kill/main/install.sh | bash
#   或下载后执行：bash install.sh [--port 9000] [--no-gate] ...
#   setup.sh 的参数原样透传。
# =============================================================================
set -eu

REPO="2561769445/ycode-attack-kill"
VERSION="v0.4.1-docx-1224"
DEST="${DEST:-/root/yueluo}"

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in linux|darwin) ;; *) echo "[!] 不支持系统: $OS"; exit 1 ;; esac
ARCH=$(uname -m)
case "$ARCH" in x86_64) ARCH="amd64" ;; aarch64|arm64) ARCH="arm64" ;; *) echo "[!] 不支持架构: $ARCH"; exit 1 ;; esac

ASSET_VERSION="${VERSION#v}"   # Release 资产名不带 v 前缀（yueluo-0.4.1-...zip）
ZIP="yueluo-${ASSET_VERSION}-${OS}-${ARCH}.zip"
echo "============================================"
echo "  月落 YUELuo ${VERSION} — AI 自主渗透测试"
echo "  ${OS}/${ARCH} · 自动镜像切换 · 目标目录 ${DEST}"
echo "============================================"

# ---- 智能下载（Release 资产，国内镜像自动切换）----
ASSET_SOURCES=(
    "https://github.com/${REPO}/releases/download/${VERSION}"
    "https://gh-proxy.com/https://github.com/${REPO}/releases/download/${VERSION}"
    "https://ghfast.top/https://github.com/${REPO}/releases/download/${VERSION}"
    "https://gh.llkk.cc/https://github.com/${REPO}/releases/download/${VERSION}"
)
smart_fetch() {
    local filepath="$1" remote="$2"
    for base in "${ASSET_SOURCES[@]}"; do
        local url="${base}/${remote}"
        echo "  尝试: ${url}" >&2
        if command -v curl >/dev/null 2>&1; then
            curl -fSL --max-time 600 --retry 2 -o "${filepath}.dl" "$url" 2>/dev/null && [ -s "${filepath}.dl" ] && { mv "${filepath}.dl" "$filepath"; echo "  ✓ 成功" >&2; return 0; }
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "${filepath}.dl" "$url" 2>/dev/null && [ -s "${filepath}.dl" ] && { mv "${filepath}.dl" "$filepath"; echo "  ✓ 成功" >&2; return 0; }
        fi
        rm -f "${filepath}.dl"
    done
    return 1
}

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] 需要 root 权限（安装依赖 + 写 ${DEST}），请用 sudo 重跑"; exit 1
fi

mkdir -p "$DEST"
cd "$DEST"

echo "[1/3] 下载部署包 ${ZIP} ..."
if [ ! -f "$ZIP" ]; then
    smart_fetch "$ZIP" "$ZIP" || { echo "[✗] 部署包下载失败，请手动从 https://github.com/${REPO}/releases/tag/${VERSION} 下载"; exit 1; }
else
    echo "  ✓ 已存在，跳过下载"
fi

echo "[2/3] 校验 + 解压 ..."
smart_fetch SHA256SUMS SHA256SUMS || echo "  [i] SHA256SUMS 下载失败，跳过校验"
if [ -f SHA256SUMS ] && grep -q "  ${ZIP}\$" SHA256SUMS 2>/dev/null || [ -f SHA256SUMS ] && grep -qF "${ZIP}" SHA256SUMS; then
    (cd "$DEST" && sha256sum -c --ignore-missing SHA256SUMS >/dev/null 2>&1) && echo "  ✓ SHA256 校验通过" || { echo "  [✗] SHA256 校验失败，删除损坏文件后重试"; rm -f "$ZIP" SHA256SUMS; exit 1; }
fi
unzip -oq "$ZIP"
EXTRACT_DIR="yueluo-${ASSET_VERSION}-${OS}-${ARCH}"
[ -d "$EXTRACT_DIR" ] && { cp -R "$EXTRACT_DIR"/. .; rm -rf "$EXTRACT_DIR"; }
chmod +x start.sh setup.sh 2>/dev/null || true
rm -f "$ZIP" SHA256SUMS

echo "[3/3] 执行 setup.sh（装依赖 + 建库 + 启动）..."
bash setup.sh "$@"
