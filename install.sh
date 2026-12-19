#!/usr/bin/env bash
# =============================================================================
# 月落 YUELuo v0.4.0 — 一键安装（自动检测网络 + 国内镜像切换）
#
# 用法：
#   curl -sL https://raw.githubusercontent.com/2561769445/yueluo/main/install.sh | sudo bash
#   国内被拦自动切镜像，不需要你管。
# =============================================================================
set -eu

REPO="2561769445/yueluo"
VERSION="v0.4.0"
PORT=8787
DEST=/root/yueluo
GATE_ENABLED=0

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in x86_64) ARCH="amd64" ;; aarch64|arm64) ARCH="arm64" ;; *) echo "[!] 不支持: $ARCH"; exit 1 ;; esac

echo "============================================"
echo "  月落 YUELuo ${VERSION} — AI 自主渗透测试"
echo "  ${OS}/${ARCH} · 自动镜像切换"
echo "============================================"

# ---- 智能下载函数（自动切镜像）----
GH_SOURCES=(
    "https://raw.githubusercontent.com/${REPO}/main"
    "https://ghp.ci/https://raw.githubusercontent.com/${REPO}/main"
    "https://mirror.ghproxy.com/https://raw.githubusercontent.com/${REPO}/main"
    "https://cdn.jsdelivr.net/gh/2561769445/yueluo@main"
)
GH_REL_SOURCES=(
    "https://github.com/${REPO}/releases/download/${VERSION}"
    "https://ghp.ci/https://github.com/${REPO}/releases/download/${VERSION}"
    "https://mirror.ghproxy.com/https://github.com/${REPO}/releases/download/${VERSION}"
)

# 智能获取：按顺序尝试直到成功
smart_fetch() {
    local filepath="$1"
    shift
    for base in "$@"; do
        local url="${base}/${filepath}"
        echo "  尝试: ${url}" >&2
        if command -v curl >/dev/null 2>&1; then
            curl -sL --max-time 120 -o "$filepath.dl" "$url" 2>/dev/null && [ -s "$filepath.dl" ] && { mv "$filepath.dl" "$filepath"; echo "  ✓ 成功"; return 0; }
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "$filepath.dl" "$url" 2>/dev/null && [ -s "$filepath.dl" ] && { mv "$filepath.dl" "$filepath"; echo "  ✓ 成功"; return 0; }
        fi
        rm -f "$filepath.dl" 2>/dev/null
    done
    echo "  [!] 全部源失败" >&2
    return 1
}

# ---- [1/6] 下载发布包 ----
TARBALL="YUELuo-${VERSION}-${OS}-${ARCH}.tar.gz"
TMP_DIR=$(mktemp -d)
echo "[1/6] 下载发布包（自动切镜像）..."
if smart_fetch "$TARBALL" "${GH_REL_SOURCES[@]}"; then
    echo "  解压..."
    mkdir -p "$TMP_DIR/extract"
    tar xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR/extract" 2>/dev/null || {
        echo "[!] 解压失败"; exit 1;
    }
    RELEASE_DIR=$(find "$TMP_DIR/extract" -maxdepth 1 -type d | tail -1)
    [ -f "$RELEASE_DIR/setup.sh" ] || { echo "[!] setup.sh 缺失"; exit 1; }
    echo "  ✓ 发布包就绪"
else
    echo "[!] 发布包下载失败。请手动下载: ${GH_REL_SOURCES[0]}/${TARBALL}"
    exit 1
fi

# ---- [2/6] 运行 setup.sh ----
echo "[2/6] 执行 setup.sh ..."
cd "$RELEASE_DIR"
sudo bash setup.sh --no-gate --port "$PORT"

# ---- [3/6] 浏览器环境 ----
echo "[3/6] 浏览器环境..."
CHS_DIR="$DEST/browser"
if [ ! -x "$CHS_DIR/chrome-headless-shell" ]; then
    mkdir -p "$CHS_DIR"
    CHS_MIRRORS=(
        "https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip"
        "https://ghp.ci/https://github.com/N1nEmAn/chrome-for-testing/releases/download/131.0.6778.204/chrome-headless-shell-linux64.zip"
    )
    DOWNLOADED=0
    for CHS_URL in "${CHS_MIRRORS[@]}"; do
        echo "  尝试: ${CHS_URL}"
        if command -v curl >/dev/null 2>&1; then
            curl -sL --max-time 300 -o /tmp/chs.zip "$CHS_URL" 2>/dev/null
        else
            wget -q -O /tmp/chs.zip "$CHS_URL" 2>/dev/null
        fi
        if [ -s /tmp/chs.zip ]; then
            (cd "$CHS_DIR" && python3 -m zipfile -e /tmp/chs.zip . 2>/dev/null && chmod +x "$CHS_DIR/chrome-headless-shell" && rm -f /tmp/chs.zip && DOWNLOADED=1) && break
        fi
        rm -f /tmp/chs.zip 2>/dev/null
    done
    [ "$DOWNLOADED" = 1 ] && echo "  ✓ chrome-headless-shell 就绪" || echo "  [!] 浏览器下载失败（browser 工具不可用，其余正常）"
else
    echo "  chrome-headless-shell 已存在"
fi

# ---- [4/6] Python 检测 ----
echo "[4/6] Python..."
python3 --version >/dev/null 2>&1 && echo "  ✓ $(python3 --version)" || echo "  [!] Python3 未装"

# ---- [5/6] 验证 ----
echo "[5/6] 验证..."
OK=0
for _ in $(seq 1 15); do
    curl -s -m 5 "http://127.0.0.1:$PORT/api/health" 2>/dev/null | grep -q '"ok":true' && OK=1 && break
    sleep 2
done
[ "$OK" = 1 ] && echo "  ✓ http://127.0.0.1:$PORT" || echo "  [!] 未就绪"

# ---- [6/6] 完成 ----
rm -rf "$TMP_DIR"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "============================================"
echo "  ✓ 月落 v0.4.0 部署完成"
echo "============================================"
echo "  访问: http://127.0.0.1:$PORT"
echo "  外网: http://${IP:-<IP>}:$PORT"
echo "  设置→LLM 填入 API 即可开始"
echo "============================================"
