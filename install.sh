#!/usr/bin/env bash
# =============================================================================
# 月落 YUELuo v0.4.0 — 一键安装脚本
#
# 用法：
#   curl -sL https://raw.githubusercontent.com/2561769445/yueluo/main/install.sh | sudo bash
#   或：
#   sudo bash install.sh
#
# 自动完成：
#   1. 检测 OS/架构 → 下载 GitHub Release 二进制包
#   2. Docker(缺则装) → PostgreSQL16 容器 → 部署 → 启动 → 健康检查
#   3. 浏览器(chrome-headless-shell) → 系统库 → Python 检测
#   4. Basic 门禁（可选）
# =============================================================================
set -eu

REPO="2561769445/yueluo"
VERSION="v0.4.0"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
PORT=8787
DEST=/root/yueluo
GATE_ENABLED=1

# 检测 OS/ARCH
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in x86_64) ARCH="amd64" ;; aarch64|arm64) ARCH="arm64" ;; *) echo "[!] 不支持的架构: $ARCH"; exit 1 ;; esac

echo "============================================"
echo "  月落 YUELuo ${VERSION} — AI 自主渗透测试"
echo "  OS: ${OS}/${ARCH}"
echo "============================================"

# ---- [1/6] 下载发布包 ----
TARBALL="YUELuo-${VERSION}-${OS}-${ARCH}.tar.gz"
DOWNLOAD_URL="${BASE_URL}/${TARBALL}"
TMP_DIR=$(mktemp -d)
echo "[1/6] 下载 ${TARBALL} ..."
if command -v curl >/dev/null 2>&1; then
    curl -sL --max-time 600 -o "${TMP_DIR}/${TARBALL}" "$DOWNLOAD_URL" || { echo "[!] 下载失败"; exit 1; }
elif command -v wget >/dev/null 2>&1; then
    wget -q -O "${TMP_DIR}/${TARBALL}" "$DOWNLOAD_URL" || { echo "[!] 下载失败"; exit 1; }
fi
echo "  解压..."
mkdir -p "$TMP_DIR/extract"
tar xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR/extract"
RELEASE_DIR=$(find "$TMP_DIR/extract" -maxdepth 1 -type d | tail -1)
[ -f "$RELEASE_DIR/setup.sh" ] || { echo "[!] setup.sh 不在发布包中"; exit 1; }
echo "  ✓ 就绪"

# ---- [2/6] 运行 setup.sh（Docker/PG/部署/启动/门禁全自动）----
echo "[2/6] 执行 setup.sh ..."
cd "$RELEASE_DIR"
sudo bash setup.sh --no-gate --port "$PORT"

# ---- [3/6] 浏览器环境（chrome-headless-shell + 系统库）----
echo "[3/6] 浏览器环境..."
CHS_DIR="$DEST/browser"
if [ ! -x "$CHS_DIR/chrome-headless-shell" ]; then
    mkdir -p "$CHS_DIR"
    CHS_URL="https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip"
    wget -q "$CHS_URL" -O /tmp/chs.zip 2>/dev/null \
        && (cd "$CHS_DIR" && python3 -m zipfile -e /tmp/chs.zip . && chmod +x "$CHS_DIR/chrome-headless-shell" && rm -f /tmp/chs.zip) \
        && echo "  ✓ 就绪" \
        || echo "  [!] 浏览器下载失败（browser 工具不可用，其余功能正常）"
else
    echo "  已存在"
fi

# ---- [4/6] Python 检测 ----
echo "[4/6] Python 检测..."
python3 --version >/dev/null 2>&1 && echo "  ✓ $(python3 --version)" || echo "  [!] Python3 未装（脚本工具不可用）"

# ---- [5/6] 验证 ----
echo "[5/6] 验证..."
OK=0
for _ in $(seq 1 15); do
    curl -s -m 5 "http://127.0.0.1:$PORT/api/health" 2>/dev/null | grep -q '"ok":true' && OK=1 && break
    sleep 2
done
[ "$OK" = 1 ] && echo "  ✓ 服务健康 http://127.0.0.1:$PORT" || echo "  [!] 服务未就绪"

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
