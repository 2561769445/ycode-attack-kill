#!/bin/bash
# =============================================================================
# 月落（YUELuo）一键安装 — Linux x86_64 · 二进制发行包专用
#
# 用法（在本目录里执行）：
#   sudo bash setup.sh                              # 默认端口 8787，Basic 门禁自动生成随机密码
#   sudo bash setup.sh --port 9000                  # 自定义端口
#   sudo bash setup.sh --gate-user ycgate --gate-pass 'S3cret!x'   # 自定义门禁凭据
#   sudo bash setup.sh --no-gate                    # 不开启 Basic 门禁
#
# 自动完成：Docker(缺则装) → PostgreSQL16 容器(仅 127.0.0.1,随机密码)
#           → 部署 /root/ycode(二进制+skills+config) → 启动 → 健康检查
#           → 开启 Basic 门禁（外层密码，admin 内层密码首次开网页时设置）
# =============================================================================
set -eu

PORT=8787
GATE_USER="ycgate"
GATE_PASS=""      # 空=自动生成随机密码
GATE_ENABLED=1
while [ $# -gt 0 ]; do
    case "$1" in
        --port) PORT="$2"; shift 2 ;;
        --gate-user) GATE_USER="$2"; shift 2 ;;
        --gate-pass) GATE_PASS="$2"; shift 2 ;;
        --no-gate) GATE_ENABLED=0; shift ;;
        *) echo "未知参数: $1"; exit 1 ;;
    esac
done

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HERE/yueluo"
DEST=/root/ycode

[ -x "$BIN" ] || { echo "[!] 找不到 $BIN（请在解压目录里运行）"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "[!] 请用 root 运行：sudo bash setup.sh"; exit 1; }
[ "$(uname -m)" = "x86_64" ] || { echo "[!] 仅支持 x86_64"; exit 1; }

echo "===[1/5] Docker ==="
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    echo "  已安装，跳过"
else
    echo "  安装 docker.io ..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq docker.io >/dev/null
    systemctl enable --now docker 2>/dev/null || true
    docker info >/dev/null 2>&1 || { echo "[!] docker 安装失败"; exit 1; }
fi

echo "===[2/5] PostgreSQL（ycode-pg 容器，仅监听 127.0.0.1）==="
PGPORT=5432
if ss -tln 2>/dev/null | grep -q ":5432 "; then PGPORT=5433; fi
# 多实例部署时可设 PG_CONTAINER=ycode-pg-test 避免与已有实例的容器撞名
PG_CONTAINER="${PG_CONTAINER:-ycode-pg}"
existed=0
if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx ycode-pg; then
    existed=1
    docker start ycode-pg >/dev/null 2>&1 || true
    echo "  ycode-pg 已存在，沿用（如平台连不上库：docker rm -f ycode-pg 后重跑）"
else
    PGPASS="$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)"
    docker run -d --name "$PG_CONTAINER" --restart unless-stopped \
        -e POSTGRES_USER=ycode -e POSTGRES_PASSWORD="$PGPASS" -e POSTGRES_DB=ycode \
        -p 127.0.0.1:$PGPORT:5432 docker.m.daocloud.io/library/postgres:16-alpine >/dev/null \
        || { echo "[!] PG 容器启动失败（检查网络/镜像源）"; exit 1; }
fi
echo -n "  等待 PG 就绪 "
for _ in $(seq 1 30); do
    docker exec ycode-pg pg_isready -U ycode >/dev/null 2>&1 && break
    echo -n "."
    sleep 2
done
echo

echo "===[3/5] 部署文件到 $DEST ==="
mkdir -p "$DEST/skills" "$DEST/data"
install -m 755 "$BIN" "$DEST/yueluo"
[ -f "$HERE/start.sh" ] && install -m 755 "$HERE/start.sh" "$DEST/start.sh"
[ -d "$HERE/skills" ] && cp -r "$HERE/skills/." "$DEST/skills/"
if [ "$existed" = 1 ] && [ -f "$DEST/config.json" ]; then
    echo "  config.json 已存在，保留（复用已有数据库）"
else
    # existed=1 但无 config：密码取不回 → 重建容器保证一致
    if [ "$existed" = 1 ]; then
        echo "  有容器但无 config.json：重建 ycode-pg"
        docker rm -f ycode-pg >/dev/null 2>&1 || true
        PGPASS="$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)"
        docker run -d --name "$PG_CONTAINER" --restart unless-stopped \
            -e POSTGRES_USER=ycode -e POSTGRES_PASSWORD="$PGPASS" -e POSTGRES_DB=ycode \
            -p 127.0.0.1:$PGPORT:5432 docker.m.daocloud.io/library/postgres:16-alpine >/dev/null
        sleep 5
    fi
    cat > "$DEST/config.json" <<EOF
{
  "server": {"addr": ":$PORT"},
  "database": {"host": "127.0.0.1", "port": $PGPORT, "user": "ycode",
               "password": "$PGPASS", "dbname": "ycode", "sslmode": "disable"}
}
EOF
    chmod 600 "$DEST/config.json"
fi

echo "===[3.5/6] 浏览器 + 系统库 + Python（browser 工具依赖）==="
# 系统库（chrome-headless-shell 运行必需）
NEED_LIBS="libnss3 libnspr4 libexpat1 libglib2.0-0 libgbm1 libasound2"
MISSING=""
for lib in $NEED_LIBS; do
    dpkg -s "$lib" >/dev/null 2>&1 || MISSING="$MISSING $lib"
done
if [ -n "$MISSING" ]; then
    echo "  安装系统库:$MISSING"
    apt-get install -y -qq $MISSING >/dev/null 2>&1 || echo "  [!] 系统库安装失败（browser 工具可能不可用）"
else
    echo "  系统库已齐"
fi
# chrome-headless-shell 下载
CHS_DIR="$DEST/browser"
if [ ! -x "$CHS_DIR/chrome-headless-shell" ]; then
    echo "  下载 chrome-headless-shell..."
    mkdir -p "$CHS_DIR"
    CHS_URL="https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/linux64/chrome-headless-shell-linux64.zip"
    wget -q "$CHS_URL" -O /tmp/chs.zip 2>/dev/null \
        && (cd "$CHS_DIR" && python3 -m zipfile -e /tmp/chs.zip . && chmod +x "$CHS_DIR/chrome-headless-shell" && rm -f /tmp/chs.zip) \
        && echo "  chrome-headless-shell 就绪" \
        || echo "  [!] 下载失败（browser 工具不可用，其余功能不受影响）"
else
    echo "  chrome-headless-shell 已存在"
fi
# Python 3 检查（脚本工具依赖）
if command -v python3 >/dev/null 2>&1; then
    echo "  Python3: $(python3 --version 2>&1)"
else
    echo "  [!] Python3 未安装（apt install python3 即可，脚本工具不可用）"
fi

echo "===[4/5] 启动服务 ==="
pkill -TERM -x yueluo 2>/dev/null && sleep 3 || true
cd "$DEST"
(setsid nohup ./start.sh > ycode-run.log 2>&1 &)
echo -n "  等待服务就绪 "
OK=0
for _ in $(seq 1 30); do
    if curl -s -m 3 "http://127.0.0.1:$PORT/api/health" 2>/dev/null | grep -q '"ok":true'; then OK=1; break; fi
    echo -n "."
    sleep 2
done
echo
[ "$OK" = 1 ] || { echo "[!] 服务未就绪，查看日志：tail -20 $DEST/ycode-run.log"; exit 1; }

echo "===[5/6] Basic 门禁（外层认证）==="
GATE_NOTE="(未开启：可在网页 设置→基础认证 里开启)"
if [ "$GATE_ENABLED" = 1 ]; then
    if [ -z "$GATE_PASS" ]; then
        GATE_PASS="$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 14)Aa1!"
    fi
    # 门禁配置与网页「设置→基础认证」写同一存储键（settings.auth.http_basic）。
    # admin 未初始化时 API 不可用 → 用 PG 容器 pgcrypto 的 crypt()/gen_salt('bf')
    # 直接生成 bcrypt hash 并写库（零宿主机依赖），重启后生效。
    # 注意：psql 变量用 -v 传入（环境变量形式 :'GU' 不会被 psql 解析）。
    docker exec -i ycode-pg psql -U ycode -d ycode -v ON_ERROR_STOP=1 \
        -v GU="$GATE_USER" -v GP="$GATE_PASS" >/dev/null 2>&1 <<'SQL' \
        && GATE_OK=1 || GATE_OK=0
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
SELECT 'auth.http_basic',
       json_build_object('enabled', true,
                         'username', :'GU',
                         'password_hash', crypt(:'GP', gen_salt('bf', 10)),
                         'revision', gen_random_uuid())::text
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
SQL
    if [ "${GATE_OK:-0}" = 1 ]; then
        GATE_NOTE="已开启（凭据见下方）"
        pkill -TERM -x yueluo 2>/dev/null && sleep 3 || true
        cd "$DEST"
        (setsid nohup ./start.sh > ycode-run.log 2>&1 &)
        echo -n "  重启服务加载门禁 "
        for _ in $(seq 1 20); do
            curl -s -m 3 "http://127.0.0.1:$PORT/api/health" 2>/dev/null | grep -q '"ok":true' && break
            echo -n "."
            sleep 2
        done
        echo
    else
        GATE_NOTE="(自动开启失败：请在网页 设置→基础认证 手动开启)"
    fi
fi

echo "===[6/6] 完成 ==="
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "  ┌─────────────────────────────────────────────────────────────┐"
echo "  │              月落平台已启动（安装成功）                      │"
echo "  └─────────────────────────────────────────────────────────────┘"
echo
echo "  ▸ 访问地址"
echo "    本机 : http://127.0.0.1:$PORT"
echo "    外网 : http://${IP:-<本机IP>}:$PORT   （云服务器需放行安全组 $PORT/tcp）"
echo
echo "  ▸ 账号与认证（两层防护）"
echo "    外层 Basic 门禁 : $GATE_NOTE"
if echo "$GATE_NOTE" | grep -q "已开启"; then
    echo "        用户名 : $GATE_USER"
    echo "        密码   : $GATE_PASS    （访问时先弹此框；请抄走，仅显示这一次）"
fi
echo "    内层 admin 登录 : 平台没有默认密码 —— 首次打开网页会引导你设置，"
echo "        用户名固定为 YUELuo。这是第二层。"
echo "    两层都配好后：浏览器先弹门禁框（外层）→ 再走 admin 登录（内层）。"
echo
echo "  ▸ 必做一步：配置 LLM 才能跑任务"
echo "    设置 → LLM：openai 协议 + base_url + api_key + 模型名"
echo "    （例：GLM 填 https://open.bigmodel.cn/api/coding/paas/v4）"
echo
echo "  ▸ 日常运维"
echo "    进程被杀/想重启 : cd $DEST && ./start.sh   （或 bash start.sh）"
echo "    查看日志        : tail -f $DEST/ycode-run.log"
echo "    停止            : pkill -TERM -x yueluo"
echo "    数据库          : docker 容器 ycode-pg（restart unless-stopped，开机自启）"
echo "    数据/配置       : $DEST/config.json + $DEST/data/"
echo
echo "  提示：start.sh 前台运行（Ctrl-C 停止）；退出终端请用"
echo "        nohup ./start.sh > ycode-run.log 2>&1 &  方式跑，或重跑 setup.sh。"
