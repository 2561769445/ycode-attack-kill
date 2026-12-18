#!/usr/bin/env bash
# 无限 IPv6 代理池一键部署（前提：本机已持有公网 IPv6 段，常见 /64）
# 用法:
#   ./ipv6_pool_setup.sh                      # 自动探测前缀与接口
#   ./ipv6_pool_setup.sh 2109:3f21:d2c0:e11::/64 ens18   # 手动指定
# 产出: HTTP 代理 127.0.0.1:1551 / SOCKS5 127.0.0.1:1552, systemd 服务 ipv6pool
# 幂等：可重复执行。参考: yueluo-boost/references/28-ipv6-proxy-pool.md
set -e

IFACE="$2"
PREFIX="$1"
HTTP_PORT=1551
SOCKS_PORT=1552   # go-proxy-ipv6-pool: socks5 = http + 1

# --- 1) 前缀与接口探测 ---
if [ -z "$IFACE" ]; then
  IFACE=$(ip -6 route show default 2>/dev/null | awk '{print $5; exit}')
fi
if [ -z "$IFACE" ]; then
  IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
fi
[ -z "$IFACE" ] && { echo "[!] 未找到默认网络接口"; exit 1; }

if [ -z "$PREFIX" ]; then
  CUR=$(ip -6 addr show scope global dev "$IFACE" 2>/dev/null | awk '/inet6/{print $2; exit}')
  [ -z "$CUR" ] && { echo "[!] 本机($IFACE)无公网 IPv6(scope global)。需要 ISP/云厂商分配 IPv6 段(常见 /64)。"; echo "    阿里云等需先在控制台开通 IPv6 网关并分配公网带宽。"; exit 1; }
  # 取地址前 4 段 + ::/64
  PREFIX=$(echo "$CUR" | cut -d'/' -f1 | awk -F: '{OFS=":"; if ($NF=="") NF=4; else NF=4; print $0"::/64"}')
fi
echo "[*] 接口: $IFACE   池前缀: $PREFIX"

# --- 2) 内核参数(持久化) + local 路由 ---
sysctl -w net.ipv6.ip_nonlocal_bind=1 >/dev/null
grep -q '^net.ipv6.ip_nonlocal_bind' /etc/sysctl.conf 2>/dev/null || echo 'net.ipv6.ip_nonlocal_bind=1' >> /etc/sysctl.conf
ip -6 route add local "$PREFIX" dev "$IFACE" 2>/dev/null || echo "[i] local 路由已存在"

# --- 3) NDP 应答(ndppd) ---
if command -v apt-get >/dev/null; then
  apt-get install -y ndppd >/dev/null 2>&1 || apt install -y ndppd || echo "[!] ndppd 安装失败，入站回包可能不通"
fi
if [ -f /etc/ndppd.conf ]; then
  cat > /etc/ndppd.conf <<EOF
route-ttl 30000
proxy $IFACE {
  router no
  timeout 500
  ttl 30000
  rule $PREFIX {
    static
  }
}
EOF
  (systemctl restart ndppd 2>/dev/null || service ndppd restart 2>/dev/null) && echo "[+] ndppd 已配置并重启"
fi

# --- 4) 构建服务端 go-proxy-ipv6-pool ---
mkdir -p /root/ipv6pool && cd /root/ipv6pool
if [ ! -x /root/ipv6pool/go-proxy-ipv6-pool ]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "[i] 未装 Go，尝试 apt golang-go..."
    apt-get install -y golang-go >/dev/null 2>&1 || { echo "[!] 无 Go，改用零依赖备胎: python3 /root/ipv6pool/ipv6_socks5.py --cidr $PREFIX --port $SOCKS_PORT"; GO_OK=0; }
  fi
  if command -v go >/dev/null 2>&1; then
    [ -d go-proxy-ipv6-pool ] || git clone --depth 1 https://github.com/XiaoMiku01/go-proxy-ipv6-pool 2>/dev/null
    cd go-proxy-ipv6-pool && GOPROXY=https://goproxy.cn,direct go build -o /root/ipv6pool/go-proxy-ipv6-pool . && cd ..
  fi
fi

# --- 5) systemd 服务 ---
if [ -x /root/ipv6pool/go-proxy-ipv6-pool ]; then
  cat > /etc/systemd/system/ipv6pool.service <<EOF
[Unit]
Description=Random IPv6 egress proxy pool (http $HTTP_PORT / socks5 $SOCKS_PORT)
After=network.target ndppd.service
[Service]
ExecStart=/root/ipv6pool/go-proxy-ipv6-pool --port $HTTP_PORT --cidr $PREFIX
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload && systemctl enable --now ipv6pool && echo "[+] ipv6pool 服务已启动(开机自启)"
else
  # 备胎：零依赖 Python SOCKS5
  cp -f "$(dirname "$0")/ipv6_socks5.py" /root/ipv6pool/ 2>/dev/null || true
  cat > /etc/systemd/system/ipv6pool.service <<EOF
[Unit]
Description=Random IPv6 SOCKS5 pool (fallback)
After=network.target ndppd.service
[Service]
ExecStart=/usr/bin/python3 /root/ipv6pool/ipv6_socks5.py --cidr $PREFIX --port $SOCKS_PORT
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload && systemctl enable --now ipv6pool && echo "[+] 备胎 SOCKS5 已启动(仅 socks5:$SOCKS_PORT)"
fi

# --- 6) 自检：5 次请求应见不同出口 ---
sleep 2
echo "[*] 自检(每次应显示不同 IPv6 出口):"
if [ -x /root/ipv6pool/go-proxy-ipv6-pool ]; then
  for i in 1 2 3 4 5; do curl -s --max-time 8 -x "http://127.0.0.1:$HTTP_PORT" http://6.ipw.cn; echo; done
else
  for i in 1 2 3 4 5; do curl -s --max-time 8 --socks5-hostname "127.0.0.1:$SOCKS_PORT" http://6.ipw.cn; echo; done
fi
echo "[+] 完成: http://127.0.0.1:$HTTP_PORT  socks5://127.0.0.1:$SOCKS_PORT  (池前缀 $PREFIX)"
