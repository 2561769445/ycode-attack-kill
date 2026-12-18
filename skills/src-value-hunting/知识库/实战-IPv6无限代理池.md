# 参考二十八：无限 IPv6 代理池（2^64 出口 IP）

> 来源：两篇实战技术文章融合（搭建 ipv6 并发代理池 / 通过 IPv6 实现 0 成本无限 IP 扫描）+ 本工具链落地。**仅授权测试场景使用**；R18.2 限速预算纪律在本池下依然全部适用。

## 1. 原理（三件套）

运营商/云厂商分配 **/64 前缀 = 2^64 个地址**（约 1844 亿亿）。三个内核/网络配置把整段变成"本机可任意绑定出口"：

1. **local 路由**：`ip -6 route add local <prefix>/64 dev <iface>` —— 段内任意地址的包都路由到本机
2. **任意绑定**：`sysctl -w net.ipv6.ip_nonlocal_bind=1` —— 允许 bind 未配置在本机的地址
3. **NDP 应答**：`ndppd` 对上游网关的邻居发现请求代答该段（否则入站回包到不了）—— `/etc/ndppd.conf`: `proxy <iface> { rule <prefix>/64 { static } }`

然后代理服务端**每个连接从段内随机取一个源 IPv6 出站** → 目标看到的就是海量不同 IP。

## 2. 硬前置条件

- 一台**有公网 IPv6 段**的 Linux VPS（`ip -6 addr show scope global` 有 inet6；常见 /64。Hetzner/搬瓦工/阿里云 IPv6 版/Vultr 等可给）。纯 IPv4 机器无解，IPv6 over IPv4 隧道（he.net）在国内常被墙且多绕一层，不推荐。
- 目标支持 IPv6：先 `nslookup -type=AAAA domain.com` / `curl -6 https://6.ipw.cn` 确认。
- 本机有 Go（构建 go-proxy-ipv6-pool）或直接用零依赖 Python 备胎（scripts/ipv6_socks5.py）。

## 3. 一键部署（scripts/ipv6_pool_setup.sh）

```bash
chmod +x ipv6_pool_setup.sh && ./ipv6_pool_setup.sh          # 自动探测前缀+接口，装全三件套
./ipv6_pool_setup.sh 2109:3f21:d2c0:e11::/64 ens18           # 手动指定前缀与接口
```
幂等可重跑；完成后 HTTP 代理 `127.0.0.1:1551`、SOCKS5 `127.0.0.1:1552`，systemd 服务 `ipv6pool`，开机自启。

### 手动分步（文章原版命令）

```bash
ip a                                        # 找全球单播 IPv6，取前 4 段构造 /64，如 2109:3f21:d2c0:e11::/64
ip -6 route add local 2109:3f21:d2c0:e11::/64 dev ens18
sysctl -w net.ipv6.ip_nonlocal_bind=1       # 持久化写入 /etc/sysctl.conf
apt install ndppd                           # /etc/ndppd.conf: proxy ens18 { router no; timeout 500; ttl 30000; rule 2109:3f21:d2c0:e11::/64 { static } }
service ndppd restart
git clone https://github.com/XiaoMiku01/go-proxy-ipv6-pool && cd go-proxy-ipv6-pool
go run . --port 1551 --cidr 2109:3f21:d2c0:e11::/64     # HTTP=1551 SOCKS5=1552（+1）
```

## 4. 两种服务端

| 工具 | 特点 | 用法 |
|---|---|---|
| **go-proxy-ipv6-pool**（XiaoMiku01） | http+socks5 双协议，**每连接随机源 IPv6** | `--port P --cidr CIDR`；HTTP=P、SOCKS5=P+1 |
| **multiple_ipv6_socks5**（pap1rman） | 多端口固定 IP（默认 5 个：10801-10805）或 **`-rr` 单端口轮询** | `./multiple_ipv6_socks5 -rr 1080 -c 1000` —— 1080 端口上每次请求轮换 1000 个 IPv6 |
| scripts/ipv6_socks5.py（本工具链自写备胎） | 纯 Python 零依赖，每连接随机绑定 | `python3 ipv6_socks5.py --cidr <prefix>/64 --port 1080` |

### Windows 本机池变体（平台给本机开通 IPv6 后用）

Windows 没有 `ip_nonlocal_bind` 等价物——bind 未配置地址会失败，所以要**先批量加地址再轮换**：

```bat
:: 批量添加 /64 内 N 个地址（store=active 重启失效，安全）
for /L %i in (1,1,512) do netsh interface ipv6 add address interface="以太网实例 0" address=2409:8c85:aa34:43b0::<随机后缀> store=active
netsh interface ipv6 show addresses interface="以太网实例 0" | findstr 2409 > pool_addrs.txt
:: 验证单个源地址出站：curl --interface <地址> -6 ...
```

然后 SOCKS5/代理层在**已配置的地址集合**里轮换 bind（ipv6_socks5.py 改为从 `pool_addrs.txt` 读集合）。512 个地址对 WAF 封禁窗口轮换足够；本机实测注意点见 §6。

## 5. 客户端接入

```bash
# 自检：连续请求应返回不同出口 IP
while true; do curl -s -x http://127.0.0.1:1551 http://6.ipw.cn; echo; done
curl -x socks5://127.0.0.1:1552 http://6.ipw.cn

# 打目标（WAF 封单 IP 后轮换继续）
curl -x http://POOL_IP:1551 http://target.example.com/
curl --socks5-hostname POOL_IP:1552 http://target.example.com/

# Python requests
proxies = {'http': 'http://POOL_IP:1551', 'https': 'http://POOL_IP:1551'}

# Burp：User options → Connections → Upstream Proxy Servers 指向池
# ycode/引擎：vshell_tunnel_curl 或 curl 引擎加 -x 池地址；httpx --proxy 同理
```

单 IP 被目标封禁后无需任何操作——下一次请求自动换源地址（每连接随机）；用 multiple_ipv6_socks5 多端口模式则换端口即换 IP。

## 6. 实战纪律（必须读）

1. **换 IP ≠ 换行为**：UA/TLS 指纹/请求节奏/路径序列不变时，行为风控照杀（文章原文提醒"更强的行为风控仅轮换 IP 可能不够"）。R18.2 全部限速预算在池内**照常执行**——池是用来解单 IP 封禁黑洞，不是用来突破限速纪律的。
2. 政务站集群场景：并发 ≤5、窗口 ≤40 请求纪律不变；池仅在"整线路被封"时启用换出口（对应 R18.6 连通性诊断协议的"换出口"分支）。
3. 目标无 AAAA = 池无效（IPv4 站点看到的还是代理机器的 IPv4，若机器无 IPv4 出口则直接不通）。
4. 前缀要对准：/64 取地址前 4 段；/48 授权可切多个 /64 池并联。
5. 部分云商（阿里云等）IPv6 默认未开通公网带宽——控制台开通 IPv6 网关并分配公网带宽后才有 /64 可用。
6. **半残 v6 判据（本机 OpenStack 实测）**：有全球地址 + 有 `::/0` 默认路由 + 网关链路层 ping 通 <1ms，但段内邻居 ping 100% 丢 + 全部 v6 TCP 出站超时 + DNS UDP/53 无回 = 平台没真正路由这段前缀。判定后别再折腾本机，去开通控制台/换机器。**开通后按序复测：ping 段内随机邻居 → curl -6 --resolve 硬指 AAAA → netsh 加同段新地址后 --interface 出站**，三步全通池子才可用。
7. 合规：仅授权范围内使用。
