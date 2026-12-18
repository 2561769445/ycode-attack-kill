# VPN / 网关 / 边界设备年度热洞 N-day 库（版本画像后逐个套）

> 先做客户端文件版本画像（参考 4-external-pwn-signals），锁定版本线后逐个验证。仅授权目标。

## Fortinet FortiOS / FortiProxy（SSL VPN）
| CVE | 版本线 | 载荷形状 |
|---|---|---|
| CVE-2024-21762 | 7.0.x/7.2.x 未打补丁 | `/remote/error` 越界写→预认证 RCE（爬 jsloader 检查版本） |
| CVE-2023-27997 (XorOXSS) | ≤7.2.4 / ≤7.0.11 | SSL-VPN 堆溢出，形状：/remote/hostcheck_validate 路径 |
| CVE-2022-40684 | 7.0.0-7.0.6 等 | `/api/v2/cmdb/system/admin` 交替头绕过（Alt-Svc/Forwarded 非标准头）直接加 SSH key |
| CVE-2018-13379 | ≤5.4.6/≤6.0.4 | `/remote/logincheck` 目录穿越读凭据文件（明文账密） |
| 2025 系 | 全版本对照 | 每次画像后查 Fortinet PSIRT + 互联网 PoC 检索（intel_recon.py FortiOS） |

## Ivanti (Pulse Secure) Connect Secure
| CVE | 形状 |
|---|---|
| CVE-2023-3519 | /dana/html5_acc/gateway/... 预认证 RCE（内存特征取证） |
| CVE-2023-35078 | /api/v1/totp/user-backup-code-configurations 未授权限制解除 → CVE-2023-35064 XML 注入 |
| CVE-2024-21887 | /api/v1/totp/user-backup-code-configuration/system-configurations 系命令注入（与 35078 链） |
| 2025 系（CVE-2025-0282 等） | /dana-ws/nameduserpipe 形状 |

## Cisco ASA / AnyConnect
| CVE | 形状 |
|---|---|
| CVE-2020-3259 等 | /+CSCOE+/webvpn 表单注入系列 |
| 2025 系 (CVE-2025-20xxx) | VPN web server 未授权内存破坏——需版本精确画像 |
| AnyConnect 路径 | /CACHE/sclient clean 排程 |

## Citrix NetScaler / ADC
- CVE-2023-3519：/oauth/login 未授权 RCE（内存特征）
- CVE-2019-19781：/vpns/xmlxml 丢弃目录穿越（/vpn/../vpns/）

## Pulse Secure
- CVE-2019-11510：/dana-ws/saml20.ws 任意文件读取（CAS/默认凭据模板）
- CVE-2021-44228 系结合

## 通用网关类
| 设备 | 检测 |
|---|---|
| Citrix/深信服/网神/奇安信/华为/天融信/网康/网御/绿盟 | 版本画像 → oa-cms-fingerprint + intel_recon 检索最新 |
| WebLogic | /console 弱口令、T3 反序列化（CVE-2020-2883 系）、XMLDecoder |
| JBoss/WildFly | /invoker/JMXInvokerServlet 反序列化 |
| WebSphere | /ibm/console 默认、Java 反序列化 |
| BIG-IP | CVE-2022-1388（iControl REST RCE：`X-F5-Auth-Token: a` + hop 头绕过）、CVE-2023-46747 |
| SonicWall | SMA/NSA CVE-2021-20016 SQL 注入（账密） |

## 流程
1. 版本画像（证书 CN、安装包、前端文件版本串、/login 页特征）
2. intel_recon.py 检索 "<设备> <版本> CVE PoC"
3. 套上表形状逐个验证（确认在授权内）
4. 命中 → 按 1-deep-exploit-autonomous 深化
