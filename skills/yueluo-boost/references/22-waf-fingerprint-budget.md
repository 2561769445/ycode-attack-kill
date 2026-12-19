# 参考二十二：WAF 指纹库与限速预算（157 目标实战定量化沉淀）

> 来源：实战踩坑汇总 2026-12-18（全部为实测验证事实，含复现证据路径）。命中 WAF 对抗场景必读。

## 1. WAF 拦截页尺寸指纹库（判真假先认尺寸）

| WAF/防护 | 特征 | 拦截形态 |
|---|---|---|
| openresty 通用规则 | 403 页固定 **552B** | 敏感路径通用拦截 |
| 安恒 saaswaf/dbappwaf | 403 页固定 **1584B**；内层 WAF 拦截页 15781B | 敏感路径拦截 |
| 阿里云 WAF | 403 页固定 **2657B**；405 + 65KB 诱捕页（attack.jinxibei.com 模板） | `/.git/config`、`/.svn/entries` 返回 405+65KB ≠ 泄露 ≠ 404 |
| 金锡北 WAF | 403 统一拦截页 **65128B** | XFF/True-Client-IP/X-Original-URL/Referer/Host 变体全无效，边缘按 Host 白名单路由 |
| 雷池 WAF | 自定义状态码 **465** + **8353B** 拦截页 | 快赢路径（.env/.git/swagger/robots/遍历）全拦；**v2 JS 人机验证(PoW) 可脚本化绕过** |
| 瑞数动态防护 | **412** 安全校验，`$_ts`，cookie 重放无效 | 过盾姿势见 §4 |
| TencentEdgeOne | **567** 拦截页 | 全路径封死 |
| 玄武盾 | 字节流匹配 | UTF-16LE+BOM 编码变换可绕（实测 statIndicator 注入带内回显）；对 jmreport SSTI 全谱封死（含 chunked 跨块拆 `${` 重组检测） |
| F5 | 封全前缀含 `./` 变体；`.jsp` 扩展名 Request Rejected；**body 也扫描**（CLTE/TECL/TETE/CLhide 全灭） | 修补有时间窗：`api/./x/find` dot-path 封禁后仍可用一段时间 |
| CDN 误判面 | `Cdn Cache Server V2.0` + 401 = 边缘节点非业务；网宿泛解析兜底 302 告示页 = 源站不可达 | 别当后台打 |

**判定纪律：任何 403/405/4xx 响应先量 body 尺寸比对本表，再判定是"泄露/404/拦截"。拦截页冒充文件是最常见假阳性。**

## 2. 限速预算定量化（政务站/集群站铁律）

- **串行低速**：并发 ≤5，请求间隔 ≥0.3–2s（安恒集群实测：并发 30 目录扫描 → TCP 级 SYN 黑洞封禁出口，约 4.5–10 分钟不解封）。
- **窗口预算**：每窗口 ≤40 请求，窗口间隔 >10 分钟（nccl.com.cn 实测约 100 请求即封；dysjzy.cn 族 30 并发后全族封禁 >10 分钟）。
- **银行级**：<1 req/5s（city-bank.example.com 全主机并行扫描触发 uproxy 限流黑洞 20 分钟+）。
- **高频敏感**：60s+ 间隔（zhgly.hgits.cn WAF 高频 403）。
- **同域连坐**：打 A 子域拉黑 B 子域——同族子域一起控速（*.zjwy.gov.cn 实测 www.county-gov.example.com / www.lx.gov.cn 连坐）。
- **整线路级封禁判定**：DNS 三源解析一致 + 8 节点多端口 3 轮 socket 全纯丢包（无 RST）+ 代理三引擎同败 + FOFA 确认在线 → 目标未宕机，是集群封了出口整线路。
- **multipart 拦断**：WAF 对 multipart 直接挂断连接（>30s）时，换形态或放弃，**不要重试**（重试触发封禁）。
- **解封后复测清单要提前写好**（避免解封后现场想）。

## 3. UA 与探测前检查

- **探测前先换浏览器 UA**：curl 默认 UA 403、浏览器 UA 200（gjj.shangqiu.gov.cn 实测）；MicroMessenger UA 可穿透 UA 门控到业务层。
- 403 门控仅 UA 特征时，先试 UA 矩阵再判死。

## 4. 瑞数动态防护过盾姿势（实测结论）

1. IAB 内置浏览器：被识别（挑战后 400）✗
2. CDP + Runtime.enable + 脚本注入：被识别 ✗
3. **最小 CDP（仅 Page+Network 域、无 Runtime.enable）：放行 ✓** —— 这是唯一可用姿势。
4. cookie 重放无效；412 安全校验。

## 5. 发包引擎选择纪律

- **打 WAF 目标优先 curl 串行**：httpx/http_probe 打 wordToImage 持续报错、curl 6/6 成功（引擎差异实锤）；httpx 10 并发触发安恒封禁；http_probe 对 URL 编码 JSON body 有传输层兼容问题（同字节 curl 成功）；瑞数指纹拦 httpx 放 curl。
- 引擎差异是真实的：同一目标换引擎结果不同，报错 ≠ 目标死了，先换引擎复核。
- 复现战役必须走 SOCKS 代理（本机直连出口对绝大多数目标 TCP 黑洞）；**vshell tunnel_curl 的 127.0.0.1 端口在 C2 侧拒绝连接时，用本机 `curl --socks5-hostname <C2_IP>:<port>` 可用**。
- 每次用代理通道前先做 baidu 对照验证（隧道返回成功但无监听 = 隧道功能失效）。

## 6. 403 绕过矩阵基本全败记录（见到即省力）

Host 变体 ×11、X-Original-URL/X-Rewrite-URL、绝对 URI、HTTP/1.0 无 Host、`//`、`%2e%2e`、大小写、方法变更、XFF/Referer —— 对现代 WAF 基本全灭。双重编码穿越全部失败（WAF 多遍解码）。唯一例外形态：`/..;/` 可穿透**外层** deny，但会命中**内层** WAF 拦截页（外层绕过 ≠ 内层放行）。后缀伪装（`sys-info/1.css`、`;_pdf` 族）是仍可用的轻量绕过。
