# 月落二开说明（基于 ARTEX 0.3.23）

> 本文件说明月落（YUELuo）相对上游 ARTEX 0.3.23 的全部改动。许可证（AGPL-3.0）与使用限制不变。
> **仅供授权测试与本地隔离验证环境使用。**

## 1. 品牌重塑（月落 YUELuo）

| 位置 | 改动 |
|---|---|
| `web/public/logo.png` / `logo-mark.png` / `login-hero.jpg` | 月亮主题全套视觉：登录页夜景插画（星空/新月/山脊）+ 侧栏月亮小标 |
| `web/src/app/icon.png` / `favicon.ico` | 月亮圆角应用图标 |
| `web/src/config/app-config.ts` | 名称「月落」、标题「月落 — 自主渗透测试控制台」 |
| 登录/初始化页 | 月落品牌区 + 「月出而作 · 月落而息」slogan |
| `server/auth.go` | 登录用户名 `YUELuo`（大小写不敏感，兼容 YCODE/ARTEX） |
| `cmd/artex/main.go` | 启动 banner 月落 ASCII；版本号 `0.3.23-yueluo`；一键更新禁用（防上游覆盖） |

## 2. 新增渗透原子工具（agent/tools_*.go，纯 Go 零外部依赖）

| 工具 | 文件 | 能力 |
|---|---|---|
| `expand_cidr` | tools_net.go | CIDR/IP 范围展开（≤8192） |
| `tcp_probe` | tools_net.go | 并发 TCP 存活+端口+banner（5 预设，≤65536 组合） |
| `dir_probe` | tools_web.go | Web 敏感路径摸底（~150 预设，404 过滤，不可达=错误而非空结论） |
| `subdomain_probe` | tools_dns.go | 子域枚举（200 字典+泛解析去噪+自定义 resolver） |
| `ssh_check` | tools_ssh.go | SSH 凭据验证器（串行、每组合一次、防锁定） |
| `http_login_check` | tools_weblogin.go | Web 登录凭据验证器（表单自动识别/JSON 接口/成败差分判定/锁定中止） |
| `ssrf_probe` | tools_ssrf.go | SSRF 差分探测（回环/内网/云元数据 16 目标，三基线差分） |
| `waf_probe` | tools_waf.go | WAF 指纹（30+ 特征）+ payload 变形引擎（≤40 变体）+ 穿透差分判定 |
| `smb_check` | tools_smb.go | SMB2+NTLMv2 手写实现（协商/匿名/凭据验证/共享枚举/状态码 oracle） |
| `asrep_roast` | tools_kerberos.go | Kerberos AS-REP roasting（手写 DER；可烤账号/hashcat 哈希行/用户名枚举） |
| `ldap_enum` | tools_ldap.go | LDAP 域枚举（用户/组/机器/UAC 标志：DONT_REQ_PREAUTH 喂 asrep） |
| `db_check` | tools_dbcheck.go | Redis 未授权+凭据验证 / MySQL / PostgreSQL（SCRAM） |
| `nbns_probe` | tools_nbns.go | NBNS 主机名+当前登录用户（UDP 137 单包，无凭据） |

以上工具在 `WorkerTools()` 与 pentest agent 默认绑定（`toolcatalog.go`）。

## 3. 作战条令（code-owned 提示词段，DB 编辑删不掉）

- `agent/prompt_intranet.go`：内网纵深作战条令（worker/planner/pentest 三版）——
  先本机后远程、凭据复用优先、串行纵深链、445/88 必检（smb_check/asrep_roast）、红线（不破坏不留后门）。
- `agent/prompt_thorough.go`：严审深挖条令（防 AI 偷懒）——
  穷尽门槛、否定结论附已试清单、收尾三段式汇报、零产出≠完成、登录面必试弱口令。

## 4. 技能库（skills/，纯方法论——无任何 IP/凭证，地址一律 `<IP>` 占位）

新增 15 个：`intranet-pivot`、`credential-reuse`、`web-attack-matrix`、`deser-exploit-matrix`、
`ad-attack-matrix`、`cloud-k8s-matrix`、`oa-cms-fingerprint`、`mobile-binary-matrix`、
`osint-recon-matrix`、`code-audit-matrix`、`pentest-methodology`、`report-evidence-standards`、
`post-exploitation-clean`、`ai-agent-security`（合计 17 个，含上游 api-recon 等）。
可见性默认绑定 pentest/worker（`db/db.go` builtinSkillVisibility）。

## 5. 报告与证据链

- `report/pentest.go` + `server/report_export.go`：一键渗透测试报告
  （`GET /api/exploration/findings/report?format=html|md`）——执行摘要/风险统计/漏洞详情含复现/资产清单，
  HTML 为月落主题（打印友好）。
- 前端发现页「生成报告」下拉按钮。

## 6. 平台安全加固

- 两层认证：外层 HTTP Basic 门禁（`server/basic_auth.go`，按 IP 限流，封禁期免 bcrypt）
  + 内层 admin JWT；`setup.sh` 安装时经 pgcrypto 自动开门禁。
- 登录/门禁滑动窗口限流（`server/ratelimit.go`）、CORS 收紧、缓存策略（HTML no-cache）。
- `setup.sh`：一键安装（Docker+PG 容器+部署+启动+门禁），非交互幂等。
