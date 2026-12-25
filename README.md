<div align="center">

# 月落 · YUELuo v0.4.0 专版

**ARTEX 0.3.23 增强版 — AI 自主渗透测试平台**

![License](https://img.shields.io/badge/License-AGPL--3.0-blue) ![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go) ![Python](https://img.shields.io/badge/Python-3.8+-3776AB?logo=python) ![Release](https://img.shields.io/badge/Release-v0.4.0-green)

*打点绕防 · 内网纵深 · 域攻击 · 无头浏览器 · 情报聚合 · 报告自动化 · 按 host 限速*

**仅供个人学习参考使用** · 仅供授权测试与学习研究 · [DISCLAIMER.md](DISCLAIMER.md)

</div>

> **📌 快速开始（一条命令）**：
> - **Linux / macOS (root)**：`curl -fsSL https://raw.githubusercontent.com/2561769445/ycode-attack-kill/main/install.sh | bash`
> - **Windows (管理员 PowerShell)**：`irm https://raw.githubusercontent.com/2561769445/ycode-attack-kill/main/install.ps1 | iex`
>
> 也可从 [Releases](https://github.com/2561769445/ycode-attack-kill/releases) 下载 zip：Windows 解压双击 `install.bat` · Linux 解压 `sudo bash setup.sh`



<img src="screenshots/overview.jpg" width="88%" alt="月落平台核心界面"/>

<img src="screenshots/overview-2.jpg" width="88%" alt="月落平台：发现/流量/资产/LLM"/>

<img src="screenshots/overview-3.jpg" width="88%" alt="月落平台：工具/拦截/Agent/日志"/>

## 平台预览

三张拼图海报已置于 README 顶部（仪表盘/任务/执行过程/探索链路、发现/流量/资产/LLM、工具执行/拦截规则/Agent 编排/系统日志）。

<details><summary>分页单图（点击展开）</summary>

| 页面 | 截图 |
|:---:|:---:|
| 漏洞发现汇总 | <img src="screenshots/findings.png" width="100%" alt="漏洞发现汇总"/> |
| 任务管理 | <img src="screenshots/tasks.png" width="100%" alt="任务管理"/> |
| Agent 对话 | <img src="screenshots/chat.png" width="100%" alt="Agent 对话"/> |
| 流量录制与交互 | <img src="screenshots/traffic.png" width="100%" alt="流量交互"/> |
| 资产管理 | <img src="screenshots/assets.png" width="100%" alt="资产管理"/> |
| 任务会话（执行过程） | <img src="screenshots/sessions.png" width="100%" alt="任务会话"/> |
| LLM 配置 | <img src="screenshots/llm.png" width="100%" alt="LLM 配置"/> |
| Agent 编排 | <img src="screenshots/agents.png" width="100%" alt="Agent 编排"/> |
| 拦截规则与审批 | <img src="screenshots/intercept.png" width="100%" alt="拦截规则与审批"/> |
| 系统日志 | <img src="screenshots/logs.png" width="100%" alt="系统日志"/> |

> 截图取自平台内置演示任务（acme.com 演示目标）运行实况，不含任何真实客户数据。

</details>

---

## 月落 v0.4.0 相比原版 ARTEX 0.3.23 新增了什么

### 新增渗透工具（7 个纯 Go，随二进制自带，零外部依赖）

| 工具 | 实战场景 |
|------|----------|
| **browser** | 无头浏览器（rod/CDP）：JS 渲染页面全文提取、登录表单步骤驱动（fill/click/eval）、截图、Cookie 提取。**解锁 SPA 站点内容、带验证码登录流程、JS 加密参数分析** |
| **subdomain_enum** | crt.sh 证书透明日志被动子域聚合 + DNS 解析存活验证（并发 10），输出 live 子域+IP。**授权范围内子域收集，无需 API key** |
| **aliyun_ak_check** | 阿里云 AK/SK 有效性验证（RPC 签名 v1 纯 Go 实现）+ ECS 实例枚举 + OSS Bucket 列表。**云凭据验证与资源面测绘** |
| **apk_static** | jadx 反编译 APK/IPA/DEX + 自动提取硬编码密钥（阿里云/AWS AK、GitHub token、JWT、私钥、JDBC、api_key）+ HTTP 接口清单。**移动端安全评估** |
| **multicloud_ak_check** | 多云 AK/SK 有效性验证：腾讯云 TC3 / AWS SigV4 / 华为 SDK-HMAC / 火山引擎 / Azure 服务主体 / GCP 服务账号（JWT RS256），验证 + 资源枚举（CVM/S3/订阅/项目）。**六家云凭据一次验清** |
| **kev_epss_monitor** | CISA KEV 在野利用目录 + FIRST EPSS 利用概率 + NVD 近 30 天新披露——一次命令三源台账。**时间轴追新：确保新披露的洞不被漏掉** |

### Word 报告导出（每步带数据包与 Burp 截图）

任务详情 → 报告 → 「导出 Word 报告」一键下载 .docx 渗透报告。与常见"只有最后一步有截图"的
导出不同，月落的报告**每个验证步骤都自带**：完整 HTTP 请求/响应数据包（头 + 正文预览）+
按 Burp Suite Repeater 浅色主题渲染的截图（由随包分发的 chrome-headless-shell 服务端渲染，
无需本机安装 Burp）。导出为纯标准库实现，零外部依赖，即时生效。

### 新增引擎能力

| 能力 | 说明 |
|------|------|
| **按 host 共享限速池** | agent 进程内全局每 host 最小间隔 300ms（代码级强制），多 worker 并发同目标自动限速防 WAF 封禁 |
| **联网搜洞强制触发** | 工具结果出现框架/组件信号（IIS/Tomcat/Serv-U 等 50+ 指纹）→ 引擎自动注入联网搜洞指令：最新披露 + 漏洞总量 + PoC 取用。**EOL 平台 ≠ 无新洞** |
| **Easy-first 铁律** | planner 意图生成：easy（已确认可达/有 CVE 可套/同族已破）优先于 hard；easy 出 fact 解锁 hard 前置，先落袋防卡死拖垮 |
| **指挥官状态文件** | 每 40 次工具调用强制写 state.md（已测目标/已确认漏洞/未测角度/已放弃/当前攻击链）到任务目录；上下文压缩后第一动作 = 读 state.md 恢复，不从零重推导 |
| **Stop 收工门禁** | 回合结束前三问自检：五视角跑完了吗？放弃点 3 种姿势记录了吗？还有哪些角度未测？ |
| **验证码视觉识别** | 浏览器截图 → 视觉模型直接读图出答案（算术解/滑块坐标/点选顺序/GIF 取帧）——秒级完成破解 GIF 时效瓶颈 |

### 安全修复（7 路并行逐行审计，11 项）

<details><summary>展开修复清单</summary>

| 修复 | 严重度 | 文件 |
|------|--------|------|
| customtool 权限恒放行 → 走确认层 | 高 | server/customtool.go |
| traffic sanitize host 路径逃逸 | 高 | traffic/traffic.go |
| checkKey 自比较恒真（任意串注册 agent） | 高 | control-server.cjs |
| 会话消息体无上限 → MaxBytesReader 64KB | 中 | server/conversations.go |
| 触发器并发 turn 竞态 → busy 互斥 | 中 | server/conversations.go |
| text[] 数组序列化缺反斜杠转义 | 中 | db/assets.go |
| RecordFindingTx NUL 清洗缺失 → 漏洞丢失 | 中 | db/finding_traffic.go |
| 改密不吊销旧 JWT → 自动轮换签名密钥 | 中 | server/auth.go |
| profile 密钥可发往任意 URL → 拒绝 | 中 | server/server_mgmt.go |
| CSV 导出公式注入 → 前导加 ' | 低 | report/findings.go |
| CREATE DATABASE 库名标识符注入 → 白名单 | 低 | db/db.go |

</details>

---

## 安装部署

### Windows 一键部署（免 Docker）

**零环境**：不需要 Docker、不需要预装 PostgreSQL、不需要 Python。脚本自动下载并启动一切。

**Release 下载用户（推荐）**：下载 `yueluo-<版本>-windows-amd64.zip`（内含 `install.bat` / `start.bat` / `yueluo.exe` / `config.example.json` / `skills/`）→ 解压 → 双击 `install.bat`（首次，自动下载便携 PG + 浏览器）→ 之后日常双击 `start.bat`。

单下 `yueluo.exe` 也行：首次运行会**自动下载**便携 PostgreSQL 与浏览器到所在目录并生成缺省配置（需联网，约 420MB，仅一次）。检测到 `config.json` 里已配置外部数据库（dsn / 远程 host / 密码 / 非 5433 端口）或设置了 `ARTEX_PG_DSN` 时，会跳过便携 PG 引导，直接连接你指定的数据库。

**杀软设置（必做）**：Windows Defender / 360 / 火绒 / 卡巴斯基均会误报为黑客工具，需将整个解压目录加入信任区。

```bat
:: 双击 install.bat 即可
:: 脚本自动：
::   1. 管理员提权
::   2. Windows Defender 排除（yueluo.exe + 目录）
::   3. PostgreSQL 便携版下载 + initdb + 启动（免 Docker 免安装）
::   4. config.json 自动生成
::   5. chrome-headless-shell 下载（browser 工具）
::   6. yueluo.exe 启动 + 自动打开浏览器
install.bat
```

> PostgreSQL 便携版约 300MB，**就放在本目录的 `pgsql/` 下**（数据在 `pgsql/data/`），方便寻找和搬迁。Release 的 zip 包内置 install.bat / start.bat / yueluo.exe，解压即用。
>
> **日常启动**（装完一次后不再需要 install.bat）：
> - 双击 `start.bat`（推荐）——自动拉起 `pgsql/` 便携数据库 → 守护模式启动 yueluo（崩溃自动重启、页面"一键更新"后自动换装重跑）
> - 直接运行 `yueluo.exe` 同样会自动拉起便携 PostgreSQL（首次自动 initdb、生成缺省 config.json）
> - 进程被关掉后：再双击一次 `start.bat` 即可恢复

### Linux 一键部署

```bash
unzip yueluo-<版本>-linux-amd64.zip -d yueluo && cd yueluo
sudo bash setup.sh      # 首次安装（装依赖 + 建库 + 安装到 /root/ycode + 启动）

./start.sh              # 日常启动（自动守护重启；退出码 75 = 请求重启换装新版本）

# 可选参数
sudo bash setup.sh --port 9000
sudo bash setup.sh --gate-user admin --gate-pass 'S3cret!'
sudo bash setup.sh --no-gate
```

> Linux 发行包内含 `setup.sh`（首装）/ `start.sh`（日常守护启动）/ `yueluo` / `config.example.json` / `skills/`。数据库使用系统 PostgreSQL（setup.sh 自动安装配置），Windows 那套便携 PG 引导在 Linux 上不生效。

### 从源码构建

```bash
cd web && npm install && NEXT_EXPORT=1 npx next build
# 前端产物同步进 server/webui/dist 后：
./build.sh --target linux/amd64        # 单目标；--release 编译全部 5 个平台并打包 zip
# 或手动：
CGO_ENABLED=0 go build -tags embedui -ldflags "-X main.version=<tag>" -o yueluo ./cmd/artex
./start.sh
```

### Docker

```bash
docker-compose up -d
```

---

## 生产部署形态（本仓库当前实际运行的方式）

以线上服务器（单机 systemd-less 部署）为例，四个部件各司其职：

| 部件 | 路径 / 命令 | 作用 |
|------|------------|------|
| 主程序 | `/root/ycode/yueluo`（`./start.sh` 拉起） | 监听 `:8787`，前端内嵌于二进制 |
| 守护脚本 | `/root/ycode/start.sh` | 前台守护循环：退出码 75 = 立即重跑（页面"一键更新/回滚"换装），其他非零 = 指数退避重启（1→2→4…最多 60s） |
| 看门狗 | crontab `* * * * * /root/ycode-watchdog.sh` | 每分钟探活 `/api/health`，不健康则先 `docker start ycode-pg` 再拉起 start.sh（幂等，跑着就不动） |
| 数据库 | Docker 容器 `ycode-pg`（postgres:16-alpine，绑 `127.0.0.1:5432`） | 随 Docker restart 策略开机自启，数据卷持久化 |

日志集中在 `/root/ycode/ycode-run.log`；JWT 签名密钥在 `/root/ycode/jwt.key`（首次启动自动生成）；管理员 token 备份在 `.admintoken`。升级流程 = 新二进制放到同路径 → `pkill` 旧进程 → start.sh 看门狗自动拉起，健康探活通过后 crontab 恢复。

---

## 杀软/防火墙设置

| 杀软 | 操作 |
|------|------|
| **Windows Defender** | Windows 安全中心 → 病毒和威胁防护设置 → 排除项 → 添加整个解压目录 |
| **360 安全卫士** | 设置 → 白名单 → 添加目录 + 信任进程 artex.exe |
| **火绒** | 信任区 → 添加目录 + 信任文件 artex.exe |
| **卡巴斯基** | 设置 → 威胁和排除项 → 排除项 → 添加目录 |
| **企业 EDR** | 需管理员将 artex.exe 加入进程白名单 + 目录排除 |

> **注意**：不关闭杀软也不会影响平台功能（web 扫描/agent 执行），但 artex.exe 可能被自动删除导致无法启动。浏览器 chrome-headless-shell 通常不会被杀软拦截。

---

## LLM 配置

进入「设置 → LLM」填入 OpenAI 协议的 `base_url` / `api_key` / 模型名。

| 厂商 | Base URL |
|------|----------|
| GLM | `https://open.bigmodel.cn/api/coding/paas/v4` |
| DeepSeek | `https://api.deepseek.com/v1` |
| 自建网关 | 任意 OpenAI/Anthropic 协议端点 |

支持多 provider 故障转移池（一个额度耗尽自动切下一个）。

---

## 内置工具清单（24 个纯 Go，零外部二进制依赖）

<details><summary>展开完整工具清单</summary>

| 工具 | 类别 | 功能 |
|------|------|------|
| browser | 浏览器 | 无头 CDP：JS 渲染/表单/截图/Cookie |
| subdomain_enum | 侦察 | crt.sh 子域聚合 + DNS 验证 |
| aliyun_ak_check | 云安全 | AK/SK 验证 + ECS/OSS 枚举 |
| apk_static | 移动端 | jadx 反编译 + 密钥提取 |
| multicloud_ak_check | 云安全 | 多云 AK/SK 验证（腾讯 TC3/AWS SigV4/华为 SDK-HMAC/火山/Azure SP/GCP JWT）+ 资源枚举 |
| cyberspace_recon | 测绘 | FOFA/鹰图 Hunter/360 Quake/ZoomEye 资产测绘（设置页配置凭据与开关，未启用平台拒绝查询） |
| waf_probe | 打点 | 30+ WAF 指纹 + payload 变体 |
| dir_probe | 侦察 | 目录枚举（走录制代理） |
| http_login_check | 打点 | HTTP 登录凭据测试 |
| ssrf_probe | 打点 | SSRF 探测 |
| expand_cidr | 内网 | CIDR 展开 |
| tcp_probe | 内网 | TCP 探活 |
| nbns_probe | 内网 | NBNS 发现 |
| asrep_roast | 域攻击 | AS-REP Roast |
| ldap_enum | 域攻击 | LDAP 枚举 |
| ssh_check | 凭据 | SSH 验证 |
| smb_check | 凭据 | SMB 验证 |
| db_check | 凭据 | 数据库验证 |
| http_get | 通用 | HTTP GET |
| insert_assets | 图谱 | 资产写入（含拦截校验） |
| record_fact | 图谱 | 探索事实写入 |
| report_finding | 图谱 | 漏洞上报（含流量绑定） |
| set_goals | 管控 | 目标写入 |
| set_constraints | 管控 | 约束写入 |

</details>

---

## 技能系统（28 个 · 304 文件）

**ycode 引擎方法论技能包（9 个，本轮新增）**：

| 技能 | 内容 |
|------|------|
| attack-orchestration | 多轮/多 agent 攻击编排方法论：可重放解法编译 vs 现场推理、跨会话经验复用、变体注册表、多模型分工 |
| ctf-attack-playbook | 攻击方法论总库：攻击点路径穷举、检测器对抗 SOP、爆破纪律、维度切换原则 |
| dynamic-workflows | 多子代理动态编排脚本：子代理拓扑选择、结果类型化、失败重提 |
| mission-ledger | 长程任务铁律框架：「模型说完成」与「harness 判完成」分离、双准入判据、防幻觉自证 |
| focus-chain | 长任务防跑偏约定：任务清单作为事实源、定期回读校准 |
| evidence-chain | 证据链存证约定：finding.json + 每步 HTTP 包 + 截图 + 复现录像 |
| target-knowledge | 目标知识库约定：攻击面/指纹/已验证漏洞/失败路径跨会话沉淀 |
| battle-status | 实时战况查询：流程图/漏洞台账/图形面板 |
| pentest-report | 渗透报告收尾工作流：证据链 → findings JSON → 中文 docx 报告 |



<details><summary>yueluo-boost（29 参考文档 + 14 脚本）</summary>

| 参考 | 覆盖 |
|------|------|
| 深化利用自主化 | 疑似高危→对抗验证→L3 代码执行→L4 提权→L5 横向→L6 数据 |
| 最新漏洞情报检索 | NVD/GitHub PoC/exploit-db/Vulners 全平台 |
| 云存储自动攻击 | OBS/S3/COS/GCS 等 20+ 云厂四步验证 |
| 国内云生态暴露面 | Nacos/XXL-JOB/Redis/ES/K8s/设备网关 N-day |
| 国内 Web N-day 载荷 | jPaas/泛微/致远/若依/深信服/phpyn/Django/Roller |
| 多引擎测绘语法 | FOFA/Hunter/Quake/ZoomEye |
| SRC 价值优先流程 | 价值优先打击顺序、业务逻辑状态机六阶段、全类型矩阵 |
| WAF 指纹库与限速预算 | 30+ WAF 拦截页尺寸 + 政务站限速预算 + 发包引擎选择 |
| 假阳性识别与连通性诊断 | 假阳性 12 项 + 连通性协议 + BLOCKED≠FAILED |
| SQL 注入现代化 | ${}拼接/元数据接口/BETWEEN/三项判死 |
| 认证接管实战集 | 万能短信码/手机号直登/openid/网关签名/锁定预算 |
| RCE 升链判据 | javac/白名单/docBase/proc/内部面失败边界全集 |
| 加密可伪造定则 UE11 | 密钥在前端→伪造，不在→重放换面 |
| JS 侦察产出库 | 密钥实锤/拓扑泄露/失败教训/工程坑 |
| 无限 IPv6 代理池 | /64 三件套 + go-proxy-ipv6-pool + 备胎 SOCKS5 |
| VPN/网关年度热洞 | FortiOS/Ivanti/Citrix/BIG-IP/Pulse/SonicWall |
| 供应链侦察自动化 | GitHub org→泄露扫描→依赖混淆→CI/CD |
| API 安全测试 | REST/GraphQL/gRPC |
| 竞态武器化 | 并发工具→批量利用 |
| WebSocket 安全 | WS 握手/消息注入/跨站劫持 |
| 移动端 API | 移动端 API 测试 |
| 假阳性识别与连通性诊断 | 假阳性 12 项 + 诊断协议 |
| 无限 IPv6 代理池 | 同上（跨参考） |
| 升级检查 | 版本→CVE→nuclei 阶梯 |

**脚本**：intel_recon.py / cloud_fourstep.sh / captcha_vote.py / marker_listener.py / gopher_builder.py / xff_test.py / ipv6_pool_setup.sh / ipv6_socks5.py / api_security_test.py / mobile_api_test.py / poc_adapter.py / race_condition.py / websocket_test.py / kev_epss_monitor.py
</details>

<details><summary>src-value-hunting（55 篇知识库）</summary>

打穿短表 / recon 方法论 / IDOR / 认证绕过 / 注入 / SSRF / XSS / 反序列化 / 文件上传 / 逻辑漏洞 / OAuth-JWT / WAF 绕过 / 竞态 / HTTP 走私 / WebSocket / 原型污染 / GraphQL / LLM 安全 / 子域接管 / CSV 注入 / EL 注入 / JNDI / 点击劫持 / CSP / CSRF / DOM / HPP / 信息泄露 / 供应链 / 类型混淆 / XSLT / 提示词注入 + **实战沉淀 6 篇**（WAF 指纹与限速预算 / 假阳性识别与连通性诊断 / SQL 注入现代化 / 认证接管与爆破纪律 / RCE 升链判据与加密定则 / JS 侦察与纪律红线）+ **IPv6 代理池**
</details>

<details><summary>15 个域专项技能目录</summary>

AD-attack-matrix / cloud-k8s-matrix / intranet-pivot / osint-recon-matrix / web-attack-matrix / code-audit-matrix / ai-agent-security / credential-reuse / mobile-binary-matrix / deser-exploit-matrix / pentest-methodology / report-evidence-standards / post-exploitation-clean / api-recon / scopesentry
</details>

---

## 日常运维

```bash
# Linux
cd /root/ycode && ./start   # 等价 ./start.sh
nohup ./start.sh > ycode-run.log 2>&1 &
tail -f /root/ycode/ycode-run.log
pkill -TERM -x artex

# Windows
install.bat        # 一键部署
start.bat          # 启动服务
```

---

## 许可证

[AGPL-3.0](LICENSE) — 沿用上游 [ARTEX](https://github.com/RuoJi6/ARTEX)。衍生作品须同样开源。本项目仅供个人学习参考使用，请勿用于任何生产环境或未授权测试。

---

## 致谢

- 上游项目：[ARTEX](https://github.com/RuoJi6/ARTEX) by [RuoJi6](https://github.com/RuoJi6)
- 浏览器驱动：[rod](https://github.com/go-rod/rod)
- 知识库参考：[HackTricks](https://book.hacktricks.xyz) / [OWASP](https://owasp.org)
