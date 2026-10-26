<div align="center">

# 月落 · YUELuo（ARTEX 月落二开版）

**AI 自主渗透测试平台 — 打点绕防 / 内网纵深 / Windows 域攻击 / 报告自动化增强版**

本项目是 [ARTEX](https://github.com/RuoJi6/ARTEX) 0.3.23 的**月落二开版**（Fork 二次开发）：
在上游多 agent 自主渗透框架之上，新增打点绕防、内网纵深一条龙、Windows 域攻击与
报告自动化四大能力，并完成品牌重塑（月落 YUELuo）与两层认证安全加固。
Go 后端 + Next.js 前端，编译为**单文件二进制**（前端内嵌），一条命令完成部署。

</div>

---

## 这是什么

月落是一个让 LLM 自主执行渗透测试的控制台：你下达目标与授权范围，planner 拆解意图、
多个 worker 并行执行、双图（全局资产图 + 任务探索图）沉淀进展，漏洞自动上报并形成证据链，
最终一键导出渗透测试报告。

**内置 18 个渗透原子工具**（纯 Go 实现，无外部二进制依赖）+ **17 个技能库**（纯方法论，
不含任何 IP / 域名 / 凭证），配合任意 OpenAI 协议的大模型（GLM / DeepSeek / 自建网关均可）即可开跑。

> ⚠️ **免责声明**：仅供已授权的安全测试与教学研究使用。请遵守当地法律法规，
> 未经授权对他人系统测试属违法行为。延续上游 AGPL-3.0 许可证与使用限制。

---

## 快速开始（Linux 一键安装）

```bash
unzip YUELuo-*-linux-amd64.zip -d yueluo && cd yueluo
sudo bash setup.sh
```

可选参数：

```bash
sudo bash setup.sh --port 9000                              # 指定平台端口（默认 8787）
sudo bash setup.sh --gate-user admin --gate-pass 'S3cret!'  # 自定义外层门禁凭据
sudo bash setup.sh --no-gate                                # 不开启外层门禁
```

脚本自动完成：安装 Docker（缺才装）→ 启动 PostgreSQL 16 容器（仅监听 127.0.0.1）
→ 部署到 `/root/ycode/` → 启动服务 → **自动开启两层认证** → 健康检查通过后
打印访问地址与凭据（门禁随机密码只显示这一次，请抄走）。

装完即得**两层认证**：

| 层 | 说明 |
|---|---|
| 外层 Basic 门禁 | 安装时自动开启，访问平台先弹浏览器原生账号密码框 |
| 内层 admin 登录 | 无默认密码，首次打开网页设置，用户名固定 `YUELuo` |

最后一步：**设置 → LLM**，填入 OpenAI 协议的 base_url / api_key / 模型名
（GLM 示例：`https://open.bigmodel.cn/api/coding/paas/v4`）。

日常运维：

```bash
cd /root/ycode && ./start.sh              # 进程被杀后重新拉起（前台）
nohup ./start.sh > ycode-run.log 2>&1 &   # 后台常驻
tail -f /root/ycode/ycode-run.log         # 日志
pkill -TERM -x artex                      # 停止
```

数据库为 Docker 容器 `ycode-pg`（`--restart unless-stopped`，开机自启）；数据在
`/root/ycode/config.json` 与 `/root/ycode/data/`。

---

## 月落二开增强了什么

相对上游 ARTEX 0.3.23，共四轮增强：**打点绕防、内网纵深一条龙、Windows 域攻击、
报告与证据链自动化**，外加 17 个技能库与全套平台安全加固。

### ① 打点与 WAF 绕防

- **`waf_probe`** — WAF 指纹识别（Cloudflare / 阿里云盾 / 安全狗 / 宝塔 / ModSecurity /
  加速乐等 30+ 特征）+ payload 自动变形引擎（URL 编码 / 双编码 / 大小写混淆 / 注释插入 /
  空白替换 / HPP 参数污染 / XFF 与 X-Original-URL 头欺骗 / 搜索引擎 UA 等 ≤40 个变体）
  + 「放行基线 vs 拦截基线 vs 变体」三基线差分判定哪些变体穿透——命中即给出可用的绕过手法。
- **`http_login_check`** — Web 登录凭据验证器：自动识别登录表单（解析 `<form>` 字段），
  成败自动判定（跳转 / 状态码 / 长度 / 失败关键词差分，支持显式 success 特征），
  每 组合一次尝试、防锁定自动中止。
- **`ssrf_probe`** — SSRF 差分探测：回环 / 内网 / 云元数据 16 目标注入，
  以响应差分证明服务端发起了请求；元数据命中直接定性高危。

### ② 内网纵深一条龙（从立足点到域内）

- **主机 / 网段面**：`expand_cidr`（CIDR / IP 范围展开）→ `tcp_probe`（并发存活 + 端口 +
  banner，top100/web/db/win/nix 预设）→ `nbns_probe`（UDP 137 单包拿 Windows 主机名 +
  **当前登录用户名**，无需凭据）。
- **Web 攻击面**：`dir_probe`（~150 条敏感路径摸底，404 过滤 / 401·403 标注）、
  `subdomain_probe`（200 字典子域枚举 + 泛解析去噪）。
- **凭据复用矩阵**（拿到一个凭据 → 全入口系统性验证复用）：
  `ssh_check`（SSH，防锁定兜底）、`http_login_check`（Web）、
  `smb_check`（SMB2 + NTLMv2 纯 Go 手写：协商 / 匿名 / 凭据验证 / 共享枚举，
  状态码 oracle 枚举账号状态：不存在 / 口令错 / 禁用 / 锁定）、
  `db_check`（Redis 未授权检测 + MySQL / PostgreSQL 凭据验证，支持 SCRAM）。
- **Windows 域纵深**：
  `asrep_roast`（手写 Kerberos DER 编解码：无预认证账号探测、hashcat 可用哈希行提取、
  用户名枚举 oracle）；`ldap_enum`（域凭据一键拉取用户 / 组 / 机器全图，
  DONT_REQ_PREAUTH 账号自动标记喂给 asrep_roast，密码永不过期 = 高价值服务账号提示）。
- **作战条令（code-owned，升级即生效、不可被提示词编辑删掉）**：
  内网纵深条令（先本机后远程、凭据复用优先于新利用、串行纵深链、隧道用完即撤、
  不破坏不留后门）+ 严审深挖条令（判死路必须手段穷尽、否定结论必须附已试手段清单、
  收尾强制三段式汇报——防止 AI 偷懒）。

### ③ 报告与证据链

- **一键渗透测试报告**：发现页「生成报告」按钮，把当前筛选的漏洞渲染成
  月落主题 HTML（执行摘要 / 风险统计 / 漏洞详情含复现步骤 / 资产清单，深色主题、打印友好）
  或 Markdown。
- 证据链自动化：漏洞可绑定流量证据（请求 / 响应报文存档），报告导出自动附带；
  同一漏洞自动归并为漏洞文件夹，统一报告。

### ④ 技能库（17 个，纯方法论）

`pentest-methodology`（渗透总纲 22 篇）、`web-attack-matrix`（Web 深度攻击 41 篇）、
`deser-exploit-matrix`（Java/.NET/Python 反序列化全栈）、`ad-attack-matrix`（域攻击深化）、
`cloud-k8s-matrix`（云与 K8s）、`oa-cms-fingerprint`（国产 OA/CMS/中间件指纹与已知漏洞）、
`mobile-binary-matrix`（移动/胖客户端）、`osint-recon-matrix`（资产收集与情报）、
`code-audit-matrix`（代码审计）、`intranet-pivot`（内网纵深 SOP + 4 个标准库脚本）、
`credential-reuse`（凭据横向复用矩阵）、`report-evidence-standards`（报告与证据链标准）、
`post-exploitation-clean`（后渗透净化版）、`ai-agent-security`（AI/MCP 安全）、
`api-recon` 等。

> 技能只记录打法、判定标准与利用链顺序——**不包含任何真实 IP / 域名 / 凭证**，
> 全部地址均以 `<IP>`、`example.com` 占位。

### ⑤ 平台安全加固

- **两层认证**：外层 Basic 门禁（安装即开，凭据按来源 IP 限流，封禁期内不做 bcrypt
  计算，在线爆破失去意义）+ 内层 admin JWT 登录。
- CORS 收紧（拒绝任意 Origin 反射）、HTML no-cache / 静态资源 immutable、
  登录失败滑动窗口限流。
- 资产闸门：政府 / 教育域名默认拦截插入，任务级 allow/deny 操作约束优先于一切 agent 行为。

---

## 与上游的主要差异速览

| 维度 | ARTEX 0.3.23 | 月落 |
|---|---|---|
| 渗透原子工具 | Web 为主 | 18 个：+ 打点绕防（waf_probe）+ 内网纵深 8 件套 + 域攻击 2 件套 |
| 技能库 | 3 个 | 17 个（纯方法论，无 IP / 凭证） |
| 报告 | 基础导出 | 一键渗透测试报告（月落主题 HTML / Markdown，含复现步骤） |
| 认证 | 单层登录 | 两层：Basic 门禁（安装即开）+ admin 登录 |
| 部署 | docker compose / 编译 | 单二进制 + `setup.sh` 一键安装（自动两层认证） |
| AI 纪律 | 常规提示词 | code-owned 严审深挖条令（防偷懒，不可编辑删除） |
| 品牌 | ARTEX | 月落 YUELuo |

---

## 从源码构建

```bash
# 1) 前端静态导出（产物内嵌进二进制）
cd web && npm install && NEXT_EXPORT=1 npx next build
cd .. && rm -rf server/webui/dist && cp -r web/out server/webui/dist

# 2) 后端（需要 Go 1.24+）
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags embedui -o artex-linux-amd64 ./cmd/artex
./start.sh
```

## 目录导览

```
agent/      18 个渗透原子工具 + 多 agent 编排 + 作战条令（code-owned）
server/     HTTP API / 双层认证 / 限流 / 报告导出
db/         PostgreSQL 数据层（双图资产库 / findings / 流量证据）
report/     渗透测试报告渲染（Markdown / 月落主题 HTML）
skills/     17 个技能（纯方法论，无任何 IP / 凭证）
web/        Next.js 前端源码
```

## 架构一图

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 资产 · 覆盖图 · 流量 · 发现 · 报告"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/* · 两层认证 · SSE"]
    ENG["engine 调度循环"]
  end
  subgraph AG["agent（planner 规划 / worker 执行 ×N）"]
    TOOLS["18 个渗透原子工具 + 技能库 17 个"]
  end
  DB[("PostgreSQL 双图：资产图 + 探索图")]
  UI -->|HTTP| API --> ENG
  ENG --> AG
  AG --> DB
```

---

## 许可与免责声明

本项目沿用上游 **AGPL-3.0** 授权（完整条款见 [LICENSE](LICENSE)）。衍生作品必须同样开源；
若通过网络提供服务，必须向用户公开完整源码。

**本项目仅供个人学习、代码研究与本地隔离环境的技术验证，严禁对任何未授权系统发起
扫描、探测、利用或攻击。** 使用者须自行遵守所在国家/地区全部法律法规；因使用本工具
产生的一切法律责任与后果由使用者自行承担。下载、安装或使用本项目，即表示已阅读、
理解并同意上述条款。

---

<div align="center">

*月落 · 月出而作，月落而息。*

</div>
