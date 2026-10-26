---
name: credential-reuse
description: 横向凭据复用一条龙：拿到任何一个凭据（口令/哈希/私钥/token）后，按「凭据 × 入口」矩阵在授权资产上系统性验证复用（SSH 用 ssh_check、Web 登录用 http_login_check、数据库/Redis 用客户端），命中即实证横向移动。涉及弱口令验证、凭据扩散、防锁定纪律时调用本 skill。
---

# Credential Reuse（凭据横向复用一条龙 · YCode）

**前提**：仅对已授权范围内的资产做凭据验证。操作约束（allow/deny）优先于本 skill 的一切建议。

核心心法：**拿到一个凭据 ≠ 拿到一台机器；在全部入口上验证它才是横向的开始。**
内网里口令复用率极高——一个凭据命中第二台主机，就是最实证、最省步数的横向移动（比新漏洞利用快且稳）。

## 标准流程（Orient → Verify → Spread）

### ① 凭据盘点（Orient）
把当前任务已有的全部凭据源列成清单，别漏：
- 本机 harvest：`~/.ssh/`、配置文件、`.bash_history`、进程环境、数据库连接串
- 注入/脱库所得：SQL 注入脱出的用户表（用户名+哈希+明文列）
- 泄露文件：备份包、`.env`、git 仓库、导出文件
- 已有情报：record_intelligence 里 status=verified 的凭据
- 每条凭据记：{用户名, 口令/哈希/私钥, 来源, 置信度}

### ② 复用矩阵（Verify）——每条凭据 × 每类入口
| 入口类型 | 验证工具 | 说明 |
|---|---|---|
| SSH | `ssh_check`（≤10 组合/次） | 用户名按目标主机惯用名展开（ubuntu/root/admin/主机名） |
| Web 登录/控制台 | `http_login_check`（pairs 模式） | 管理后台、OA、数据库管理页；显式 success_contains 更稳 |
| SMB/Windows | `smb_check`（≤5 组合/次） | 445/TCP；顺带探共享（SYSVOL/NETLOGON 可读=域成员）；状态码 oracle 可枚举账号状态 |
| Kerberos | `asrep_roast` | 88/TCP KDC；未启用预认证账号的哈希离线破解出明文口令 → 回矩阵 |
| 数据库 | mysql/psql 客户端 | SQL 注入脱出的哈希先尝试本地比对常见弱口令 |
| Redis | redis-cli（未授权/requirepass） | 命中后 CONFIG SET 写文件/写计划任务即高危实证 |

- **口令变形优先试**：命中过的口令 P，对其它用户先试 {P, P+123, 用户名=P, 用户名+P}——内网常见「一套口令走天下」。
- **结果对称记录**：成功与失败都 record_fact；成功另 record_intelligence（status=verified）+ insert_assets 的 auth 字段。

### ③ 扩散（Spread）
每次命中产生的新立足点 → 回到 intranet-pivot ①（本机 harvest 拿新凭据）→ 新凭据回到本 skill ②。
凭据矩阵随资产增长滚动重验：新增 service 资产后，把已有 verified 凭据对它过一遍（成本低、命中即赚）。

## 防锁定纪律（红线）
- 单次调用 ≤10 组合；同一账号失败 ≥3 次立即停、后续不再试该账号
- http_login_check 出现锁定关键词/429 会自动中止——尊重它，等冷却或换入口，不要换工具硬闯
- 温和节奏：串行 + 间隔；避开业务高峰；绝不做过载爆破

## 证据标准
「复用成功」的结论必须带可复核证据：登录后的会话标识（cookie/输出片段）、执行的一条无害命令回显、或数据库的一条查询结果。仅凭「没报错」不算命中。

深入细节（判定标准、反例、域环境）见 `reference.md`。
