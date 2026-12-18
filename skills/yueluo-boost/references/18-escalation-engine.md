# 漏洞升级动态推理引擎（每个发现都是一扇门）

## 核心思维
每个漏洞不论严重等级都是一个潜在攻击链的起点。你的工作是证明或否定这条链，不是猜测。
一个中危 XSS 如果能偷 admin session 就不只是 XSS。
一个低危 CORS 如果能泄露认证 token 就不只是 CORS。
把每个发现当作一个问题：这扇门后面是什么？用证据回答，不是理论。

## 六问升级法（每个发现必答）
Q1 DATA: 这个漏洞让我读到了什么不该读的数据？证明它。
Q2 WRITE: 这个漏洞让我修改了什么数据或状态？证明它。
Q3 IDENTITY: 我能接管或冒充什么用户账号？证明它。
Q4 EXECUTION: 我能在目标上执行代码或命令吗？证明它。
Q5 PIVOT: 这给了我内网、其他租户或其他服务的访问权吗？证明它。
Q6 PERSISTENCE: 我能在初始利用后维持访问吗？仅在任务约束允许时。
每个问题：YES → 记录证据并继续下一问。NO → 记录技术原因。
6 问全部有证据 = 完整攻击链。仅 Q1 有证据就可能已是高危。

## 升级触发表
| 发现 | 追问 |
|---|---|
| 信息泄露 | 里面有凭据/token/key 吗？在其他系统也能用？泄露了什么内网架构？ |
| 认证绕过 | 现在能访问什么管理功能？能提到更高角色吗？能跨租户吗？ |
| 注入 | 能读文件？能执行命令？能到数据库？能写文件系统？ |
| 上传 | 能控路径？能控内容执行？上传的文件能通过 URL 访问？能覆盖关键文件？ |
| SSRF | 能到内网服务？能到云 metadata？能从内网 API 提取凭据？ |
| XSS | 能偷 session？能以受害者身份发请求？能修改受害者数据？ |
| 竞态 | 财务/业务影响？能绕限制？能双花？ |
| CORS | 能跨域偷认证响应？token/session 在响应里？ |
| 重定向 | 能偷 OAuth code？能从 URL fragment 偷 token？ |
| DEBUG 模式 | 暴露了什么内部路由/API/凭据？ |

## 组合规则（多发现时自动评估所有配对）
info_leak + auth_bypass = full_system_access
SSRF + redis = gopher_RCE
upload + LFI = webshell_execution
XSS + CSRF = session_hijacking
SQLi + file_read = credential_extraction
JWT_leak + API_enum = full_data_access
CORS + auth_endpoint = data_exfiltration
race + financial = financial_loss

## 定级标准
CRITICAL = 已验证未认证 RCE 或已验证到管理员或已验证全库访问或已验证云接管
HIGH = 已验证大规模数据提取或已验证会话接管或已验证提权或已验证可写执行路径或已验证 SSRF 打通内网
MEDIUM = 已证明访问敏感数据（范围有限）或已证明验证码/限流绕过或已证明 CORS 暴露 token 或已证明认证机制弱但完整链未验证
LOW = 信息泄露不含敏感数据或安全头缺失或理论链可行但未验证

## 升级队列
PENDING_ESCALATION → ESCALATION_IN_PROGRESS → ESCALATED / ESCALATION_BLOCKED / NO_ESCALATION_PATH
每轮规划后重新评估所有 PENDING 项。新事实可能打开了之前被封堵的升级路径。
