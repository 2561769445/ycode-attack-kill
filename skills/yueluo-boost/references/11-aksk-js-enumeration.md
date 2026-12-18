# AK/SK/密钥全模式枚举与验证（JS/前端/配置）

> JS bundle、.map 源码、内联配置、window 状态、i18n、/config 端点里常见的所有密钥格式。每个命中都要做【最小验证】证明有效才报 finding（只验证、不消费、不破坏）。

## 0. 万能字段名 grep（先扫"字段名=值"形态，再对值做格式归类）
```bash
grep -rEhoi "(access[_-]?key(id)?|secret[_-]?key|secret|app[_-]?key|app[_-]?secret|api[_-]?key|client[_-]?secret|client[_-]?id|token|bearer|credential|pass(word)?|private[_-]?key|sk|ak)\s*[\"':=]+\s*[\"']?[A-Za-z0-9_\-+/=.]{8,}" --include='*.js' . | sort -u | head -40
# 常见藏匿点
for f in $(find . -name '*.map' -o -name 'config*.json' -o -name 'env*' -o -name '*.env.js'); do echo "== $f"; done
```

## 1. 云厂商 AK/SK（格式 + 最小验证）
| 厂商 | 正则/特征 | 最小验证命令 |
|---|---|---|
| AWS | `AKIA[0-9A-Z]{16}` / 临时 `ASIA[0-9A-Z]{16}` + secret 40位 | `aws sts get-caller-identity`（配 env 后）；无 CLI 记录格式报"疑似" |
| AWS session | `ASIA...` + 同文件出现 `aws_session_token` | 同上 |
| 阿里云 | `LTAI[0-9A-Za-z]{12,20}` | `aliyun sts GetCallerIdentity --profile tmp`；或 SDK 最小调用 |
| 腾讯云 | `AKID[0-9A-Za-z]{13,40}` | tccli `cam GetUserAppId` |
| 华为云 | 20位字母数字 AK（无固定前缀）+ SK，同文件常见 `huaweicloud` 字样 | 华为云 SDK list regions |
| GCP API key | `AIza[0-9A-Za-z_\-]{35}` | `curl "https://maps.googleapis.com/maps/api/geocode/json?address=x&key=<KEY>"` |
| GCP 服务账号 | `"private_key": "-----BEGIN PRIVATE KEY` + `"client_email"` | 用 JWT 换 OAuth token（最小调用） |
| Azure | 88位 base64 存储密钥 / `AccountKey=` | `az storage account list` 配合 |
| Azure AD | client secret 32+ | OAuth client_credentials 流验证 |

## 2. SaaS/工具 Token（格式 + 验证）
| 服务 | 正则 | 验证 |
|---|---|---|
| GitHub | `gh[pousr]_[A-Za-z0-9]{36,}` | `curl -H "Authorization: token <T>" https://api.github.com/user` |
| GitLab | `glpat-[0-9A-Za-z_\-]{20,}` | `curl -H "PRIVATE-TOKEN: <T>" https://gitlab.com/api/v4/user` |
| OpenAI | `sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}` / `sk-proj-` | `curl https://api.openai.com/v1/models -H "Authorization: Bearer <T>"` |
| Anthropic | `sk-ant-[A-Za-z0-9_\-]{20,}` | curl api.anthropic.com/v1/messages 最小调用 |
| DeepSeek/Kimi/中转 | `sk-[0-9A-Za-z]{20,}`（Generic sk-） | curl 各自 /models 或最小补全 |
| Stripe | `sk_live_[0-9A-Za-z]{24,}` / `rk_live_` | `curl -u <T>: https://api.stripe.com/v1/charges?limit=1` |
| Twilio | `SK[0-9a-f]{32}` + AccountSID `AC[0-9a-f]{32}` | api.twilio.com 最小调用 |
| SendGrid | `SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}` | `curl -H "Authorization: Bearer <T>" https://api.sendgrid.com/v3/scopes` |
| Mailgun | `key-[0-9a-zA-Z]{32}` | `curl -u api:<T> https://api.mailgun.net/v3/domains` |
| Telegram Bot | `[0-9]{8,10}:AA[A-Za-z0-9_-]{33}` | `curl https://api.telegram.org/bot<T>/getMe` |
| Discord Bot | `[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}` | bot token 登录网关验证 |
| Slack | `xox[baprs]-[A-Za-z0-9-]{10,}` | `curl -d token=<T> https://slack.com/api/auth.test` |
| 钉钉 | `dingoa[a-z0-9]{32}` | 开放平台 API |
| 飞书 | `cli_[a-z0-9]+` + app secret | tenant_access_token 换取 |
| JWT | `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` | base64 解 payload 看 sub/exp/角色（弱密钥可伪造） |

## 3. 连接串/服务端点（命中即深入）
```
mongodb(+srv)://user:pass@host    postgres://user:pass@host    mysql://user:pass@host
redis://:pass@host                 amqp://user:pass@host        jdbc:mysql|postgresql|oracle
Server=...;Database=...;Uid=...;Pwd=...   (MSSQL)
"host": "...", "port": 5432, "password": "..."    (JSON 配置块)
```
- 验证：仅连接测试 + `select version()`/`db.runCommand({listDatabases:1})` 级别只读（授权允许时）
- redis:// → 接 SSRF gopher 链（见 ssrf 参考）

## 4. 私钥/证书
```
-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----
```
- SSH 私钥 → 提取公钥指纹 → 对目标 SSH 只读试登（授权允许时）
- TLS PFX/P12 → 解析 CN/SAN 判断归属

## 5. JS 特有藏匿点（除 *.js 外）
- `*.js.map`（source map 还原出原始 src/config 目录）
- `window.__INITIAL_STATE__` / `__NEXT_DATA__` / `__NUXT__` 内嵌 JSON
- `/config.json` `/env.js` `/settings.js` `/api/config` 等配置端点
- i18n 资源文件、service worker（sw.js 预缓存清单）
- 压缩后字符串拼接形态：`const K='ab'+'cd'...` → 用 JS 引擎跑一遍再匹配

## 6. 上报纪律
- 每个命中：格式归类 + 所属服务 + 最小验证结果 + 影响（该 key 能读/写/管什么）
- 有效 key = critical finding（硬编码凭证）；无效/过期 = low 信息泄露
- 验证调用只做只读最小动作（getMe/list/user/models），不消费额度不发消息不建资源
- key 在 finding 中脱敏展示（前6后4）
