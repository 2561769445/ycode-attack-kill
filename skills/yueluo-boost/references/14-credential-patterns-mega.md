# 全量凭证/密钥识别库（JS/配置/日志/内存 全场景）

> 对齐 gitleaks/TruffleHog 检测级别并补齐国内云与 SaaS。每个命中：先格式归类 → 最小只读验证 → 有效报 critical（脱敏前6后4）。所有正则在 JS 文本/JSON/日志上通用。

## 0. 通用字段名钩子（第一层：扫"字段名"再归类"值"）
```
(?i)(access[_-]?key(id)?|secret[_-]?(key|access|token)?|app[_-]?(key|secret|id)|api[_-]?(key|id|secret)|client[_-]?(id|secret)|consumer[_-]?(key|secret)|private[_-]?key|auth[_-]?token|session[_-]?token|refresh[_-]?token|bearer|credential|passw(or)?d|pwd|token)
后接 [:=>] + 8位以上无空白值的
```

## 1. 全球云厂商
| 厂商 | 正则 | 验证 |
|---|---|---|
| AWS AKIA | `\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b` | aws sts get-caller-identity |
| AWS secret | 同文件 40 位 `[A-Za-z0-9/+=]{40}` 与 AKIA 相邻 | 同上 |
| 阿里云 | `\b(LTAI)[0-9A-Za-z]{12,24}\b` | aliyun CLI GetCallerIdentity |
| 腾讯云 | `\b(AKID)[0-9A-Za-z]{13,40}\b` | tccli GetAppId |
| 华为云 | 20位AK+SK 对（同文件 huaweicloud 关键词） | SDK ListRegions |
| 京东云 | `\b(JDC_[0-9A-Z]{25,32})\b` | JD SDK |
| 火山引擎 | `\b(AKLT)[0-9A-Za-z]{16,36}\b` | 火山 SDK ListRegions |
| 百度 BCE | `\b(bce-)[A-Za-z0-9]{20,}\b`? 实际 API key `bce-` 前缀 | BCE SDK |
| GCP API key | `\bAIza[0-9A-Za-z_\-]{35}\b` | maps API 最小调用 |
| GCP OAuth client | `[0-9]{8,12}-[0-9a-z_]{32}\.apps\.googleusercontent\.com` + `GOCSPX-` secret | token 换取 |
| GCP SA JSON | `"type"\s*:\s*"service_account"` + BEGIN PRIVATE KEY | JWT→OAuth |
| Azure Storage | `AccountKey=[A-Za-z0-9+/=]{88}` | az storage list |
| Azure AD secret | 同文件 client_id(uuid)+secret | client_credentials |
| Oracle OCI | tenancy/uuid+fingerprint(`[0-9a-f]{2}(:[0-9a-f]{2}){15}`) | oci iam |
| DigitalOcean | `\b(dop_v1_)[0-9a-f]{64}\b` | DO API v2 |
| Linode | `\b(linode_api)[0-9a-f]{32,64}\b`? 实际 64 hex | API v4 |
| Vultr | 私有 36 位? API key 36 hex | API v2 |
| Hetzner | `\b(hcloud_)[0-9A-Za-z0-9]{60,64}\b` | hcloud CLI |
| Scaleway | SCW 系（secret 95+） | API |
| OVH | app key/secret/consumer 三元组 | API |
| IBM Cloud | IBM云 API key（`-` 分隔长串） | IAM token |
| MinIO/S3 兼容 | access+secret 对（同文件 minio 字样） | mc alias 验证 |

## 2. AI/大模型
| 厂商 | 正则/特征 | 验证 |
|---|---|---|
| OpenAI | `\bsk-(?:proj-)?[A-Za-z0-9_\-]{20}T3BlbkFJ[A-Za-z0-9_\-]{20}\b`（以及 sk-svcacct/sk-none） | /v1/models |
| Anthropic | `\bsk-ant-(?:api|admin)?[0-9a-z-]{20,}\b` | /v1/messages 最小 |
| DeepSeek/Kimi/中转 | `\bsk-[A-Za-z0-9]{20,48}\b`（通用 sk-） | /models 或最小补全 |
| 智谱 | `[a-f0-9]{24}\.[A-Za-z0-9]{16}`（id.secret 点分） | 最小补全 |
| Moonshot | `\bsk-[A-Za-z0-9]{48}\b` | /models |
| MiniMax | JWT 形 eyJ + 同文件 GroupId | /v1/text/chatcompletion |
| 阶跃/百川/讯飞 | spark APIKey+APISecret 对（同文件 spark 字样） | HTTP 鉴权头 |
| HuggingFace | `\b(hf_)[A-Za-z0-9]{34}\b` | whoami-v2 |
| Cohere | 40位（CO-key 前缀?） | embed 最小 |
| Groq | `\bgsk_[A-Za-z0-9]{20,}\b` | /models |
| Perplexity | `pplx-` 48位 | /models |
| Replicate | `\br8_[A-Za-z0-9]{36,37}\b` | /v1/account |
| Stability | `sk-[A-Za-z0-9]{50}` | balance |

## 3. 代码托管/CI/CD
| 服务 | 正则 | 验证 |
|---|---|---|
| GitHub PAT/OAuth/App/refresh | `\bgh[pousr]_[A-Za-z0-9]{36,255}\b` + `ghr_` | /user |
| GitHub App PEM | BEGIN RSA PRIVATE KEY + 同文件 github app id | — |
| GitLab PAT | `\bglpat-[0-9A-Za-z_\-]{20,27}\b` | /api/v4/user |
| Bitbucket | `\bBBDC-[A-Za-z0-9\-_]{32}\b`（OAuth consumer）/ Atlassian PAT | /user |
| Atlassian(Jira/Confluence) | `\bATATT[A-Za-z0-9_\-]{100,}\b`（API token） | myself API |
| NPM | `\b(npm_)[A-Za-z0-9]{36}\b` | /whoami |
| PyPI | `\bpypi-[A-Za-z0-9_\-]{60,}\b` | upload 试探（dry） |
| HuggingFace | `\bhf_[A-Za-z0-9]{34,40}\b` | whoami |
| Docker Hub PAT | `\b(dckr_pat_)[A-Za-z0-9_\-]{36}\b` | /v2/user |
| JFrog | `(?:\s)?(?:jf_rt|jfrt)[A-Za-z0-9_\-]{100,}`? ref token | API |
| CircleCI | `\b(CCIP0?|circ_[A-Za-z0-9]{40,})\b`? 老式 41 hex | /me |
| Travis | `t\.jpg`? — Travis token 26位? | API |
| Azure DevOps PAT | 52位 base64 无分隔（同文件 dev.azure） | /_apis |
| Vercel | `\bvercel_[0-9A-Za-z]{24}\b`（旧 64/72） | /v2/user |
| Netlify | `\b(nfp_)[A-Za-z0-9]{46,51}\b` | /api/v1/user |
| Heroku | legacy uuid? OAuth | — |
| Supabase | service_role JWT（payload 含 "ref":"<project>"） | 挂到 /rest/v1/ |
| PlanetScale | `\bpscale_(?:deploy|access)_\w{45,50}\b`? pscale oauth | API |
| Databricks | `\b(dapi)[0-9a-fA-Z]{32}\b` | /api/2.0/clusters/list |
| Cloudflare API | 40位 hex（同文件 cloudflare） | /client/v4/user |
| Cloudflare Origin CA | `\bv1\.0-[a-f0-9]{24}\b` | — |

## 4. 通信/通知
| 服务 | 正则 | 验证 |
|---|---|---|
| Slack bot/user | `\bxox[baprs]-[0-9A-Za-z\-]{10,}\b` | auth.test |
| Slack Webhook | `hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+` | 发一条（验证即止）|
| Discord Bot | `[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}` | /users/@me |
| Discord Webhook | `discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+` | 发一条 |
| Telegram Bot | `\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b` | getMe |
| Twilio API Key | `SK[0-9a-fA-F]{32}` + AC SID | 最小调用 |
| SendGrid | `SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}` | /scopes |
| Mailgun | `key-[0-9a-zA-Z]{32}` | /domains |
| Postmark | 32 hex（同文件 postmark） | 发送试探 |
| SparkPost | `\b(RE)[A-Za-z0-9_\-]{32}\b`? SPARKPOST | /senders |
| Mailchimp | `[a-f0-9]{32}-us\d{1,2}` | /3.0/ping |
| 飞书 Webhook | `open\.feishu\.cn/open-apis/bot/v2/hook/[0-9a-f-]{32}` | 发一条 |
| 钉钉 Webhook | `oapi\.dingtalk\.com/robot/send\?access_token=[0-9a-f]{64}` | 发一条 |
| 企业微信 Webhook | `qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[0-9a-f-]{36}` | 发一条 |

## 5. 支付/电商
| 服务 | 正则 | 验证 |
|---|---|---|
| Stripe secret | `\b(sk|rk)_live_[0-9A-Za-z]{20,50}\b` | /v1/charges limit=1 |
| Stripe publishable | `\b(pk_live_|pk_test_)[0-9A-Za-z]{20,}\b`（pk_live 有效=信息泄露） | — |
| Square | `\b(EAAA)[A-Za-z0-9_\-]{60,}\b` | /v2/merchants |
| PayPal | `\b(A21A)[A-Za-z0-9_\-]{50,}\b`（OAuth） | — |
| Braintree | `access_token\$[\$a-zA-Z0-9]{26,45}$` | — |
| Shopify | `\b(shpat_[a-fA-F0-9]{32})\b`（access token）/ shpss_/shpca_ | /admin/api/user |
| 微信小程序/公众号 | `wx[0-9a-f]{16}`（AppID）+ 同文件 32位 secret | get_stable_access_token |
| 支付宝 | 16位数字 appId + private_key PKCS8 | 网关签名验证 |

## 6. 监控/日志/可观测
Datadog `\b[0-9a-f]{32}\b`（同文件 datadog）｜New Relic `\bNRAK-[A-Za-z0-9]{27}\b`｜Sentry `sntrys_[A-Za-z0-9_\-]+`｜Grafana SA `\bglsa_[A-Za-z0-9_\-]{43}\b`｜LaunchDarkly `\bsdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b`｜Algolia admin 32hex（同文件 algolia）｜Elastic cloud

## 7. 地图/CDN/存储 SaaS
Mapbox `pk\.eyJ1IjoibWFwYm94`｜高德 32hex（同文件 amap）｜百度地图 AK｜Cloudinary cloud_name+api_secret 对｜Fastly｜Imagekit `private_`｜Sentry DSN `https://<hex>@sentry.io/<id>`｜Backblaze `\b(?:[A-Za-z0-9_\-]{12})[0-9A-Za-z_\-]{20}\b`? application key id+key 对｜Contentful `CFPAT-`

## 8. 认证/会话通用
JWT 三段｜PKCS8/RSA/OPENSSH 私钥｜PGP PRIVATE KEY｜bcrypt `$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`｜密码哈希 hashcat 形式｜SESSION secrets（Django SECRET_KEY 50位、Rails secret_key_base、Laravel APP_KEY base64:44位）

## 9. 连接串
mongodb(+srv)://｜postgres://｜mysql://｜redis(s)://｜amqp://｜mssql Server=;Uid=;Pwd=｜jdbc:｜ Snowflake account=｜ClickHouse

## 10. 万能兜底（低置信度，标记人工复核）
- 同文件出现两个以上不同厂商关键词 + 32位以上随机值
- `(?i)(secret|key|token|pwd|credential)\s*[:=]\s*['"][A-Za-z0-9+/=_\-]{20,}['"]` 且高熵（Shannon>4.5）
- .env 键值块（>=5 个大写键=值）
