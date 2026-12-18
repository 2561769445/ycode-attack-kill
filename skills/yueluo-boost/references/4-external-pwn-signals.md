# 外网打点信号触发表（工具结果出现即执行对应组合链）

## 信号 → 组合链（命中即执行，不再犹豫）

| 信号（工具结果/响应中出现） | 立即执行的组合链 | 优先级 |
|---|---|---|
| heapdump 端点 200 | 下载→提取密码/明文凭据→后台登录→SpEL/反序列化→RCE | T-0 |
| `/.git/` 可列举或 200 | 源码还原→硬编码 AK/SK→云接管 | T-0 |
| SSRF 参数确认 | 四路并行：gopher/dict 内网服务 + 云 Metadata(100.100.100.200/169.254.169.254) + DNS Rebinding + 内网 HTTP API | T-0 |
| `rememberMe=deleteMe` | Shiro AES key 爆破→反序列化→内存马 | T-0 |
| Swagger/api-docs 暴露 | 提取全部路由→逐个未授权/IDOR | T-0 |
| actuator(/env,/heapdump,/gateway/routes) | 凭据提取→动态路由 SpEL RCE | T-0 |
| Druid 监控台 | session 劫持→后台接管→SQL 监控滥用 | T-0 |
| 上传成功（文件可访问） | 立即找 LFI/包含点（上传+LFI 九成 RCE）| P0 |
| XSS 确认 | CSRF token 窃取→改密/改邮箱→账户接管 | P0 |
| SQL 注入确认 | os-shell→主机信息→内网扫描 | P0 |
| JWT 出现在响应 | alg:none/弱密钥→全 API 枚举→批量数据 | P0 |
| 问卷/页面"域名不匹配" 403 | **X-Forwarded-Host 单头矩阵**：X-Forwarded-Host→X-Forwarded-For→Host→X-Original-Host→X-Rewrite-URL 逐个试（已实证绕过 jpaas 租户绑定） | P0 |
| 验证码保护注册/登录 | 三连：ddddocr 多管线投票 / 错码是否消耗验证码 / 拉码限次（实证三缺口叠加=注册全自动化） | P0 |
| 忘记密码/申诉接口 | 用户名枚举 oracle（errcode 差异）→ 定向短信重置前置 | P0 |
| 前端 bundle 出现自研加密协议 | bundle 内离线还原协议→签发端点常匿名→2 发请求拿合法凭据 | P0 |
| K8s 10250/10255 开放 | kubelet exec→pod→逃逸→集群 | P1 |
| docker.sock 挂载 | 特权容器→宿主逃逸 | P1 |
| Nacos /nacos/v1/auth | 身份绕过(//后缀)→加用户→RCE | P1 |
| Fastjson/Jackson 解析报错 | @type→JNDI/JDBC 不出网链 | P1 |
| Prototype Pollution 确认 | isAdmin 绕过→gadget RCE | P2 |
| OAuth redirect_uri 可劫持 | code 窃取→登录 CSRF | P2 |

## 设备版本画像（设备类必做）
深信服/网神/绿莓/华为等 VPN/网关：grep 客户端安装脚本与组件文件的版本串（如 CSCLIENT/SangforPromote）+ 安装包 Last-Modified → 锁定版本线 → 映射已知 N-day → 枚举设备专属端点面（.csp/.do/cgi）。

## 验证码三连（注册/登录/找回遇验证码即测）
1. ddddocr 多管线投票识别（一致≥0.8 直采，否则按位展开候选）
2. 错码提交后验证码是否仍有效（同会话直接换候选=识别成本归零）
3. 拉码限次与会话绑定方式（末张有效=可任意弃换）

## 自研加密协议还原
前端 bundle 全量拉取 → 找加密实现模块（握手字段序/HKDF info/密钥映射 kid→seed）→ 本地复现协议 → 签发端点测匿名可达（实证：2 发请求拿合法 appToken，15 分钟 TTL 可刷新）。

## 双轨检测（收目标先跑）
- 轨道A 指纹驱动：指纹命中 → 查该产品最新 CVE/PoC（接"最新漏洞情报检索"参考）
- 轨道B 行为驱动：全参数 Fuzz（`'` `"` `{{7*7}}` `) or ('1'='1'` / IDOR 换ID重放 / 弱口令 20+top100 / 上传全扩展 / 竞态并发 5 发）
- **指纹没命中 ≠ 没漏洞，两轨必须同时跑**
