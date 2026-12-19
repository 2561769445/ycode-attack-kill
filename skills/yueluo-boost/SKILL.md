---
name: yueluo-boost
description: 触发场景——①疑似高危漏洞的自主深化利用（不等人工确认，授权范围内能打多深打多深）；②通用框架/组件/设备版本的最新漏洞情报检索（NVD/GitHub PoC/exploit-db/Vulners/中转聚合全平台）；③云存储/对象存储（OBS/S3/COS/GCS/Azure/R2/B2/MinIO 等 20+）自动攻击全景；④国内云生态公网暴露面速查（Nacos/XXL-JOB/Redis/ES/K8s/设备网关 N-day）；⑤国内 Web N-day 实战载荷（jPaas/泛微/致远/若依/深信服/phpyn/Django/Roller/appToken）；⑥多引擎测绘语法（FOFA/Hunter/Quake/ZoomEye）；⑦SRC 价值优先挖掘全流程；⑧SPA/JS 深挖工具链；⑨外网打点信号→组合链触发表；⑩WAF 对抗/封禁限速/假阳性甄别/SQL注入现代面/认证接管/口令爆破/RCE升链/加密伪造/内网EDR对抗（157 目标实战沉淀）。命中以上任一场景必须读本技能对应参考。
---

# 月落·深蓝增强包 v2（融合 ycode 实战体系，全面扩容版）

**前提**：仅授权范围内操作；任务约束（allow/deny）优先于本技能一切内容。破坏性操作（删数据/改密码/改配置/植入持久化后门）默认禁止，除非任务约束明确允许。

## 参考索引（按场景必读）

- [疑似高危自主深化](references/1-deep-exploit-autonomous.md) —— 疑似高危不等人工：对抗验证通过即确认，然后按 L3代码执行→L4权限→L5横向→L6数据 阶梯自主深化，能打多深打多深，全程写回事实与证据
- [最新漏洞情报检索](references/2-live-intel-recon.md) —— 识别出通用框架/组件/设备版本画像后必做一次：NVD API 2.0 / GitHub PoC 搜索 / exploit-db / Vulners / trickest / CNVD·Seebug 全平台命令模板，命中最新 PoC 直接取用
- [云存储自动攻击](references/3-cloud-storage-autoattack.md) —— 识别到对象存储端点直接执行：匿名列举→写marker→读→删→复核→ACL/Policy→桶内凭据搜索→子域接管关联，全程 marker 命名+清场
- [云存储全景 20+](references/5-cloud-storage-mega.md) —— 全部云厂+自建端点模式表、API 变体矩阵（列举/写/删/策略/版本/分片）、桶名爆破与区域穷举、子域接管判定、MinIO/自建 S3、内容甄别正则
- [国内云生态暴露面](references/6-cn-cloud-exposure.md) —— Redis/Mongo/ES/Memcached 未授权、Nacos 绕过、XXL-JOB、Jenkins/GitLab/Harbor/Grafana/Kibana/Alist/JumpServer/Kubelet/etcd/Docker API 一条命令检测表、国内设备网关 N-day 表
- [国内 Web N-day 载荷](references/7-cnweb-nday-payloads.md) —— jPaas XFH 绕过完整形状、泛微 SQL、致远 ajaxAction、若依默认+Druid、Nacos 绕过、Roller CB1、phpyn 全套、深信服画像、Django DEBUG、appToken 协议还原（全部实战已验证）
- [多引擎测绘语法](references/8-mapping-engines.md) —— FOFA/Hunter/Quake/ZoomEye 高频查询模板 + 资产收集组合拳（备案/证书/wayback）
- [SRC 价值优先流程](references/9-src-value-priority.md) —— 价值优先打击顺序、业务逻辑状态机六阶段、全类型矩阵、JS 钥匙三 grep、框架专项字典、差分面、限额撞墙处理
- [SPA/JS 深挖](references/10-js-deep-mining.md)
- [全量凭证识别库 120+](references/14-credential-patterns-mega.md) —— 全球云/AI/代码托管/CI/通信/支付/监控/地图 全类别密钥正则+验证命令 + 强弱标记分层判定
- [SPA/JS 深挖](references/10-js-deep-mining.md) —— 采集三来源、四组正则、框架专项字典、认证逻辑审计片段、source map 还原
- [外网打点信号触发表](references/4-external-pwn-signals.md)
- [AK/SK/密钥全格式枚举与验证](references/11-aksk-js-enumeration.md)
- [AK/SK 分厂商格式与验证表](references/13-aksk-patterns-detailed.md)
- [供应链侦察自动化](references/17-supply-chain-recon.md) —— GitHub org→人员→泄露扫描(trufflehog/gitleaks)→包管理依赖混淆→CI/CD 面→前端供应链
- [VPN/网关年度热洞 N-day](references/16-vpn-gateway-nday.md) —— FortiOS/Ivanti/Citrix/BIG-IP/Pulse/SonicWall 版本画像→载荷形状逐个套
- [AK/SK 分厂商格式与验证表](references/13-aksk-patterns-detailed.md) —— 分厂商密钥格式正则对照表（同 11 的表格版，按厂商逐个验证）
- [SSRF 深挖](references/12-ssrf-deep-mining.md)
- [SSRF 高级绕过弹药库](references/15-ssrf-bypass-advanced.md) —— 解析器差异表（Python/Go/Java/PHP/Node/curl 逐个绕法）、IP 全表示、DNS Rebinding、云 Metadata 深化（IMDSv2 gopher 构造）、内网服务武器化速查
- [SSRF 深挖](references/12-ssrf-deep-mining.md) —— 注入点参数字典、gopher 武器化（Redis/FastCGI/MySQL）、云 Metadata 凭据提取（AWS/阿里/腾讯/GCP/Azure）、IP 变换/DNS Rebinding/解析器差异绕过、盲打 OAST 归因
- [AK/SK/密钥全格式枚举与验证](references/11-aksk-js-enumeration.md) —— JS/前端/配置里的 AWS/阿里/腾讯/华为/GCP/Azure/GitHub/OpenAI/Stripe/TG/钉钉/飞书 等 15+ 类密钥正则、藏匿点、最小验证命令
- [外网打点信号触发表](references/4-external-pwn-signals.md) —— 工具结果出现 heapdump/.git/Shiro/Swagger/actuator/域名绑定403/上传成功 等信号 → 立即执行对应组合链（含 XFH 单头矩阵/验证码三连/bundle 协议还原/设备版本画像/双轨检测）
- [API安全测试](references/18-api-security-testing.md)
- [竞态武器化](references/19-race-condition-weapon.md)
- [WebSocket安全](references/20-websocket-security.md)
- [移动端API](references/21-mobile-api-testing.md)
- [WAF 指纹库与限速预算](references/22-waf-fingerprint-budget.md) —— 各家拦截页尺寸指纹表（玄武盾/阿里云552B/安恒1584B/金锡北65128B/雷池465/瑞数412/EdgeOne567）、政务站限速预算定量化（并发≤5/间隔≥0.3-2s/每窗口≤40请求）、瑞数最小CDP过盾姿势、发包引擎选择纪律（WAF目标优先curl串行）、403绕过全败记录。**遇到 WAF/封禁/限速场景必读**
- [假阳性识别与连通性诊断](references/23-false-positive-checklist.md) —— 假阳性识别12项（SPA fallback/拦截页冒充/错误码顺序/计数陷阱等）、连通性诊断协议（ICMP通TCP死=出口被封/DNS五源/IPv6跳线/三次超时判死）、复现战役 BLOCKED≠FAILED 判据全集。**确认漏洞前与打不通时必读**
- [SQL注入现代化](references/24-sqli-modern-battle.md) —— ORM 时代注入面迁移（${}拼接/orderBy/sqlWhere/excuteSql/dymicSql 元数据接口）、绕过实战成功集（UTF-16LE+BOM 绕玄武盾/BETWEEN 替代比较符/UTL_TCP 分块）、三项判死法与文件原语全灭三件套。**SQL 注入场景必读**
- [认证接管实战集](references/25-auth-takeover-battle.md) —— 成功集按优先级（万能短信码/验证码明文回显/手机号直登/openid即凭据/网关签名可签发/permitAll漏网）、死路判据、锁定机制三形态与锁定预算纪律、ddddocr 实战识别率、默认口令优先级。**认证/爆破场景必读**
- [RCE 升链判据与加密定则](references/26-rce-chain-verdicts.md) —— RCE 升链失败判据全集（javac缺失/反序列化白名单/docBase不可达//proc不可读）与成功对照线、加密可伪造 UE11 定则（密钥在前端→伪造，不在→重放换面）、SM2/SM3 ZA 哈希实现坑、EDR 防守栈摸底清单、内网横移成功链。**升链深化与加密场景必读**
- [JS 侦察产出库与纪律红线](references/27-js-recon-red-lines.md) —— JS 硬编码密钥实锤形态、拓扑/内网泄露产出、JS 侦察失败教训（模板字符串拼接/多路冗余）、对象存储判定坑（AccessDenied/STS≠能操作/Druid 矿点）、纪律红线8条（医院禁令/写操作零触碰/破坏性禁令/锁定上报/PII脱敏）、工程坑速查。**战役开工前与收尾前必读**
- [无限 IPv6 代理池](references/28-ipv6-proxy-pool.md) —— /64 前缀=2^64 出口 IP 原理三件套（local 路由+ip_nonlocal_bind+ndppd）、一键部署 ipv6_pool_setup.sh（HTTP 1551/SOCKS5 1552 每连接随机源）、go-proxy-ipv6-pool 与 multiple_ipv6_socks5(-rr 单端口轮询) 两种服务端、零依赖备胎 ipv6_socks5.py、客户端接入（curl/requests/Burp 上游）、实战纪律（换 IP≠换行为，R18.2 限速预算照常执行，仅解单 IP 封禁黑洞）。**出口被封/目标有 AAAA 时必读**

## 配套脚本（scripts/，worker 直接 Bash 调用）

- `intel_recon.py <关键词> [--cve CVE-ID]` —— 多平台漏洞情报一键检索（NVD/GitHub/trickest/Vulners），产出 markdown 报告
- `cloud_fourstep.sh <bucket-url>` —— 云存储四步验证+策略/ACL/内容甄别全自动，输出判定结论
- `captcha_vote.py <图>` —— ddddocr 多管线投票识别验证码，输出候选集
- `marker_listener.py [端口]` —— 唯一 marker HTTP 回调监听（SSRF/RCE 归因），JSON 日志
- `gopher_builder.py redis|fastcgi|mysql ...` —— gopher payload 构造器
- `xff_test.py <URL> <绑定域名>` —— XFH 单头矩阵自动测试
- `kev_epss_monitor.py --keywords "IIS" --days 30` —— 联网搜洞三连（KEV 在野+EPSS 概率+NVD 近30天新披露，一次聚合）：碰框架必跑，搜到即对范围内目标实测利用
- `ipv6_pool_setup.sh [CIDR] [IFACE]` —— 无限 IPv6 代理池一键部署（sysctl/local路由/ndppd/服务端/systemd/自检），产出 http:1551 socks5:1552
- `ipv6_socks5.py --cidr <prefix>/64 --port 1080` —— 零依赖随机 IPv6 出口 SOCKS5（每连接随机 bind 源地址）

## 使用纪律（与 worker/pentest 现有纪律叠加，不冲突）

1. 深化过程中的每个新发现照常 record_fact/report_finding，深化阶梯的每一步都有独立证据
2. 对抗自检先于深化：疑似→二次独立验证→确认→才深化；验证不过就记 inferred 交规划者
3. 情报检索命中 PoC 后必须本地适配+实际触发验证，不得把"PoC 存在"当"漏洞存在"
4. 云存储攻击全程 marker 命名（任务ID+随机串），结束清场并复核
5. 举一反三原则：本技能列出的模式是模板，不是全集——遇到形态相似但未列出的服务/组件/云，按同类逻辑自行推导攻击面并写回事实
