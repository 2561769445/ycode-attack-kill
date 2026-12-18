# 参考二十七：JS 侦察实战产出库与纪律红线

> 来源：实战踩坑汇总 2026-12-18。JS/前端侦察是性价比最高的面；红线是每次战役执行前必须重读的清单。

## 1. JS 硬编码密钥实锤集（全部成为可利用漏洞的形态）

- 取号 SDK appKey+secret；双 AES-CBC（**字符串表旋转 + XOR 还原法**，openssl 复现一致）；RSA 私钥；ServerKey；百度/高德 AK；钉钉 corpId；aiAgentKey；API 签名密钥；X-Sign 硬编码；saber:saber_secret（BladeX 默认 OAuth）；OCR token。
- **拿密钥直接对照参考二十六 UE11 定则与参考十一/十三/十四 验证库**。

## 2. JS 拓扑/内网泄露产出

- Prometheus /metrics 未授权（内网 IP/RDS/Redis/OSS）；WSDL 内网 IP；layuiAdmin dist/views 模板全量可读（API 结构+多租户入口）；robots.txt 自我披露（内部目录/表名/蜜罐/技术栈）；前端 config.js + X-Application-Context 内网服务名；密码找回页泄露内网 IP+Tomcat 版本；.git 元数据泄露内网 git 地址+分支名。
- **死信判定**：SPA 无同源代理时前端硬编码内网 API 地址（192.168.x）外部无法触达 = 死信，记录不追。
- 源码包经文件树接口定位：fileList 免认证列目录 + 源码归档（下载需会话门）——位置确认即可等会话。

## 3. JS 侦察失败教训（省力清单）

- 23MB ESM bundle 用模板字符串拼接 API 路径，常规正则提取失败——**要对准模板串提取**。
- SPA fallback 下 sourcemap 不存在是常态；WXML 编译态无法提取表单布局；hash 文件名 JS 无法猜 vue-cli 产物。
- **被动取历史 JS 多路冗余**（WebArchive/FOFA/CDN 残留同时上），单路必挂；FOFA body 字段可能无权限（820001）。

## 4. 对象存储/中间件判定坑

- **AccessDenied 判定**：桶列举关闭 ≠ 桶不存在；单对象公开读 200 属预期公开；NoSuchBucket 要扫全 21 区域端点确认；本机 DNS 缓存污染会造出假 OSS 端点。
- **拿到 STS 凭据 ≠ 能操作**：XML API 签名验证要过才算（cos-token 匿名换 STS 但签名未过的实录）。
- Druid：JSON 端点 302 拦截是常态；weburi/sql.json 是收真实 ID 的矿（雪花 ID 从这收割）；弱口令成功率高。
- MQTT/EMQX：硬编码凭据+无 ACL 通配订阅 → IoT 遥测全量；WS 握手不校验 Origin 但匿名 CONNECT 被拒时 token 绑定在服务端。
- actuator：env/heapdump 401/403 是常态；仅 health 匿名常见；OpenAPI3 时代路径全被 WAF 拦 = WAF 用敏感资产规则库而非关键词。
- 其他实录：Nacos 公网新版需鉴权（内网未授权才是成功面）；CXF /support/ws 服务列表+WSDL；Harbor 匿名 pull token；Everything HTTP 全盘文件名检索；kkFileView getCorsFile SSRF 被 trust.host 白名单拦。

## 5. 纪律与合规红线（每次战役执行前重读）

1. **医院目标禁令**：单位含医院/保健院/卫生院、资产为医院系统、成果残留医院引用的全部剔除；卫健委单位保留但只打非医院资产。
2. **写操作零触碰**：updatePassword/save/uploadFiles/refund/changePassword/confirmFireAlarm 类写语义接口一律不调用。
3. **破坏性动作禁令**：需重启服务/清库/改配置才能验证的路径不做（记 failedPaths 降级产出）；LIKE 全表扫描面不压测；蜜罐目录（/internal-ajax-v2/、/root/.bait 类蜜饵）不触碰；socket.io 游戏事件层不 emit。
4. **锁定影响即时上报**：锁定他人使用中账号、锁定为我方测试所致账号，全部如实上报。
5. **范围外第三方**：第三方服务凭据只收集不出网验证，需操作员明确授权；范围外域名记录不测；scope 拦截时本轮 0 请求如实记录。
6. **不做无边界变体穷举**：3 次换面停止原则；拒绝盲扫 GUID（无公开引用不盲扫）；公开联系方式确认非凭据不做枚举。
7. **数据展示脱敏**：PII 只计数 + 掩码样例；患者查询仅虚构身份执行即停。
8. **知识库纪律**：每完成一个侦察/验证动作立即增量沉淀（failedPaths 必须带 reason）。

## 6. 工程坑速查

- 32 位 PHP 5.4 大文件：file_get_contents 负偏移读大日志必崩 FastCGI worker——改 fopen+正偏移 fseek。
- 活动日志清扫：file_get_contents+全量等长重写（worker 会死但写入必落盘）是可靠姿势；fopen r+ 流式改写不落盘。
- ES 深分页窗口：pageNo 超窗返回空、过滤参数不生效——大表导出用游标/时间分片。
- abuse.ch 类威胁情报站点被 Fastly/Varnish 405 拦非浏览器指纹——必须走内置浏览器会话；AES zip（compress_type=99）需 pyzipper。
- 服务端 XSS 过滤转义 `>` 影响盲注比较符（改 BETWEEN）；maxlenValue 类参数被服务端钳制。
