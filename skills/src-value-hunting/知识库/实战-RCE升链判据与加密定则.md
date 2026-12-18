# 参考二十六：RCE 升链判据与加密可伪造定则（UE11）

> 来源：实战踩坑汇总 2026-12-18。RCE 升链是失败最集中的区域——先判可达性再动手，失败有明确边界。

## 1. RCE 升链失败判据（动手前先核对）

1. **javac 缺失**：H2 CREATE ALIAS 需要编译——无 javac 节点 RCE 不可行；UReport2 RCE 只在有 javac 的节点成立。
2. **反序列化类白名单**：部署版加白名单后 CC5/CB1/TemplatesImpl/BadAttributeValueExpException/TiedMapEntry/PriorityQueue 全部 0.1s 拒绝、sleep 时间信道无延迟 = gadget 未执行，判死。
3. **上传落地不执行两种形态**：Spring Boot 内嵌 Tomcat docBase 不经 HTTP 静态服务（JSP 落盘但 404/403）；落盘目录不经 Web 容器执行（下载走流式接口）。**上传 RCE 前先确认落盘路径的可达性与执行引擎**。
4. **/proc 伪文件读不了**：服务端以 File.length()==0 判空，/proc/self/cmdline|environ 全回 0 字节；非 world-readable 文件同形 400 无存在性 oracle。
5. **内部执行面无外部路由**：xxl-job/hippo4j/SSH 高位端口在内部网络无公网路由 = 不算公网攻击面；AJP/Ghostcat 在 ALB 后不可达。
6. **webshell 即时删除环境**：全盘新增 *.jsp 即时删除 + sc stop/taskkill 自保护 = 不在 webroot 落 jsp，改内存马/已有通道。
7. **dmserver 重启类前置**：ENABLE_EXTERNAL_CALL=0 需重启才生效 = 破坏性动作不做，降级为文件读写原语产出。

## 2. RCE 升链成功对照线（满足条件的直接套）

- 未授权上传 → ASPX 落地 RCE（注意请求体 base64 带 `<文件名` 头，否则参数错误）。
- SSRF(file://) → SSH 私钥 → 发布机接管 → sudo NOPASSWD（wordToImage 实战 critical 链）。
- UReport2 testConnection → H2 INIT RCE（需 javac）。
- devMode OGNL 伪造会话 + ueditor 上传双模式 JSP。
- MSSQL 栈叠注入 → xp_cmdshell（RAISERROR 单包回显，sa 权限）→ SAM/LSA → 域链。
- aspx RCE 后 appcmd/applicationHost.config 读不到 = 应用池权限拒绝（属正常权限边界）。

## 3. 加密可伪造定则（UE11）

**密钥在前端 JS/小程序包 → 拿出来直接伪造；密钥不在前端 → 立即转重放/换面，不做无边界变体穷举。**

### 可伪造成功集（密钥都在前端）
- AES key=IV+ZeroPadding 且客户端自选 = 传输加密形同虚设（严重级）。
- SM2/SM4 硬编码在线伪造。
- RSA-2048 私钥硬编码（签名伪造）；RSA-512 PKCS#8 完整私钥内嵌 JS（rememberMe 离线解密）。
- 3DES 固定 key；DES 固定 key（患者手机号解密）；AES-ECB 固定密钥（口令加密）。

### SM2/SM3 实现坑
getBizParam 初次 verify sign fail 是 ZA 哈希实现 bug——**正确算法是 SM3(ZA || sha1(concat))**，修正后 result:0000。

### 破不开集（重放/换面）
签名算法不在前端（jTOP 84 变体未破但重放成立）、SM4 密钥派生在操作方工具/后端产品内、E3 Data 格式未知、EMQX auth 成功但响应无 token 字段。

### 签名版本坑
JS 40 版签名算法被现网拒（sha1(sort[...]) 全 500）= **现网验签算法 ≠ 旧版 JS**，需最新版小程序包/真机流量对比再试，不穷举。

## 4. EDR/防守栈对抗摸底（进内网前先摸）

- **防守栈摸底清单**：阿里云盾（/usr/local/aegis）+ 安恒 EDR（/usr/local/dbappsecurity/edr，agent_service 实时猎杀 + journal_monitor）+ cloudmonitor.service + AssistDaemon + 驻场会话 + SOC 远程 kill 通道。
- **fscan 三层猎杀实录**：/tmp 秒删（文件实时查杀）→ 改名 /etc 执行后进程数秒 SIGKILL（行为查杀）→ memfd_create 无文件执行也被杀（eBPF）→ 摘组件后仍死（疑似 SOC 远程 kill / 蜜罐联动 /root/.bait）。**结论：此类环境不做工具落地扫描，改手工低频探测**。
- **分钟级处置环境**（zzmarker 分钟级被删、输出分钟级被清）：**域口令验证窗口极短，取证动作要并行抓**。
- **C2 基础设施坑**：stage exe 在 2012R2 静默退出（改 webshell）；agent 无外网出口时 /dev/tcp 失败；SOCKS5 隧道返回成功但无监听 = 隧道失效（先 baidu 对照验证）；深信服 EDR 在场时 C2 上线需免杀。
- **大 payload 传输**：PTY >2KB 长命令被会话中断截断——**大 payload 必须走文件上传接口落盘后再执行**。
- 被勒索文件无私钥永远复原不了（AES-GCM per-chunk + RSA-OAEP，统计判据三重失效）——不做。

## 5. 内网横移成功与失败对照

- 成功链：web.config 明文凭据 → MSSQL xp_cmdshell → SAM/LSA → 本机管理员明文 + 域缓存 DCC2 → 内网 Redis/RabbitMQ(哈希)/DB 口令复用 → LSASS 导出域管明文 → domain compromise。
- 失败对照：宿主 Redis 候选口令全 WRONGPASS；docker.sock 存在但服务账号不在 docker 组；PwnKit 已修补（先查 polkit 构建日期）；Chrome Login Data 无保存密码；VSS 无卷影。
