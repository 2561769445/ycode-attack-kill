---
name: fingerprint-driven-poc-matching
description: ★指纹驱动PoC精准匹配系统 v1.0 — EHole指纹→PoC池映射→精准调用。杜绝盲目全扫，先识别再攻击。18类技术栈指纹→对应PoC目录/工具/攻击链。与现有EHole 26K指纹+840被动指纹联动。
metadata: 
  node_type: memory
  type: reference
  category: methodology
  priority: P0
  tags: 
    - fingerprint
    - poc-matching
    - targeted-attack
    - workflow
  originSessionId: 6c0b3da1-a1c3-490d-a0e6-394e71803e27
---

# 指纹驱动PoC精准匹配系统 v1.0

> 核心原则: 先指纹→再匹配→精准打击。绝不盲目全量扫描。

## 指纹识别三层体系

```
Layer 1: 被动指纹 (840条)
  body关键词 / title / favicon hash / header特征
  → 零流量识别CMS/框架/中间件

Layer 2: 主动指纹 (EHole 26K条)
  ehole_windows.exe finger -u TARGET
  → 40+子路径自动探测+响应特征匹配

Layer 3: 行为指纹
  特定端点响应模式 / 错误页特征 / Cookie命名
  → 补充确认
```

## 指纹→PoC映射规则

### 规则引擎逻辑
```
收到目标 → 三层指纹识别 → 命中指纹列表
  → 查fingerprint_poc_map表 → 精准加载对应PoC
  → 只跑匹配的PoC，不跑不相关的

禁止: 不识别指纹直接跑全量Nuclei模板
原因: 浪费时间+高误报+容易被WAF封
```

## 18类技术栈指纹→PoC映射速查

| 指纹类别 | 命中特征 | 自动加载PoC | 攻击链 |
|---------|---------|-----------|--------|
| **Shiro** | Cookie: rememberMe=deleteMe / Set-Cookie含rememberMe | deser/shiro/* | ShiroAttack2→Key爆破→内存马 |
| **Fastjson** | Content-Type: application/json / @type | deser/fastjson/* | JNDI→LDAP→RCE |
| **Jackson** | JSON响应含@class / enableDefaultTyping | deser/jackson/* | JNDI→gadget链 |
| **WebLogic** | Server: WebLogic / 7001端口 | deser/weblogic/* | T3/IIOP→Coherence链 |
| **Spring Boot** | 错误页Spring Boot / /actuator | spring/* | Actuator→heapdump/jolokia |
| **Druid** | /druid/index.html 200 | component/druid/* | 未授权→session→弱口令 |
| **Nacos** | Server: Nacos / /nacos/ | component/nacos/* | 未授权→用户列表→derby RCE |
| **Swagger** | /swagger-ui.html / /api-docs | component/swagger/* | API泄露→未授权测试 |
| **ThinkPHP** | 错误页ThinkPHP / thinkphp特征 | php/thinkphp/* | 反序列化→RCE |
| **Laravel** | Set-Cookie: laravel_session | php/laravel/* | .env泄露→debug模式RCE |
| **WordPress** | /wp-content/ /wp-admin/ | cms/wordpress/* | WPScan→插件漏洞 |
| **Struts2** | .action/.do后缀 | java/struts2/* | OGNL注入→RCE |
| **Tomcat** | Server: Apache-Coyote / 8080 | java/tomcat/* | CVE-2025-24813→反序列化 |
| **用友NC** | /yyoa/ /uapws/ /servlet/ | cn-cms/yonyou/* | IIOP→反序列化→RCE |
| **泛微** | /weaver/ /ecology/ | cn-cms/weaver/* | BshServlet→文件上传→XMLDecoder |
| **致远** | /seeyon/ /ajax.do | cn-cms/seeyon/* | 文件上传→XXE→数据库密码 |
| **通达** | /general/ /ispirit/ | cn-cms/tongda/* | 未授权上传→SQL注入 |
| **万户** | /defaultroot/ /emobile/ | cn-cms/wanhu/* | 文件上传→未授权 |

## 精准扫描流程（替换盲目全扫）

```
传统方式(❌):
  nuclei -t all-templates/ -u target  # 9000+模板全跑
  → 90%模板不匹配目标技术栈 → 浪费时间+噪音

精准方式(✅):
  ① EHole指纹识别 → 命中 [Shiro, Nacos]
  ② 查映射表 → 加载 deser/shiro/ + component/nacos/
  ③ 只跑2类模板 (~50个) + 专项工具攻击链
  ④ 结果高置信度 + 零误报
```

## 与漏洞库联动

去重后的PoC库按技术栈分类存储:
- vulndb/deduped/by-type/deserialization/
- vulndb/deduped/by-type/sql-injection/
- vulndb/deduped/by-type/rce/
- ...

指纹命中→加载对应类型目录下所有PoC→按CVE优先级排序→逐条验证

## 优先级策略

P0级指纹 (命中立即全链攻击):
  Shiro/Fastjson/WebLogic/JBoss/Struts2/Log4j/Spring Boot Actuator未授权

P1级指纹 (命中立即专项扫描):
  Druid/Nacos/Swagger/ThinkPHP/Laravel/WordPress/Tomcat CVE

P2级指纹 (命中纳入后续测试):
  通用CMS/中间件/网络设备

P3级指纹 (仅记录):
  前端框架/CDN/静态服务器

## ★ 指纹→PoC三层匹配 (v2.0)

```
Layer 1 Web指纹: EHole/840被动 → cms_to_cve.json (21K产品/118K CVE)
Layer 2 主动探测: Nmap -sV → host_cve_mapping.json (127类/10K CVE)
Layer 3 全文搜索: python vulndb/search_poc.py 任意关键词 → 162K CVE
★ 本地无PoC → 6源网上搜 → LLM生成
```

Related: [[poc-full-coverage-system]] [[ehole-fingerprint-tool]] [[fingerprint-passive-840]] [[fingerprint-active-probe]]

## ★ 测绘引擎联动（2026-07-26新增）

指纹识别与测绘引擎的联动流程:
1. 测绘引擎(Fofa/Hunter/Quake/Bing)发现资产→按地市/单位分组
2. 每组资产→EHole指纹识别→命中产品→查PoC索引
3. 测绘引擎的domain/title搜索结果→自动提取CMS指纹特征
4. 公交/交投等非gov域名资产→指纹识别→行业专属PoC匹配

联动触发: 测绘引擎输出→自动喂入EHole指纹→PoC匹配→攻击链
详见 [[internet-asset-collection-skill]] [[ehole-fingerprint-tool]]
