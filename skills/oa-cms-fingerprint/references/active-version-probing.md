---
name: active-version-probing
description: "★主动版本探测系统 — 指纹库没收录≠不能识别。通过主动请求特定端点+响应特征推断产品/版本→加载对应CVE。消除\"指纹库没有就打不了\"的盲区。"
metadata: 
  node_type: memory
  type: methodology
  category: workflow
  priority: P0
  originSessionId: 6c0b3da1-a1c3-490d-a0e6-394e71803e27
---

# 主动版本探测系统 v1.0

## 问题

CVE明确说某产品某版本存在漏洞。指纹库没收录这个产品的指纹 → 被动指纹命中为空 → 现有流程就漏了。但实际上发几个请求就能确认目标是什么系统。

## 三层识别架构

```
Layer 1【被动指纹】EHole/840 → 零请求，秒级
  命中? → 直接加载PoC ✅
  没命中? → 进入Layer 2

Layer 2【主动版本探测】发特定请求 → 根据响应识别产品+版本
  识别到了? → 加载该产品所有CVE PoC ✅ (不管指纹库有没有)
  识别不到? → 进入Layer 3

Layer 3【语言/框架推断】响应头+页面特征 → 推断语言/技术栈
  推断了语言? → 加载该语言通用攻击模式
  推断不到? → 纯行为Fuzz (轨道B)
```

## Layer 2: 主动版本探测端点

对每个目标自动探测以下端点，根据响应识别产品：

### CMS/框架识别

| 探测请求 | 预期响应特征 | 识别结果 |
|---------|-------------|---------|
| /wp-json/wp/v2/users | JSON含"name" | WordPress, 版本从generator获取 |
| /wp-admin/install.php | "WordPress" + 版本号 | WordPress |
| /wp-content/plugins/ | 插件列表 | WordPress + 插件 |
| /administrator/manifests/files/joomla.xml | XML含version | Joomla + 版本 |
| /druid/index.html | "Druid Stat Index" | Druid |
| /druid/websession.json | JSON含SESSION | Druid + 可读取session |
| /nacos/v1/auth/users?pageNo=1&pageSize=9 | JSON含"username" | Nacos + 未授权 |
| /actuator | 返回actuator端点列表 | Spring Boot + actuator版本 |
| /actuator/health | {"status":"UP"} | Spring Boot |
| /swagger-ui.html | Swagger UI页面 | SpringMVC + Swagger |
| /api-docs | JSON OpenAPI | 任何框架的API文档 |
| /seeyon/main.do | 致远OA登录页 | 致远OA |
| /yyoa/ | 用友OA | 用友 |
| /weaver/ | 泛微OA | 泛微 |
| /general/ | 通达OA | 通达 |
| /defaultroot/ | 万户OA | 万户 |
| /pma/ | phpMyAdmin登录页 | phpMyAdmin |
| /.env | DB_USERNAME= | Laravel / 密钥泄露 |
| /WEB-INF/web.xml | XML | Java Web应用 |
| /phpinfo.php | PHP Info页面 | PHP + 版本 |
| /solr/ | Solr管理界面 | Apache Solr |
| /_profiler | Symfony调试工具 | Symfony + debug模式 |

### 版本号提取

| 来源 | 提取方式 |
|------|---------|
| HTML meta generator | `<meta name="generator" content="WordPress 6.2">` |
| HTTP响应头 | `X-Generator: Drupal 10` |
| JavaScript变量 | `window.WP_VERSION = '6.1'` |
| CSS/JS文件名 | `bootstrap-3.3.7.min.css` → Bootstrap 3.3.7 |
| README.txt | `Stable tag: 5.8` |
| CHANGELOG | 版本号列表 |
| package.json | `"version": "2.1.0"` |
| composer.json | require依赖版本 |

### 语言/框架从响应头推断

| 响应头 | 推断 |
|--------|------|
| `X-Powered-By: PHP/8.1` | PHP 8.1 |
| `X-Powered-By: example.com` | .NET |
| `Server: Apache-Coyote/1.1` | Tomcat (Java) |
| `Set-Cookie: JSESSIONID=` | Java |
| `Set-Cookie: PHPSESSID=` | PHP |
| `Set-Cookie: ASP.NET_SessionId=` | .NET |
| `Set-Cookie: laravel_session=` | Laravel (PHP) |
| `Server: nginx` + `.php` 后缀 | PHP-FPM |
| `X-Drupal-Cache: HIT` | Drupal |
| `X-Generator: Drupal` | Drupal |

## Layer 3: 语言推断→加载通用PoC

确定了语言但不知道具体产品 → 加载该语言所有通用PoC:

```
PHP    → vulndb/deduped/by-type/下加载: rce/deserialization/file-upload/sql-injection
         + PHP专属攻击: phar反序列化/php://filter链/.user.ini/.htaccess
Java   → vulndb/deduped/by-type/下加载: deserialization/jndi/rce/ssrf
         + Java专属攻击: JNDI注入/Fastjson/Shiro/内存马
.NET   → vulndb/... + ViewState/BinaryFormatter/MachineKey
Python → vulndb/... + SSTI/pickle/PyYAML
Node.js→ vulndb/... + 原型污染/NoSQL注入/EJS SSTI
```

## 完整决策树

```
收到目标 → T-0
  │
  ├─ ① EHole指纹 + 840被动指纹
  │   命中? → 加载匹配PoC ✅
  │   没命中? → 不盲目打，进②
  │
  ├─ ② 主动版本探测 (发送~30个探测请求)
  │   识别到具体产品+版本? → 去vulndb查该产品所有CVE ✅
  │   识别到产品但不知道版本? → 加载该产品所有CVE(全版本) ⚠️
  │   识别不到产品? → 进③
  │
  ├─ ③ 语言/框架推断 (响应头+页面特征)
  │   确定语言? → 加载该语言通用PoC + 语言专属攻击
  │   确定框架? → 加载该框架CVE
  │   不确定? → 纯行为Fuzz(轨道B)
  │
  └─ ④ 轨道B全量行为Fuzz
      跟指纹和版本无关的参数注入/越权/逻辑/竞态/上传/弱口令
```

## 铁律

1. 指纹库没有≠不能识别。主动发几个请求就能知道是什么系统
2. 知道产品名→直接搜CVE→加载PoC。不需要等指纹库更新
3. 不确定具体版本→加载全版本CVE→逐个验证（有些会失败但不会漏）
4. 发现漏洞→反向提取指纹→写入指纹库→下次被动命中
