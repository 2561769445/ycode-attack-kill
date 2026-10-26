---
name: apikit-burp-api-discovery-skill
description: APIKit Burp插件全能力落地—5类API指纹被动/主动发现→自动化鉴权测试→联动xray/Yakit扫描。T-0/P0阶段API全量收割核心武器
metadata: 
  node_type: memory
  type: skill
  source: APIKit.jar v1.0 (API-Security社区)
  jar_path: C:\Users\Administrator\Desktop\BurpSuite V2022.8.1\插件\APIKit.jar
  jar_size: 14MB
  originSessionId: 6b8038f9-f26f-49fe-8d29-c38efacb34f7
---

# APIKit Burp插件 — API全量发现+自动化鉴权测试 v1.0

## 核心能力矩阵

APIKit是API-Security社区出品的Burp插件，核心价值：**从流量中自动识别5类API文档→解析成数据包→自动化鉴权测试→联动扫描器**。

### 5类API指纹自动识别

| API类型 | 识别特征 | 解析能力 | 实战价值 |
|---------|---------|---------|---------|
| **Swagger/OpenAPI** | `/swagger-ui.html` `/v2/api-docs` `/v3/api-docs` `/swagger-resources` | 解析所有endpoint+参数+method→生成完整请求包 | ★★★★★ 最常见的API泄露 |
| **GraphQL** | `/graphql` endpoint + `__typename` / `__schema` introspection | 内省查询→提取所有Query/Mutation/Subscription+字段+参数 | ★★★★★ 现代应用标配 |
| **Spring Boot Actuator** | `/actuator` `/actuator/mappings` `/actuator/heapdump` | 从mappings提取所有API端点, heapdump提取凭证 | ★★★★★ Java应用必测 |
| **SOAP/WSDL** | `?wsdl` `.asmx` Content-Type: `application/soap+xml` | 解析WSDL→提取所有operation+参数类型→生成SOAP envelope | ★★★★ 企业遗留系统 |
| **REST/WADL** | application.wadl `_wadl` | 解析WADL→提取resource+method+param | ★★★ Java遗留REST |

### 双模式扫描

| 模式 | 触发方式 | 适用场景 |
|------|---------|---------|
| **被动扫描** | 自动—所有经过Burp的流量自动检测API指纹 | 常规渗透，无感运行 |
| **主动扫描** | 右键→Do Auto API scan | 对特定请求深度探测 |
| **自定义扫描** | 右键→Do Target API Scan(手动指定类型+BasePath+文档路径) | 已知API类型但被动没识别 |

### 自动化鉴权测试（核心杀手功能）

```
开启 Auto Request Sending →
  APIKit解析API文档生成所有子API请求 →
  逐个发送(不带Cookie/Token) →
  对比带Cookie和不带Cookie的响应 →
  code:200 + 有data = 未授权访问 →
  标记漏洞
```

### 联动扫描器链

```
Burp流量 → APIKit发现API文档 → 解析生成请求包 →
  ├─ 发送到Repeater(手动验证)
  ├─ 联动xray被动扫描(自动漏洞检测)
  ├─ 联动Yakit query_http_flow(流量记录)
  └─ 未授权请求直接标红(快速定位)
```

---

## ★ 融入[平台]工作流 — 五阶段API全量收割

### 阶段1: T-0-5A增强（EHole指纹后立即启动APIKit）

```
[T-0-5A] EHole指纹识别 →
[T-0-5A-APIKit] 立即启动APIKit被动扫描:
  1. Burp已代理所有流量 →
  2. APIKit自动检测流经Burp的所有请求/响应 →
  3. 命中Swagger/GraphQL/Actuator/WSDL/WADL任一指纹 →
  4. 自动解析API文档→生成完整请求包列表 →
  5. 写入DB: endpoints表(标记source=apikit, api_type, auth_status)
```

### 阶段2: API发现→全量提取（同T-0-9并行）

```
Chrome打开目标页面→Burp记录流量→APIKit被动扫描 →
  ├─ 发现Swagger: /v2/api-docs → 解析出所有REST端点 + 参数schema
  ├─ 发现GraphQL: /graphql → introspection提取全部Query/Mutation
  ├─ 发现Actuator: /actuator/mappings → 提取Spring MVC所有映射
  ├─ 发现WSDL: ?wsdl → 解析SOAP operation+类型
  └─ 发现WADL: application.wadl → 解析REST资源树

→ 全部端点写入DB: endpoints表
→ 格式: method + path + params + api_type + source + auth_required
```

### 阶段3: 自动化未授权测试（P0-17增强）

```
[P0-17-APIKit] APIKit发现API端点列表 →
  ├─ 开启Auto Request Sending →
  ├─ APIKit生成所有子API请求(带Cookie) →
  ├─ APIKit生成所有子API请求(不带Cookie) →
  ├─ 逐对发送对比:
  │   ├─ 不带Cookie返回200+data → ★未授权访问★
  │   ├─ 不带Cookie返回401→ 鉴权正常
  │   └─ 不带Cookie返回200但data为空→ 鉴权存在但需进一步验证
  └─ 结果写入DB: vulnerabilities表(标记type=unauthorized_api, source=apikit)

★★★ 全量铁律: APIKit解析出N个端点→N个都要测未授权→漏一个=漏一个漏洞 ★★★
```

### 阶段4: 联动xray/Yakit全自动漏洞扫描

```
[APIKit→xray联动]
  Burp设置上游代理→xray监听 →
  APIKit生成的所有请求→自动过xray被动扫描 →
  xray检测: SQLi/XSS/SSRF/XXE/RCE/文件上传/目录遍历 →
  命中自动标记→写入vulnerabilities表

[APIKit→Yakit联动]
  APIKit生成的请求→Burp历史→Yakit query_http_flow自动抓取 →
  可在Yakit中回溯分析→http_fuzzer批量fuzz→
  高危接口标记→入池深度测试
```

### 阶段5: API文档持续监控

```
渗透全程→Burp持续代理→APIKit持续被动扫描 →
  发现新API文档(如JS中动态加载的swagger)→
  立即解析→追加到endpoints表→
  未授权测试→联动扫描→
  形成闭环: 发现→解析→测试→扫描→报告
```

---

## ★ 信号→APIKit自动触发矩阵

| 信号 | APIKit动作 | 后续攻击链 |
|------|-----------|-----------|
| Burp流量中出现`/swagger` `/api-docs` | 自动解析Swagger文档→生成全部API请求 | →未授权测试→api-finder→bypass-payloads |
| Burp流量中出现`/graphql` + `__typename` | 自动introspection提取全量Query/Mutation | →graphql-attack-skill→深度查询→IDOR |
| Burp流量中出现`/actuator` | 自动提取mappings+heapdump | →springboot-actuator-attack→heapdump分析 |
| Burp流量中出现`?wsdl` `.asmx` | 自动解析WSDL生成SOAP请求 | →XXE→SSRF→命令注入 |
| Burp流量中出现`application.wadl` | 自动解析WADL资源树 | →REST API全量测试 |
| 右键手动→Do Auto API scan | 主动探测当前请求的API类型 | →深度自定义扫描 |
| 发现API端点返回`code:1 data:[...]` | 自动标记可能存在未授权 | →P0-17B API前缀枚举 |
| 发现`swagger.json`含`password`字段 | 自动提取+破解 | →default-credential-blitz |
| 发现API端点含`/upload` `/file` | 触发文件上传测试 | →file-upload-exploitation-skill |

---

## ★ T-0/P0工作流集成点（精确位置）

### T-0阶段注入

```
原有流程:
T-0-9: Chrome打开→雪瞳被动收集JS
T-0-9A: Yakit爬虫全站URL收割
T-0-11: js-hunter JS全量下载

★新增 T-0-5A-APIKit(与上述并行):
  APIKit被动扫描启动→自动检测Burp流量中的API文档→
  发现API文档→立即解析→写入endpoints表→
  此步骤零额外成本(被动,不产生新请求)
```

### P0阶段注入

```
原有流程:
P0-7: api-finder API端点提取
P0-17: API端点自动发现管线

★P0-17-APIKit(增强P0-17):
  APIKit主动扫描模式→右键每个可疑请求→Do Auto API scan→
  自定义扫描已知API类型→
  Auto Request Sending批量未授权测试→
  联动xray/Yakit全自动扫描
```

### 攻击链注入

```
攻击链[4] api-finder 增强:
  原: api-finder + onescan-expand
  新: api-finder + onescan-expand + ★APIKit主动扫描★ →
      发现Swagger/GraphQL/WSDL→APIKit解析全部端点→
      自动未授权测试→标记漏洞→xray联动自动扫→
      高危接口深度利用
```

---

## ★ 实战操作手册（Burp+Claude联动）

### 场景1: 发现Swagger文档

```
Claude负责:
1. Chrome打开目标→正常浏览功能→Burp记录流量
2. APIKit被动模式自动识别Swagger→解析出50个API端点
3. 启动Auto Request Sending→自动测试50个端点的未授权访问
4. 发现3个端点返回200+data→★未授权漏洞★
5. 对3个未授权端点→api-finder提取同前缀→枚举命名空间→全量273端点逐个测试
6. xray联动自动扫SQLi/XSS/SSRF
7. Claude分析结果→写报告

Burp负责:
- APIKit被动扫描
- 流量记录
- 请求发送
```

### 场景2: 发现GraphQL端点

```
Claude负责:
1. APIKit被动识别/graphql→自动introspection
2. 提取全部Query(50+), Mutation(20+), Subscription(5+)
3. 对每个Query→graphql-attack-skill深度测试:
   - 别名批量绕过速率限制(100个别名一个请求)
   - 深度嵌套查询DoS
   - 字段级IDOR(查别的用户的敏感字段)
   - 内省绕过检测(字段建议/Did you mean)
4. 对每个Mutation→未授权测试(不带Cookie→是否能执行)
5. 写入vulnerabilities表

Burp负责:
- APIKit自动introspection
- 生成GraphQL查询模板
```

### 场景3: 发现Spring Boot Actuator

```
Claude负责:
1. APIKit识别/actuator端点
2. 自动提取/actuator/mappings→全部Spring MVC映射
3. 提取/actuator/heapdump→分析凭证
4. 提取/actuator/env→环境变量→AK/SK/密码
5. 对mappings中的API→全部未授权测试
6. springboot-actuator-attack全链:
   - heapdump→Eureka→Jolokia→Gateway RCE
7. 写入vulnerabilities表
```

---

## ★ APIKit能力与现有Skill互补矩阵

| APIKit能力 | 互补的现有Skill | 互补原理 |
|-----------|---------------|---------|
| 自动识别Swagger文档 | api-finder → API端点自动发现 | APIKit从文档提取(全量,零遗漏) + api-finder从JS/HTML提取(补充非文档API) |
| 自动解析GraphQL Schema | graphql-attack-skill → 深度利用 | APIKit做发现+解析 + graphql-attack-skill做深度攻击 |
| 自动未授权测试 | P0-17B → API前缀命名空间枚举 | APIKit批量测试(快速粗筛) + P0-17B逐个端点手工验证(精细确认) |
| 联动xray | bypass-payloads-master → WAF绕过 | APIKit+xray自动扫已知漏洞 + bypass-payloads绕WAF手工打 |
| Cookie管理 | auth-analyzer → 多角色越权 | APIKit管理单个Cookie + auth-analyzer管理多角色Cookie交叉测试 |
| API文档解析 | desjsfinder → JS端点提取 | APIKit解析文档化API + desjsfinder提取JS中未文档化API |

---

## ★ 能力落地—Claude Code直接调用

### 通过Burp MCP间接利用APIKit

```
APIKit是Burp插件, Claude通过以下MCP工具间接利用其能力:

1. 确认APIKit被动扫描结果:
   mcp__burp__get_proxy_http_history(count=100) →
   筛选URL含swagger/graphql/actuator/wsdl的请求 →
   APIKit已自动解析的端点会在Burp历史中可见

2. 触发APIKit主动扫描:
   在Burp中右键目标请求→Do Auto API scan(手动操作)
   或者通过set_active_editor_contents写入请求→Burp中手动触发

3. 获取APIKit解析的端点:
   mcp__burp__get_proxy_http_history_regex(regex="api|swagger|graphql|actuator") →
   筛选APIKit生成的请求(特征: 参数完整, 带Content-Type头)

4. 未授权测试结果:
   mcp__burp__get_proxy_http_history_regex(regex="401|403|200") →
   对比同一API带Cookie和不带Cookie的响应差异
```

### 自动化APIKit工作流（Python+Burp联动）

```python
# APIKit辅助脚本: apikit_pipeline.py
# 功能: Claude获取Burp中APIKit发现的API端点→自动分类→未授权测试→报告

import subprocess, json, os
from datetime import datetime

def get_apikit_discovered_endpoints(burp_proxy="<IP>:8080"):
    """从Burp历史中提取APIKit发现的API端点"""
    # 特征: APIKit生成的请求通常包含完整的API文档解析参数
    # 通过curl -x burp获取历史或直接读Burp项目文件
    pass

def classify_endpoints(endpoints):
    """按API类型分类"""
    swagger = [e for e in endpoints if 'swagger' in e.get('source','')]
    graphql = [e for e in endpoints if 'graphql' in e.get('source','')]
    actuator = [e for e in endpoints if 'actuator' in e.get('source','')]
    wsdl = [e for e in endpoints if 'wsdl' in e.get('source','')]
    return {'swagger': swagger, 'graphql': graphql, 'actuator': actuator, 'wsdl': wsdl}

def test_unauthorized(api_list, cookie):
    """批量未授权测试"""
    results = []
    for api in api_list:
        # 带Cookie请求
        resp_auth = send_request(api['url'], api['method'], cookie=cookie)
        # 不带Cookie请求
        resp_noauth = send_request(api['url'], api['method'], cookie=None)
        # 对比
        if resp_auth['status'] == 200 and resp_noauth['status'] == 200:
            if resp_auth.get('data') == resp_noauth.get('data'):
                results.append({'api': api, 'vuln': 'UNAUTHORIZED', 'confidence': 'HIGH'})
    return results
```

---

## ★ API类型专项检测Payload（配合APIKit使用）

### Swagger/OpenAPI端点探测

```
# APIKit自动检测这些路径,也可手动补充:
GET /swagger-ui.html
GET /swagger-ui/index.html
GET /v2/api-docs
GET /v3/api-docs
GET /swagger-resources
GET /swagger-resources/configuration/ui
GET /swagger-resources/configuration/security
GET /api/swagger.json
GET /api/openapi.json
GET /api-docs
GET /api/doc
GET /docs/api
GET /openapi.json
GET /api.html
```

### GraphQL端点探测

```
# APIKit自动检测, 手动补充:
POST /graphql {"query":"{__schema{types{name fields{name}}}}"}
POST /gql {"query":"{__typename}"}
POST /api/graphql {"query":"query{__schema{queryType{name}}}"}
POST /v1/graphql {"query":"{__schema{types{name}}}"}
GET /graphql?query={__typename}
GET /graphiql
GET /playground
GET /altair
```

### Spring Boot Actuator端点探测

```
# APIKit自动检测:
GET /actuator
GET /actuator/mappings
GET /actuator/heapdump
GET /actuator/env
GET /actuator/configprops
GET /actuator/beans
GET /actuator/health
GET /actuator/info
GET /actuator/metrics
GET /actuator/loggers
GET /actuator/threaddump
GET /actuator/scheduledtasks
GET /actuator/caches
GET /actuator/conditions
```

---

## ★ 防漏清单（APIKit使用自检9项）

- [ ] APIKit是否已加载到Burp? (Extender→检查APIKit Tab存在)
- [ ] 被动扫描开关是否开启? (默认开启,有Auto Request Sending选项)
- [ ] 目标流量是否经过Burp代理? (Browser/curl/python全部走8080)
- [ ] 发现Swagger→是否全部端点已解析? (APIKit Tab查看数量)
- [ ] 发现GraphQL→是否已运行introspection? (查看Query/Mutation列表)
- [ ] 发现Actuator→是否提取了mappings/heapdump? 
- [ ] Auto Request Sending是否开启? (批量未授权测试)
- [ ] 发现未授权端点→是否触发了P0-17B全量枚举?
- [ ] xray/Yakit联动是否配置? (自动漏洞扫描)

---

## ★ 与其他记忆联动

- [[api-finder-skill]] — API端点自动发现(JS/HTML/递归三源提取)
- [[api-finder-enhanced]] — API发现增强(Kiterunner/Anastasis/ChkApi)
- [[api-unauthorized-testing]] — API未授权测试标准流程
- [[api-endpoint-manipulation-skill]] — API端点名变形绕过
- [[api-version-differential-skill]] — API版本差异攻击
- [[graphql-attack-skill]] — GraphQL全攻击面
- [[springboot-actuator-attack]] — Actuator攻击全链
- [[poc-full-coverage-system]] — PoC全覆盖系统
- [[three-mcp-workflow]] — 三件套协同渗透工作流
- [[dual-track-detection-model]] — 双轨检测模型
- [[bjwhy-after-action-review]] — bjwhy六条铁律(API全量枚举教训)
- [[pentest-id-chaining-iron-rule]] — ★渗透测试ID串联铁律
- [[mcp-three-piece-status-2026-07-02]] — 当前三件套在线状态

---

## 总结

APIKit解决了API渗透中最核心的三个问题:
1. **API发现** — 从流量中自动识别5类API文档, 不依赖人工
2. **API解析** — Swagger/GraphQL/WSDL/WADL全部解析为可测试的请求包
3. **API鉴权** — 自动化批量未授权测试, 与带Cookie请求对比

与[平台]工作流融合后:
- T-0阶段: APIKit被动扫描, 零额外成本, 自动收割API端点
- P0阶段: APIKit主动扫描+Auto Request Sending, 批量未授权测试
- 攻击链: APIKit发现→全量提取→api-finder互补→bypass-payloads绕过→报告

★★★ 核心铁律: APIKit解析出的端点 = API全量, 每个端点必测未授权, 不挑不选不漏 ★★★
