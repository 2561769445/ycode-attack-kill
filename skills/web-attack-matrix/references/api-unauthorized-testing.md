---
name: api-unauthorized-testing
description: ★API未授权测试标准流程 v1.0★ 基于OWASP WSTG+BOLA+PortSwigger+2025最新
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# API未授权测试标准流程 v1.0

## OWASP API1:2023 BOLA检测流程

```
Step 1: 创建2个账号(A和B), 各自创建资源
Step 2: 用A的token访问B的资源ID → 200+有数据 = BOLA漏洞
Step 3: 对所有端点重复 (GET/POST/PUT/PATCH/DELETE)
Step 4: 批量端点测试 (GET /api/users → 是否返回所有用户)
```

## 未授权检测四维

| 维度 | 操作 | 判断 |
|------|------|------|
| 无凭证 | 不传任何token/cookie | 200+有data=未授权 |
| 低权限 | 用低权token访问管理端点 | 200+有data=越权 |
| 跨用户 | A的token访问B的资源 | 200+有data=BOLA |
| 跨方法 | GET 403 → 试POST/PUT/PATCH | 200=方法绕过 |

## HTTP方法差异利用

```
GET /api/users → 401无权
POST /api/users → 200新建成功 ← 鉴权在GET不在POST!
PUT /api/users/1 → 200修改成功
PATCH /api/users/1 → 204无内容但实际已改
OPTIONS /api/users → Allow头泄露可用方法
```

## 批量扫描命令

```bash
# 提取所有端点, 逐条无凭证测试
for api in $(cat endpoints.txt); do
  code=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET$api")
  [ "$code" = "200" ] && echo "UNPROTECTED: $api"
done

# POST+GET双测
for api in $(cat endpoints.txt); do
  get=$(curl -s "$TARGET$api" | python3 -c "import sys,json;d=json.load(sys.stdin);print(d.get('code'))" 2>/dev/null)
  post=$(curl -s -X POST "$TARGET$api" | python3 -c "import sys,json;d=json.load(sys.stdin);print(d.get('code'))" 2>/dev/null)
  [ "$get" = "1" ] && echo "GET UNPROTECTED: $api"
  [ "$post" = "1" ] && echo "POST UNPROTECTED: $api"
done
```

## 2025真实案例

- **Microsoft MPN** — /config端点无认证直接返回Redis凭证+API密钥
- **大型跨国科技公司** — 6万+Salesforce PII记录通过未授权API暴露
- **某饮料公司** — Azure Functions /api/Misc/ExecuteSafeQuery 无认证SQL执行
- **Octopus Deploy CVE-2025-0589** — 未授权AD用户枚举

Related: [[bjwhy-lessons-2026]] [[api-finder-enhanced]], [[api-finder-skill]], [[cors-jwt-oauth-enhanced]], [[internet-asset-collection-skill]]

## ★ Swagger/API文档发现后的全量枚举（2026-07-26实战新增）

### 妇幼医院Swagger教训
发现Swagger/OpenAPI文档 ≠ 工作完成。
**Swagger只是入口，真正的工作是解析后逐条未授权测试。**

### Swagger/OpenAPI全量利用流程
```bash
# Step 1: 发现文档
/swagger-ui.html /swagger-resources /v2/api-docs /v3/api-docs
/api-docs /openapi.json /swagger.json /doc.html

# Step 2: 解析所有端点
curl -s http://target/v2/api-docs | jq '.paths | keys[]' > all_apis.txt

# Step 3: 逐条未授权测试(无Cookie)
for api in $(cat all_apis.txt); do
  # GET测试
  code=$(curl -s -o /tmp/resp -w "%{http_code}" "http://target$api")
  has_data=$(python3 -c "import json;d=json.load(open('/tmp/resp'));print(d.get('code'))")
  if [ "$has_data" = "1" ] || [ "$has_data" = "0" ]; then
    echo "UNPROTECTED: $api (code=$code, data=$has_data)"
  fi
  # POST测试
  code=$(curl -s -X POST -o /tmp/resp -w "%{http_code}" "http://target$api")
  # PUT/PATCH/DELETE测试
done

# Step 4: 发现password/MD5字段→立即破解
grep -r "password\|pwd\|pass\|md5\|secret\|token" /tmp/resp_*
```

### GraphQL内省全量
```graphql
# 发现/graphql→内省查询
{__schema{types{name,fields{name,type{name}},possibleTypes{name}}}}
# 提取所有query/mutation→逐条未授权
```
详见 [[graphql-attack-skill]]

### ★ 妇幼医院教训总结
1. Swagger不是终点,是起点
2. 100个端点=100次未授权测试,不能只测"看起来重要的"
3. POST+GET+PUT+PATCH+DELETE五种方法都要测
4. 响应含password字段→立即MD5撞库
5. code:1+有data=未授权→不犹豫,直接报
