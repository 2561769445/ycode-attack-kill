# API 安全测试专项（GraphQL/gRPC/REST/移动端全攻击面）

## GraphQL
### Introspection
```graphql
{ __schema { types { name fields { name type { name kind } } } } }
```
Introspection 开启 = HIGH（暴露全部类型和字段，攻击面地图）

### 未授权操作
```graphql
{ users { id email password role } }
mutation { deleteUser(id: "1") { success } }
mutation { resetPassword(token: "guess") { success } }
```

### 深度查询 DoS
嵌套查询 100+ 层 / 别名重复 1000+ 字段 / 批量 mutation

### 命名空间注入
在字段名中注入 CRLF/Unicode

### 字段建议（错误消息泄露）
```graphql
{ nonexistent_field } # 错误消息会提示"Did you mean xxx_field?"
```
逐个试探 → 恢复完整 schema

## gRPC-Web
- 如果目标有 gRPC-Web 端点（/grpc, /api.grpc）
- 用 grpcurl 列举服务: `grpcurl -plaintext target:port list`
- 反射开启 = 完整 proto 定义泄露

## REST 认证矩阵
| 测试 | 期望（安全） | 漏洞（不安全） |
|---|---|---|
| 无token访问 | 401/403 | 200 = 未授权 |
| 无效token | 401 | 200 = token 不校验 |
| 过期token | 401 | 200 = token 不检查过期 |
| 其他用户token | 403 | 200 = 越权 |
| 无效格式token | 401 | 500 = 错误处理缺陷 |
| 空token | 401 | 200 = 空值绕过 |

## API 版本差异
- /api/v1/users 有鉴权，/api/v2/users 可能没有
- /api/v1/admin 需要 admin，/api/v2/admin 可能不需要
- 逐版本对比每个端点的鉴权差异

## 批量赋值 (Mass Assignment)
```json
POST /api/users/register
{"username":"test","password":"test","role":"admin","isAdmin":true,"isActive":true}
```
如果响应中 role 被接受 = 批量赋值漏洞 → 直接注册为管理员

## 速率限制绕过
- X-Forwarded-For: 随机IP
- X-Real-IP: 随机IP  
- X-Originating-IP: 随机IP
- 每次请求换 session
- Unicode IP 表示
