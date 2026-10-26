---
skill: api-version-differential
name: api-version-differential-skill
description: API版本差异攻击 v1.0 — 双API架构差异对比+version stripping绕过+header降级+跨版本混用攻击。bjwhy/bjszwhg血泪教训落地为自动化skill
metadata:
  type: reference
  originSessionId: e9177636-c531-438a-b82e-578696ecd050
---

# api-version-differential v1.0 — API版本差异攻击

> bjwhy/bjszwhg 血泪教训: 老API用MD5,新API用SM2但无需认证。不对比两边=漏掉最致命漏洞。

## 触发条件
- 发现 `/api/` 同时存在 `/v2/api/` `/api/v2/` 等多版本
- JS中出现 baseURL `/v1` 且页面用 `/v2`
- 响应头含 API-Version / X-API-Version

## [1] 版本发现

```bash
# 路径枚举
/api/v1/ /api/v2/ /api/v3/ /v1/api/ /v2/api/
/api/stable/ /api/beta/ /api/legacy/ /api/internal/
/graphql/v1/ /graphql/v2/

# Header枚举
X-API-Version: 1 / 2 / beta / internal
Accept: application/vnd.api.v1+json

# JS提取
grep -rE "(/v[0-9]/api|api/v[0-9])" js_files/
```

## [2] 差异自动对比矩阵

```
对每个发现的端点:
  /api/user/login     → 发请求 → 记录响应A(格式/auth/Cookie/加密方式)
  /v2/api/auth/login  → 发请求 → 记录响应B
  /api/user/login     → 去Cookie → 记录响应C(未认证)
  /v2/api/auth/login  → 去Cookie → 记录响应D(未认证)

对比维度:
  1. 认证要求差异: C=401 D=200 → 新API无需认证! 🔴
  2. 加密强度差异: A=MD5 B=SM2 → 老API加密更弱 🟡
  3. 响应内容差异: A含sms_verify=0 C不含 → 老API泄露更多配置 🟡
  4. 速率限制差异: A有Retry-After B无 → 新API无限制可爆破 🟡
```

## [3] Version Stripping攻击 (★最易漏)

```bash
# 去掉版本号 → 看后端fallback行为
GET /api/user/data  → 响应? → 可能走未维护的旧代码,无鉴权!

# 实战案例: /v2/user/update → 401 → 但 /user/update → 200!
# 原因: 鉴权中间件只挂载在/v2/路由上
```

## [4] 跨版本混用攻击

```bash
# 场景: v1忘记密码泄露重置token, v2加强但共享token存储
Step1: POST /api/v1/forgot-password → 响应含 reset_token
Step2: POST /api/v2/reset-password token=<v1泄露的token> → 密码重置成功!

# 场景: v1注册无需验证码, v2需要
Step1: POST /api/v1/register → 注册成功拿到token
Step2: GET /api/v2/admin/users → 用v1的token访问v2的管理接口 → 越权!

# 场景: v1无速率限制, v2有
Step1: POST /api/v1/login → 无限爆破 → 拿到凭据
Step2: POST /api/v2/admin/export → 用爆出的凭据导出数据
```

## [5] Header降级攻击

```bash
# 用旧版本Header请求新API → 可能绕过鉴权
GET /api/v2/export HTTP/1.1
X-API-Version: 1    # 声称是v1 → 后端可能用v1的鉴权逻辑处理

Accept: application/vnd.api.v1+json  # 请求v1格式 → 走v1代码路径
```

## 自动攻击链

```
发现多版本API →
  [1] 枚举所有版本前缀 → 版本清单
  [2] 对每个端点做版本交叉请求 → 差异矩阵
  [3] Version stripping测试 → 去版本号请求
  [4] 跨版本混用测试 → v1拿token→v2越权
  [5] Header降级测试 → 旧版本header请求新API
  [6] 输出差异报告 → 标注认证差异/加密差异/数据差异
```

Related: [[red-team-persona]] [[bjwhy-after-action-review]], [[api-finder-skill]]
