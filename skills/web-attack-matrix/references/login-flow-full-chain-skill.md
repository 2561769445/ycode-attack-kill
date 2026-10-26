---
skill: login-flow-full-chain
name: login-flow-full-chain-skill
description: 登录全链路渗透 v1.0 — 注册/登录/忘记密码/短信/MFA/会话管理 6入口全覆盖。竞态/速率/Token可预测/响应篡改/多步状态机绕过
metadata:
  type: reference
  originSessionId: e9177636-c531-438a-b82e-578696ecd050
---

# login-flow-full-chain v1.0 — 登录全链路6入口渗透

## 核心认知

**登录不是只有一个POST /login。完整的认证攻击面有6个独立入口，每个都可能独立沦陷。只测密码登录=漏了83%的攻击面。**

```
认证全链路:
  注册 → 登录 → 忘记密码 → 短信/邮箱验证 → MFA/2FA → 会话管理
   ↑       ↑        ↑            ↑            ↑          ↑
  入口1   入口2    入口3         入口4        入口5      入口6
```

## 入口1: 注册流程

```
必测:
  ① 空字段注册（用户名/密码/手机号为空）
  ② 重复注册（同一手机号/邮箱注册两次）→ 是否覆盖旧账号?
  ③ 弱密码策略（123456 / admin / 空密码是否接受）
  ④ 邀请码绕过（删inviteCode参数/置空/改为admin的邀请码）
  ⑤ 批量注册（同一IP并发50个注册 → 速率限制?）
  ⑥ 注册后自动登录 → 响应中是否泄露token?
  ⑦ 注册参数注入: username=admin&role=admin (批量赋值漏洞)
```

## 入口2: 密码登录

```
必测:
  ① 暴力破解窗口: 连续错误10/50/100次 → 多久锁定?
  ② 账号枚举: 错误响应差异 → 用户不存在 vs 密码错误
  ③ 空密码登录 → admin:空白?
  ④ 默认凭据: admin/admin123, root/root, sa/sa
  ⑤ 加密方式: 明文? MD5? SM2? → 能否绕过前端加密直发包?
```

## 入口3: 忘记密码/重置流程

```
必测:
  ① Token可预测: /reset?token=MD5(username+timestamp) 
     → 注册test用户 → 触发重置 → 分析token生成算法 → 预测admin的token
  ② Host头注入 → 重置链接指向攻击者服务器:
     POST /forgot → Host: example.com → 受害者收到含attacker.com的重置链接
  ③ Token未失效: 用过的重置token → 再次使用 → 是否仍有效?
  ④ Token泄露: 重置token是否出现在URL/Referer/JS/页面源码?
  ⑤ 无速率限制: 连续发100个重置请求 → 短信轰炸
  ⑥ 响应差异: 存在的用户 vs 不存在的用户 → 账号枚举
```

## 入口4: 短信/邮箱验证码

```
必测:
  ① 验证码可爆破: 4-6位数字 → 0000-9999 → 无尝试次数限制?
  ② 验证码复用: 同一验证码用两次 → 是否失效?
  ③ 验证码不绑定: 用户A的验证码给用户B用 → 是否跨用户?
  ④ 并发绕过: HTTP/2 single-packet → 同时发N个不同验证码 → 其中一个正确就过
  ⑤ 响应泄露: 错误响应中是否包含正确验证码? (debug模式)
  ⑥ 空验证码: 删code参数 → 是否直接通过?
```

## 入口5: MFA/2FA绕过

```
必测:
  ① 直接访问: 登录一半 → 直接访问/dashboard → 跳过MFA?
  ② 响应篡改: Burp改 {"mfa_required":true} → {"mfa_required":false}
  ③ 状态码篡改: 302跳MFA页 → 改200 → 渲染已登录后台
  ④ 旧Session复用: MFA前拿到session → MFA后换session? 旧session仍有效?
  ⑤ MFA暴力: TOTP 6位数字 → 30秒窗口 → 无限尝试? (HackerOne真实案例)
```

## 入口6: 会话管理

```
必测:
  ① 登出后Session仍有效 → 重放旧cookie
  ② 密码修改后旧Session不失效 → 多设备同时登录
  ③ Session固定: 登录前给的JSESSIONID → 登录后不变 → 攻击者预先植入
  ④ 并发登录: 同一账号从两个IP同时登录 → 是否允许?
  ⑤ 长期有效: JWT无exp / Session永不过期
  ⑥ Cookie属性缺失: HttpOnly/Secure/SameSite/Prefix
```

## 自动化检测流程

```
发现登录页 → Chrome自动表单检测JS →
  ├─ [并行] 入口1-6 全部启动
  ├─ [并行] Rate Limit测试 (Turbo Intruder 50并发)
  ├─ [并行] Token可预测性分析
  └─ [结果] 自动汇总6入口发现 → 输出攻击路径
```

## 验收标准

| 信号 | 判定 |
|------|------|
| 注册时role参数可控 | ✅ 批量赋值→管理员注册 |
| 重置token可预测 | ✅ 任意账户密码重置 |
| 验证码可爆破(无速率限制) | ✅ 短信/邮箱验证绕过 |
| 改响应绕过MFA | ✅ MFA形同虚设 |
| Host头注入重置链接 | ✅ 社工拿token |
| 登出后Session仍有效 | ✅ 会话固定/未失效 |

Related: [[red-team-persona]] [[login-brute-captcha-v2-skill]]
