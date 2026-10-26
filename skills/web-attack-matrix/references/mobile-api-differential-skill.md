---
skill: mobile-api-discovery
name: mobile-api-differential-skill
description: 移动端API差异检测 v1.0 — UA切换自动对比+移动专属API前缀发现(/m//app//api/v0/)+响应diff+鉴权差异+WAF绕过+接口版本降级
metadata:
  type: reference
  originSessionId: e9177636-c531-438a-b82e-578696ecd050
---

# mobile-api-differential v1.0 — 移动端API差异检测

## 核心认知
PC端和移动端往往使用不同API。移动端API通常鉴权更弱、速率限制更松、返回更多数据。

## [1] UA切换自动对比

```bash
# 对每个发现的端点发两次: PC UA + Mobile UA → diff响应
PC="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
Mobile="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15"

curl -k -x :8080 -A "$PC" "https://example.com/api/list" > pc.json
curl -k -x :8080 -A "$Mobile" "https://example.com/api/list" > mobile.json
diff pc.json mobile.json

# 差异检查:
# 1. 响应体大小差异 >20% → 移动端返回不同数据
# 2. 字段数量差异 → 移动端可能不加select字段限制
# 3. 认证Header差异 → 移动端可能用不同的token机制
# 4. 403差异 → PC拦截但移动端不拦?
```

## [2] 移动端专属API前缀枚举

```bash
# 常见移动API前缀
/m/   /mobile/   /app/   /api/m/   /api/app/
/api/v0/   /api/v1/ (web用v2, mobile用v1)
/wap/   /h5/   /mapi/   /api-m/   /mini/

# 从JS中提取移动端API
grep -rE "(mobileApi|mApi|appApi|miniProgram|wx\.request|uni\.request)" js_files/
```

## [3] Chrome MCP Device Mode快速切换

```javascript
// emulate mobile viewport → 重新list_network_requests → 对比API差异
// 然后:
() => {
  return {
    userAgent: navigator.userAgent,
    location: location.href,
    // 小程序环境检测
    wxEnv: typeof wx !== 'undefined',
    uniEnv: typeof uni !== 'undefined',
    alipayEnv: typeof my !== 'undefined'
  };
}
```

## [4] 小程序/APP专属API挖掘

```bash
# 微信公众号/小程序通常用不同API
# 从JS提取: wx.request({url:"/api/mini/xxx"})
grep -rE "wx\.request|uni\.request|my\.request" js_files/

# 常见微信API前缀
/api/mini/ /api/wx/ /api/weapp/ /api/mp/
```

## [5] 鉴权差异自动测试

```bash
# PC端需认证 → Mobile端是否跳过?
GET /api/data  UA: PC → 401
GET /api/data  UA: Mobile → 200? ← 移动端免鉴权!

# 原因: 部分系统对移动端用了简化的鉴权逻辑
```

## 自动攻击链

```
发现目标 →
  [1] Chrome Device Mode → iPhone → 重新加载页面
  [2] list_network_requests → 提取移动端专属API
  [3] 对每个API: PC UA vs Mobile UA → diff响应
  [4] 去Cookie重放 → 检测移动端是否免鉴权
  [5] 提取小程序API → wx.request中的url → 追加测试
```

Related: [[red-team-persona]] [[api-version-differential-skill]]
