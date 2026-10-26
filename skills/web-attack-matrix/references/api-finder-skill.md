---
skill: api-finder
name: api-finder-skill
description: API端点自动发现 v1.0 — 三源提取(JS源码+HTML响应+路径递归) + 指纹规则匹配 + 4xx/3xx路径反向利用 + 静态文件黑名单
metadata: 
  node_type: memory
  type: reference
  originSessionId: 48840a41-bf07-4063-a543-4b1e8ec901ab
---

# api-finder v1.0 — API端点自动发现

> 从 BurpAPIFinder v2.0.2 逆向提取方法论

## 核心流程

```
收到HTTP响应 → 三源提取URL → 去重→指纹匹配→入库
                                    ↓
                              命中指纹 → 标记类型/重要性/置信度
```

## 一、三源URL提取

### 1.1 JS源码提取 (最重要)
```
从每个.js响应体中提取:
  - 绝对URL: https?://[^"'\s]+
  - 相对路径: /api/[^"'\s]+
  - 模板字符串: `/api/${var}/path`
  - fetch/axios调用: fetch("/api/xxx") / axios.get("/api/xxx")
  - baseURL配置: baseURL:"/api" / baseUrl:'/v2/api'
  - import路径: import ... from "/api/xxx"
```

### 1.2 HTML响应提取
```
从HTML中提取:
  - <script src="/js/app.js">
  - <a href="/api/xxx">
  - <img src="/api/image/xxx">
  - <form action="/api/login">
  - <link href="/api/static/xxx">
  - data-url="/api/xxx"
  - @click="fetch('/api/xxx')"
```

### 1.3 路径递归发现
```
发现 /api/user → 测试:
  /api/user/list  /api/user/info  /api/user/create
  /api/user/update  /api/user/delete  /api/user/{id}
  
发现 /v2/api/ → 测试:
  /v2/api/auth  /v2/api/user  /v2/api/config
  /v2/api/dict  /v2/api/upload  /v2/api/download
```

## 二、指纹规则模型 (FingerPrintRule)

```
每条规则7个字段:
  type:       规则分类 (Swagger/Druid/Spring/Shiro/FastJson/Log4j...)
  describe:   规则描述
  isImportant: true/false (重要标记)
  accuracy:   high / medium / lower (置信度)
  Match:      keyword / regular (匹配方式)
  location:   body / urlPath / header / cookie (匹配位置)
  keyword:    匹配内容
```

## 三、4xx/3xx反向利用

```
302跳转 → Location头中的路径 = 需要认证的端点 → 记入路径库
403禁止 → 路径存在但无权限 → 触发403 Bypass
401未授权 → 路径存在需登录 → 记入路径库+尝试未授权重放
404+内容异常 → 可能是隐藏端点(返回自定义404页面非标准404)
500错误 → 后端处理了请求但报错 → 路径确认存在 → 分析报错内容
```

## 四、静态文件黑名单 (跳过不扫)

```
跳过的扩展名:
  css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot
  mp4|mp3|avi|webm|webp|pdf|doc|docx|xls|xlsx|ppt|pptx
  zip|rar|7z|tar|gz|bz2|exe|dll|so|map
```

## 五、路径库管理

```
发现路径→入库前处理:
  1. 去重 (URL+Path组合)
  2. 合并相似路径 ( /api/user/1 → /api/user/{id} )
  3. 标注来源 (JS/HTML/递归/4xx)
  4. 标注HTTP方法 (GET/POST/PUT/DELETE)
  5. 关联父路径 ( /api/user/{id} 父路径=/api/user )

查询:
  selectPathDataByUrlAndPath(host, path) → 查重
  updatePathDataByUrlAndPath(host, path) → 更新
  updatePathDataBy4xxAnd3XXAndUrl(host, path) → 记录4xx/3xx
  updatePathDataByUrlAndPathInsertCookie(host, path, cookie) → 带Cookie重试
```

## 六、Cookie/Header感知的路径发现

```
同一路径不同Cookie可能返回不同数据:
  /api/user/profile (无Cookie) → 401
  /api/user/profile (user Cookie) → 200 + 普通用户数据
  /api/user/profile (admin Cookie) → 200 + 管理员数据

自动行为:
  发现401/403 → 从凭据池取Cookie → 重放 → 记录差异
```

---

Related: [[red-team-persona]] [[three-mcp-workflow]] [[bjwhy-after-action-review]], [[api-unauthorized-testing]], [[api-version-differential-skill]], [[chain-attack-templates]]
