---
skill: api-finder
name: api-finder-enhanced
description: ★API端点发现增强技法 v1.0★ 基于2024-2025最新文章——Kiterunner/Anastasis/ChkApi/Swagger Jacker/4000+路径排列
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# API端点发现增强技法 v1.0

## 2024-2025最新工具矩阵

| 工具 | 用途 | 速度 | 精度 |
|------|------|------|------|
| **Kiterunner** | 路由感知API爆破 | 极快 | 高 |
| **Anastasis** | AST解析+15被动源+sourcemap重建 | 0.58s/33KB | 117端点 |
| **ChkApi** | Webpack提取+fuzz+Swagger解析 | 中 | 高 |
| **Swagger Jacker** | 4000+路径排列爆破API文档 | 快 | 中 |
| **jxscout** | Go+BuRP+Caido集成，自动prefetch chunk | 中 | 高 |
| **Arjun** | 隐藏参数发现 | 中 | 高 |
| **Nexus** (Chrome) | 100+密钥模式检测+端点提取 | 快 | 高 |

## API文档发现 — 4000+路径排列

```bash
# Dana Epp Burp扩展排列 (2024.10)
前缀: /swagger, /swagger/docs, /swagger/v1/v2/v3, /swagger/static, /swagger/ui,
       /swagger-ui, /swagger-docs, /api-docs, /api-docs/v1/v2, /apidocs,
       /api, /api/v1/v2/v3, /v1/v2/v3, /doc, /docu, /docs, /docs/swagger,
       /docs/swagger-ui, /public, /redoc
后缀: .json, .yaml, .yml, .html, /

# 递归fuzz
ffuf -u https://example.com/FUZZ -w api-wordlist.txt -recursion -recursion-depth 2
```

## Sourcemap/Webpack Chunk 提取

### 工具优先级
1. **Anastasis** — npm, AST解析, Tree-sitter→Acorn→Acorn-loose 三段fallback, 100%解析成功
2. **getfrontend** — Python, 支持Webpack/Vite/Next.js/Remix/Turbopack
3. **UnMapper** — Python3.10+, 异步, stdin pipeline兼容subfinder
4. **source-maps-downloader** — Puppeteer, 含懒加载chunk

### Chunk发现模式
```bash
# webpack chunk hash提取
grep -oE '"[0-9]+":"[a-f0-9]+"' manifest.js

# 全量下载
for id in $(seq 0 70); do
  hash=$(grep -o "\"$id\":\"[a-f0-9]*\"" manifest.js | grep -oP '[a-f0-9]{20}')
  curl -s "BASE/static/js/$id.$hash.js" -o "chunk$id.js"
done

# Vite/Next.js特殊处理
grep -oP '"/_next/static/chunks/[^"]+\.js"|"/assets/[^"]+\.js"' *.html
```

### Sourcemap探测
```bash
# 标准探测
curl -s "$JSURL.map" | head -1

# 盲测（无sourceMappingURL注释）
for f in *.js; do curl -s "$f.map" -o "$f.map"; done
```

## 命名空间枚举技法

```
发现API前缀 /bjggwhy/ → 立即枚举:
  /bjggwhy/user/        # 用户 (已发现)
  /bjggwhy/sysUser/     # 系统用户 (猜)
  /bjggwhy/whaccount/   # 文化号 (猜)
  /bjggwhy/role/        # 角色 (猜)
  /bjggwhy/admin/       # 管理 (猜)
  /bjggwhy/manage/      # 管理 (猜)
  /bjggwhy/upload/      # 上传 (猜)
  /bjggwhy/config/      # 配置 (猜)

# 逐前缀fuzz
ffuf -u https://example.com/bjggwhy/FUZZ -w api-common.txt -mc 200,403
```

## 未授权检测标准

```
GET不带Cookie → 200+code:1+有data → 未授权✓
POST空body → 200+code:1+有data → 未授权✓  
PUT/PATCH → 200 → 未授权+可写✓
DELETE → 200 → 未授权+可删✓
```

Related: [[api-finder-skill]] [[bjwhy-lessons-2026]]
