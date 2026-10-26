---
skill: webpack-sourcemap-analysis
name: webpack-sourcemap-analysis
description: ★Webpack Chunk+Sourcemap全量分析技法 v1.0★ Anastasis/getfrontend/UnMapper 2024-2025最新工具
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# Webpack Chunk + Sourcemap 全量分析 v1.0

## 六步法

```
[1] Recon    — gau + waybackurls + katana 收集JS历史
[2] 发现     — manifest解析 + chunk hash映射 + __webpackChunk数组
[3] 收集     — 全量下载所有chunks + .map文件
[4] 重建     — sourcesContent提取 → 原始源码目录树
[5] 分析     — API/grep 密钥/端点/auth逻辑/GraphQL/内部路由
[6] 关联     — 端点×auth×permission → 越权路径图
```

## Chunk Manifest 解析

```javascript
// webpack manifest格式
{"0":"a5747ecfa92c738a5cb1","1":"7c60678d74a2757b5897",...}
// 下载: /static/js/{id}.{hash}.js

// Next.js: /_next/static/chunks/
// Vite: /assets/{name}-{hash}.js  
// Turbopack: /_next/static/chunks/[project]/
```

## Sourcemap探测

```
//# sourceMappingURL=app.js.map → 直接下载
无注释? 盲测 app.js.map, chunk-*.js.map
内联? data:application/json;base64,... → decode提取
Next.js? _next/static/chunks/*.js.map
Vite? assets/*.js.map
```

## 提取后分析

```bash
# 密钥grep
grep -rE "AKIA|eyJ|sk-|apiKey|secret|token|password|jdbc:|mongodb://|redis://" sources/

# 端点提取
grep -roE '"/[a-z]+/[a-zA-Z]+[^"]*"' sources/ | sort -u

# 路由提取 (Vue/React)
grep -rE "path:\s*['\"/][^'\"]+|route:\s*['\"/]|to:\s*['\"/]" sources/

# 鉴权逻辑
grep -rE "authoriz|authentic|permission|role|admin|guard|middleware" sources/
```

## 工具链对比 (33KB产品bundle实测)

| 工具 | 端点 | 耗时 | 误报 |
|------|------|------|------|
| Anastasis | 117 | 0.58s | 低 |
| jsluice | 89 | 0.31s | 中 |
| LinkFinder | 43 | 2.14s | 高 |

## Nuxt CVE-2025-24361 (CVSS 9.1)

Nuxt开发服务器 webpack/rspack sourcemap 跨域注入. 
攻击者 `<script src="localhost:3000/_nuxt/app.js">` → `window.webpackChunknuxt_app` → 
`Function::toString()` → 源码+sourcemap窃取. 修复: Nuxt 3.15.3+.

Related: [[api-finder-enhanced]] [[spa-frontend-conquest-skill]]
