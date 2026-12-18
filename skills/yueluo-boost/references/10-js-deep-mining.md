# SPA/JS 深挖工具链与正则集（未认证也能拿全量前端代码）

## 采集（三来源合流）
1. 浏览打开 SPA → F12 Sources → 下载全部 JS（含 webpack:// 目录树的 chunk）
2. 历史 JS：`waybackurls domain | grep '\.js' | sort -u`；`gau domain`；katana 爬
3. 拉所有 `.js.map`（source map 还原出原始源码目录）

## 正则集（每 JS 必跑）
```bash
# API 端点
grep -rE '(api|endpoint|baseURL|fetch|axios|\burl\b)\s*[:=(]' *.js | sort -u
# 路径片段
grep -oE '"/(api|v1|v2|admin|internal|debug|private|graphql|rest|auth|webhook|config|setup|swagger|actuator)/[^"]{0,60}"' *.js | sort -u
# 凭据/密钥
grep -rE 'Bearer|Authorization|apikey|api_?key|secret|token|credential|pass(word)?' *.js
# 内网/环境线索
grep -rE 'localhost|127\.0\.0\.1|10\.[0-9]+\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|staging|\.internal|\.local' *.js
# 云资源
grep -rE 'oss-|cos\.ap-|obs\.|s3\.|amazonaws|cloudfront|azureedge|storage\.googleapis' *.js
```

## 框架专项（指纹→字典→专项 FUZZ）
| 框架 | 指纹 | 专项目标 |
|---|---|---|
| Spring Boot | Whitelabel Error Page | /actuator/heapdump /env /mappings /druid /swagger-ui |
| ThinkPHP | thinkphp、runtime/log | runtime 日志路径、历史 RCE 路由（?s= 系） |
| Laravel | csrf-token/XSRF-TOKEN | /.env /storage/logs /telescope /horizon |
| ASP.NET | __VIEWSTATE/IIS | web.config / elmah.axd / trace.axd |
| 芋道 Yudao | /admin-api/ | admin/system/user/page、infra/file/upload |
| Next.js | __NEXT_DATA__、_next/ | /api/* SSR 端点、_next/data 拉取 |
| Nuxt | __NUXT__、_nuxt/ | /api 路由、payload 提取 |

## 认证逻辑审计（JS 里的金矿）
```javascript
// 典型可绕过模式（在 JS 中搜这些片段）
if (request.url.startsWith('http://localhost')) { headers['X-API-KEY'] = ... }
headers['X-USER-ID'] = userId                 // 直接加头即绕过授权
const isAdmin = user.role === 'admin'         // 前端判权 → 改返回体/参数绕过
if (debug) { /* 隐藏路由/后门 */ }
```
- 对每个发现的 API 端点：测未认证访问 → 401/403 → 上认证绕过套件（XFH/路径变换/方法变换）

## 工具推荐（有则用，无则按上面正则手工）
Shadow API Visualizer（Burp 被动）、Anastasis（AST+source map 重建）、jsrip（1670+ 正则）、DesJsFinder（框架识别+主动 FUZZ）、JSMon（变更监控）

## 推荐工具
- 操作流程（每次渗透必做，同上 R13.3 但更细）：下载全部 JS→四个 grep→source map 还原→懒加载 chunk 补抓→每端点测未认证
