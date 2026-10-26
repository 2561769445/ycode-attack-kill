---
name: active-framework-detection
description: ★主动框架探测矩阵 — 40+框架/CMS专属探测端点/请求/响应特征。发几个请求就确认是什么框架，指纹库有没有都能打。
metadata: 
  node_type: memory
  type: reference
  category: methodology
  priority: P0
  originSessionId: 6c0b3da1-a1c3-490d-a0e6-394e71803e27
---

# 主动框架探测矩阵 v1.0

核心: 发特定请求→根据响应特征确认框架身份→加载该框架所有CVE→指纹库有没有都能打

## Java生态

| 框架 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **Shiro** | `Cookie: rememberMe=1` | Set-Cookie含`rememberMe=deleteMe` | 100%确定 |
| **Spring Boot** | `GET /actuator/health` | `{"status":"UP"}` | 确定 |
| **Spring Boot** | `GET /error` 带异常参数 | 返回Spring Boot白页错误 | 确定 |
| **Spring Cloud Gateway** | `GET /actuator/gateway/routes` | 返回路由列表JSON | 确定 |
| **Fastjson** | `POST {"@type":"java.lang.Object"}` | 含autoType错误或正常解析 | 高概率 |
| **Jackson** | `POST {"@class":"java.lang.Object"}` | 含polymorphic错误 | 高概率 |
| **Struts2** | `GET /xxx.action` 或 `/xxx.do` | 返回action处理结果(非404) | 确定 |
| **Struts2** | `GET /?debug=browser` | 打开DebugBrowser | 确定(dev模式) |
| **WebLogic** | `GET /console/login/LoginForm.jsp` | WebLogic控制台登录页 | 确定 |
| **WebLogic** | `GET /wls-wsat/CoordinatorPortType` | WebLogic WS-AT端点 | 确定 |
| **Tomcat** | `Server: Apache-Coyote/1.1` | 响应头 | 确定 |
| **Tomcat** | `GET /manager/html` | 401弹窗(默认) | 确定 |
| **JBoss/WildFly** | `GET /` → 看Server头 | `Server: JBoss` 或 `WildFly` | 确定 |
| **JBoss** | `GET /web-console/` | JBoss控制台 | 确定(旧版) |
| **Jenkins** | `GET /jenkins/login` | Jenkins登录页 | 确定 |
| **Solr** | `GET /solr/` | Solr管理界面 | 确定 |
| **Elasticsearch** | `GET /_cluster/health` | JSON含cluster_name | 确定 |
| **Apache OFBiz** | `GET /webtools/control/main` | OFBiz后台 | 确定 |

## PHP生态

| 框架 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **ThinkPHP** | `GET /` → 看页面底部 | `ThinkPHP` 版权+版本号 | 确定 |
| **ThinkPHP** | `GET /index.php?s=admin` | 特定路由格式 | 高概率 |
| **Laravel** | `Set-Cookie: laravel_session=` | 响应头 | 确定 |
| **Laravel** | `GET /.env` | `APP_NAME=Laravel` | 确定(泄露时) |
| **Symfony** | `GET /_profiler` | 调试工具栏HTML | 确定(dev) |
| **Symfony** | `Set-Cookie: PHPSESSID=` + 特定格式 | 配合其他特征 | 中概率 |
| **Yii** | `GET /gii/` | Gii代码生成器 | 确定(dev) |
| **Yii** | `Set-Cookie: _csrf=` | Cookie含_csrf | 高概率 |
| **WordPress** | `GET /wp-json/wp/v2/users` | REST API JSON | 确定 |
| **WordPress** | `GET /wp-admin/` | WordPress登录页 | 确定 |
| **WordPress** | `GET /xmlrpc.php` | `XML-RPC server accepts POST requests only` | 确定 |
| **Drupal** | `GET /user/login` | Drupal登录页 | 确定 |
| **Drupal** | `X-Drupal-Cache` 或 `X-Generator: Drupal` | 响应头 | 确定 |
| **Joomla** | `GET /administrator/` | Joomla后台登录 | 确定 |
| **Joomla** | `GET /administrator/manifests/files/joomla.xml` | XML含版本号 | 确定+版本 |
| **Magento** | `GET /admin` → 跳转 | Magento后台 | 确定 |
| **Magento** | `Set-Cookie: admin=` | 后台Cookie | 确定 |
| **CodeIgniter** | `GET /index.php/welcome` | 默认欢迎页面 | 中概率 |
| **CakePHP** | `GET /` → 看CSS/JS路径 | `/css/cake.css` | 中概率 |

## 中国CMS/OA生态

| 产品 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **致远OA** | `GET /seeyon/main.do` | 致远登录页 | 确定 |
| **致远OA** | `GET /seeyon/rest/` | 致远REST API | 确定 |
| **泛微OA** | `GET /weaver/` | 泛微登录页 | 确定 |
| **泛微OA** | `GET /weaver/weaver.file` | 泛微特征文件 | 确定 |
| **用友NC** | `GET /yyoa/` | 用友OA | 确定 |
| **用友NC** | `GET /servlet/~` | 用友Servlet | 确定 |
| **用友U8** | `GET /u8cloud/` | 用友U8 Cloud | 确定 |
| **通达OA** | `GET /general/` | 通达特征目录 | 确定 |
| **通达OA** | `GET /ispirit/login.php` | 通达登录 | 确定 |
| **万户OA** | `GET /defaultroot/` | 万户特征目录 | 确定 |
| **万户OA** | `GET /emobile/` | 万户移动端 | 确定 |
| **蓝凌OA** | `GET /sys/webservice/` | 蓝凌WebService | 确定 |
| **若依(RuoYi)** | `GET /login` → 看页面title | `若依` | 确定 |
| **若依(RuoYi)** | `GET /prod-api/` | 若依API | 确定 |
| **JeecgBoot** | `GET /jmreport/` | 积木报表 | 确定 |
| **JeecgBoot** | `GET /jeecg-boot/` | Jeecg路径 | 确定 |
| **帆软FineReport** | `GET /webroot/decision/login` | 帆软登录 | 确定 |
| **帆软FineBI** | `GET /webroot/decision/` | 帆软特征 | 确定 |
| **金蝶** | `GET /k3cloud/` | 金蝶Cloud | 确定 |
| **深信服SSL VPN** | `GET /por/login_psw.csp` | 深信服VPN登录 | 确定 |
| **奇安信** | `GET /cestore/` | 奇安信特征 | 中概率 |
| **天融信** | `GET /cgi-bin/login` | 天融信登录 | 中概率 |
| **齐治堡垒机** | `GET /login` → 看title | `齐治` | 确定 |

## Python生态

| 框架 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **Django** | `GET /admin/` | Django管理界面 | 确定 |
| **Django** | `Set-Cookie: csrftoken=` | Django CSRF保护 | 高概率 |
| **Django** | `GET /` → DEBUG页面 | `Page not found` + Django traceback | 确定(debug) |
| **Flask** | `GET /` → 触发错误 | Werkzeug Debugger | 确定(debug) |
| **Flask** | `Server: Werkzeug/` | 响应头 | 确定(dev) |
| **FastAPI** | `GET /docs` | Swagger UI | 确定 |
| **FastAPI** | `GET /openapi.json` | OpenAPI JSON | 确定 |
| **Streamlit** | `GET /` → 看页面结构 | Streamlit特征HTML | 高概率 |
| **Gradio** | `GET /` → 看页面结构 | Gradio特征HTML | 高概率 |

## Node.js生态

| 框架 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **Express** | `X-Powered-By: Express` | 响应头 | 确定 |
| **Next.js** | `GET /_next/static/` | Next.js静态资源 | 确定 |
| **Next.js** | `GET /` → 看`__NEXT_DATA__` | Next.js数据注入 | 确定 |
| **Nuxt** | `GET /` → 看`window.__NUXT__` | Nuxt.js注入 | 确定 |
| **NestJS** | `GET /` → 看响应体 | NestJS默认响应格式 | 中概率 |
| **Strapi** | `GET /admin` | Strapi管理后台 | 确定 |
| **Ghost** | `GET /ghost/` | Ghost管理后台 | 确定 |

## .NET生态

| 框架 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **example.com** | `X-AspNet-Version:` 或 `X-Powered-By: example.com` | 响应头 | 确定 |
| **example.com MVC** | `GET /Home/` 或 `/Account/` | MVC路由 | 高概率 |
| **SharePoint** | `GET /_layouts/` | SharePoint特征路径 | 确定 |
| **Exchange** | `GET /owa/` | Outlook Web Access | 确定 |
| **Exchange** | `GET /ecp/` | Exchange控制面板 | 确定 |
| **Sitecore** | `GET /sitecore/` | Sitecore管理 | 确定 |
| **IIS** | `Server: Microsoft-IIS/` | 响应头 | 确定 |

## 中间件/DevOps

| 产品 | 探测方式 | 响应特征 | 确认 |
|------|---------|---------|------|
| **Nginx** | `Server: nginx/` | 响应头 | 确定 |
| **Apache** | `Server: Apache/` | 响应头 | 确定 |
| **Nacos** | `GET /nacos/v1/auth/users?pageNo=1&pageSize=9` | JSON含username列表 | 确定+未授权 |
| **Druid** | `GET /druid/index.html` | Druid监控首页 | 确定 |
| **Druid** | `GET /druid/websession.json` | Session列表JSON | 确定+未授权 |
| **Swagger** | `GET /swagger-ui.html` | Swagger UI | 确定 |
| **Swagger** | `GET /v2/api-docs` | Swagger 2.0 JSON | 确定 |
| **Swagger** | `GET /v3/api-docs` | OpenAPI 3.0 JSON | 确定 |
| **xxl-job** | `GET /xxl-job-admin/login` | xxl-job登录页 | 确定 |
| **Kubernetes** | `GET /api/v1/namespaces` | K8s API响应 | 确定(暴露时) |
| **Docker API** | `GET /version` | Docker API JSON | 确定(2375/2376) |
| **Kibana** | `GET /app/kibana` | Kibana页面 | 确定 |
| **Grafana** | `GET /login` | Grafana登录 | 确定 |
| **Prometheus** | `GET /graph` | Prometheus UI | 确定 |
| **Jenkins** | `GET /login` | Jenkins登录页 | 确定 |
| **GitLab** | `GET /users/sign_in` | GitLab登录 | 确定 |
| **Confluence** | `GET /login.action` | Confluence登录 | 确定 |
| **Jira** | `GET /login.jsp` | Jira登录 | 确定 |
| **SonarQube** | `GET /sessions/new` | SonarQube登录 | 确定 |

## 探测逻辑

```
对每个目标:
1. 看响应头Server/X-Powered-By → 快速推断
2. 并行发20个最常见的框架探测请求
3. 根据响应特征确定框架身份
4. 确定框架后→搜CVE→加载PoC
5. 发现漏洞后→提取指纹特征→回写指纹库(enrich_fingerprints.py)
```

核心: 不需要指纹库预先知道这是什么。主动发请求→根据响应判断→确定框架→加载该框架所有CVE。
