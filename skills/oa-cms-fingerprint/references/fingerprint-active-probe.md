---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# 主动指纹识别 v1.0

## 被动vs主动

| 维度 | 被动 | 主动 |
|------|------|------|
| 方式 | 看响应body/title/header | 发特定路径请求 |
| 优势 | 不触碰目标 | 识别更精准 |
| 盲区 | JS渲染页面 | 需要发请求 |
| 实战 | T-0秒先用被动 | P0阶段追加主动 |

## 主动路径探测清单 (40+204=244个，v2.0 xray PoC增强)

> v2.0新增: 204条xray YAML PoC指纹 (来源:C:\Users\Administrator\Downloads\pocs_zip_extract)
> 覆盖: 摄像头/打印机/云基础设施/安全设备/国产OA/数据库/DevOps全品类

### 🆕 xray PoC指纹 — IoT/摄像头 (20条)
```
/hikvision/                           → 海康威视
/admin/                               → 大华IPC (GET+POST双方法)
/portal/                              → Hikvision iVMS
/ISAPI/Security/sessionLogin          → Hikvision ISAPI
/RPC2_Login                           → Dahua RPC2
/cgi-bin/maintenance.cgi              → Dahua CGI
/goform/formLogin                     → Dahua Goform
/cgi-bin/cgicSystem                   → Ruijie 路由器
/userLogin.asp                        → Ruijie 登录
/login.cgi                            → 通用网络设备
/cgi-bin/login.cgi                    → Zyxel USG / 华为
/login.php                            → Zyxel / 通用
/home/login.html                      → 飞鱼星
/userlogin.html                       → H3C
/ui/login                             → VMware ESXi
/portal/faces/login                   → VMware vCenter
```

### 🆕 xray PoC指纹 — OA系统 (15条)  
```
/seeyon/main.do                       → 致远OA (GET弱口令检测)
/seeyon/rest/ofs/auth/login.jpg       → 致远REST
/ecology/login/Login.jsp              → 泛微E-cology (POST)
/portal/portal/Login.jsp              → 泛微Portal
/login/Login.jsp                      → 泛微通用
/emobile/emp/index.jsp                → 泛微移动端
/webroot/decision/login               → 帆软FineBI
/decision/login                       → 帆软Report
/seeyon/thirdpartyController.do       → 致远第三方
/seeyon/ajax.do                       → 致远AJAX (文件上传检测)
/wui/index.html                       → 致远WUI
/ekp/sys/login                        → 蓝凌EKP
/wui/theme/                           → 致远WUI皮肤 (信息泄露)
```

### 🆕 xray PoC指纹 — 云/DevOps (10条)
```
/api/users                            → Harbor 用户枚举 (未授权)
/api/v2.0/systeminfo                  → Harbor 系统信息
/kubepi/api/v1/sessions               → Fit2Cloud KubePi (POST弱口令)
/kuboard-api/user/login               → Kuboard (POST)
/ui/login                             → MinIO (POST)
/minio/admin/v3/keys                  → MinIO API
/service/rest/v1/status               → Sonatype Nexus
/j_acegi_security_check               → Jenkins (POST弱口令)
/login                                → Kibana / Grafana (GET)
/gitea/user/login                     → Gitea (GET)
```

### 🆕 xray PoC指纹 — 安全设备 (10条)
```
/tmui/login.jsp                       → F5 BIG-IP TMUI
/login.xhtml                          → Citrix ADC
/vpn/portal/scripts/vpn.js            → Fortinet VPN
/remote/login                         → 天融信Topsec VPN
/userLogin/                           → 山石HSA
/login                                → 网神SecGate / 多种安全设备
```

### 🆕 xray PoC指纹 — 打印机/IoT (15条)
```
/startwlm/Start_WLM.html              → Brother 打印机
/hpm/setusercheck.htm                 → Samsung 打印机
/art/                                 → Fuji Xerox 打印机
/crtstb/crtstb.html                   → Synology DSM
/emby/System/Info                     → Emby媒体服务器
/login.html                           → Brother / 打印机通用
/wcdp/login                           → wdCP面板
/adminer.php                          → Adminer数据库管理
/index.php?s=/admin/login/login       → ThinkCMF
```

### 🆕 信息泄露指纹 (38条)
```
/.svn/entries                         → SVN泄露 (文件/目录列表)
/.svn/wc.db                           → SVN SQLite数据库泄露
/.git/config                          → Git配置泄露
/.env                                 → Laravel环境变量
/.DS_Store                            → macOS Finder文件
/WEB-INF/web.xml                      → Java Web配置
/web.config                           → ASP.NET配置
/server-status                        → Apache状态页
/.env.example                         → 示例配置
/.env.backup                          → 环境变量备份
/.env.local                           → 本地环境变量
/.gitignore                           → Git忽略规则
/config.json                          → 配置文件
/key.txt                              → 密钥文件
/nohup.out                            → 后台运行日志
/logs/                                → 日志目录(bzip2/tar/zip/rar/7z)
/data/backup/                         → 数据库备份(.sql/.tar.gz/.zip)
/backup/                              → 备份文件
/tmp/                                 → 临时文件
/debug/                               → 调试信息
/test/                                → 测试环境
/install/                             → 安装文件残留
```

### 🆕 xray PoC指纹 — 数据库/中间件 (10条)
```
/api/v1/login                         → ClickHouse HTTP接口
/redis/                               → Redis-Commander管理端
/login.jsp                            → ActiveMQ管理控制台
/webconsole/Admin.html               → JBoss JMX (POST)
/console/login/LoginForm.jsp         → Oracle WebLogic
/admin/login                          → Apache Kylin
/cluster/app/application              → Apache Hadoop YARN
/mindsdb/                             → MindsDB
/supervisord/                         → Supervisor进程管理
```

### OA系统路径
```
/seeyon/                  → 致远OA
/sys/ui/extend/           → 蓝凌OA
/default/js/act/login.js  → 蓝盾防火墙
/GNRemote.dll             → 用友畅捷通
/build/passport/          → 泛微E-cology10
/App_Themes/Login         → 蓝凌OA
```

### 安全产品路径
```
/LogInOut.php             → 深信服防火墙
/cgi-bin/login.cgi        → 深信服MIG
/css/lsec/login.css       → 网神SecGate
/pisces/login/            → 绿盟日志审计
/js/p/login.js            → 天玥运维安全网关
```

### 运维管理路径
```
/admin/                   → 通用后台
/druid/                   → 阿里Druid监控
/actuator/                → Spring Boot
/swagger-ui.html          → Swagger API
/console/                 → 管理控制台
/phpmyadmin/              → phpMyAdmin
```

### 网络设备路径
```
/cgi-bin/luci             → OpenWrt/锐捷
/home/login.html          → 飞鱼星路由器
/userlogin.html           → 华为设备
```

### 面板/建站路径
```
/example.com                    → 宝塔面板
/wp-admin/                → WordPress
/administrator/           → Joomla
/user-login               → Drupal
```

## 错误页指纹

```
404 → 特征分析: 框架名/版本号/服务器路径
403 → Nginx/Apache/IIS 默认403页
500 → 错误堆栈泄露框架+数据库类型
502 → 反向代理信息泄露
```

## 主动探测流程

```
T-0被动指纹(840条) → 命中?
  ├─ 是 → 确认系统 → 触发攻击链
  └─ 否 → 追加主动探测:
         ├─ 发40常用路径HEAD请求
         ├─ 分析非200响应特征
         ├─ 匹配错误页指纹
         └─ 追加新指纹到库
```

## 信号表

| 被动未命中 | 主动探测 |
|-----------|---------|
| body无特征 | 发40路径HEAD |
| title无特征 | 触发404/403错误页分析 |
| 返回非200 | 匹配错误页指纹库 |
| 发现新系统 | 提取特征→追加指纹库 |
| 目标无被动指纹 | httpx-tech-detect+WhatWeb+Wappalyzer三工具交叉确认 |
| 错误页含特征 | 匹配404/500指纹库→确认框架版本 |
| API返回200但空页面 | DesJsFinder框架识别+SPA路由遍历 |

---

## 主动探测路径深度扩展 (200+路径)

### OA协同办公 (50条)
```
/seeyon/                  → 致远OA
/seeyon/index.jsp        → 致远登录
/seeyon/thirdparty/      → 致远第三方
/wui/                    → 致远WUI
/portal/                 → 泛微门户
/portal/index.jsp        → 泛微登录
/portal/pt/skin/         → 泛微皮肤
/oa/                     → 通用OA
/oa/login/               → OA登录
/sys/ui/extend/          → 蓝凌OA
/sys/webservice/         → 蓝凌WebService
/ekp/                    → 蓝凌EKP
/default/js/act/login.js → 蓝盾防火墙
/GNRemote.dll            → 用友畅捷通
/ufgov/                  → 用友政务
/yy/                     → 用友移动
/yy/ext/                 → 用友扩展
/register                → 用友注册
/seeyon/rest/            → 致远REST API
/seeyon/ajax.do          → 致远AJAX
/ecology/                → 泛微ecology
/cloud/                  → 云OA
/cloud/portal/           → 云OA门户
/emobile/                → 致远移动端
/emobile/emCommon/       → 致远移动通用
/NCCloud/                → 用友NC Cloud
/nc/                     → 用友NC
/console/login/Login.jsp → 用友NC控制台
/uapws/                  → 用友UAP
/yyoa/                   → 用友OA
/yyoa/ext/               → 用友OA扩展
/OA/                     → 红帆OA
/OASYS/                  → 红帆OASYS
/iOffice/                → 红帆iOffice
/SunOA/                  → 万户OA
/defaultroot/            → 万户默认
/diaowen/                → 致远表单
/taskcenter/             → 任务中心
/workflow/               → 工作流
/bpm/                    → 流程引擎
/zh-cn/                  → 中文环境
/hrm/                    → HR管理
/cpt/                    → 报表
/do/                     → 流程任务
/business/               → 业务系统
/build/passport/         → 泛微E-cology10
/App_Themes/Login        → 蓝凌OA
```

### 安全产品 (40条)
```
/LogInOut.php             → 深信服防火墙
/cgi-bin/login.cgi        → 深信服MIG
/css/lsec/login.css       → 网神SecGate
/pisces/login/            → 绿盟日志审计
/js/p/login.js            → 天玥运维审计
/audit/                   → 堡垒机
/fort/                    → Fortinet
/Security/                → 安全设备
/vpn/                     → VPN入口
/sslvpn/                  → SSL VPN
/remote/login             → 远程接入
/plogin/                  → 深信服
/templates/               → 页面模板
/theme/                   → UI主题
/language/                → 语言包
/cert/                    → 证书
/ngx/                     → 防火墙
/fw/                      → 防火墙
/waf/                     → WAF管理
/dlp/                     → 数据防泄漏
/edr/                     → 终端检测
/siem/                    → 安全事件
/soc/                     → 安全运营
/nac/                     → 准入控制
/iam/                     → 身份管理
/ids/                     → 入侵检测
/ips/                     → 入侵防御
/utm/                     → 统一威胁管理
/sg/                      → 安全网关
/epsec/                   → 终端安全
/vGate/                   → 虚拟化安全
/ksa/                     → 堡垒机
/nf/                      → 下一代防火墙
/tsec/                    → 天融信
/topsec/                  → 天融信
/dptech/                  → 迪普科技
/nsfocus/                 → 绿盟
/360/                     → 360
/qianxin/                 → 奇安信
/chaitin/                 → 长亭
```

### 运维管理 (50条)
```
/admin/                   → 通用后台
/druid/                   → 阿里Druid
/actuator/                → Spring Boot
/actuator/health          → 健康检查
/actuator/env             → 环境变量
/actuator/heapdump        → 堆转储
/actuator/mappings         → 端点映射
/actuator/beans           → Bean列表
/swagger-ui.html          → Swagger
/swagger-resources        → Swagger资源
/v2/api-docs              → API文档
/v3/api-docs              → OpenAPI 3
/console/                 → 管理控制台
/console/login            → 控制台登录
/jmx-console/             → JBoss JMX
/admin-console/           → 管理控制台
/webadmin/                → 网页管理
/manager/                 → 管理器
/manager/html             → Tomcat管理
/status/                  → 状态页
/health/                  → 健康页
/info/                    → 信息页
/metrics/                 → 监控指标
/prometheus/              → Prometheus
/grafana/                 → Grafana
/kibana/                  → Kibana
/elasticsearch/           → ES
/logstash/                → Logstash
/rabbitmq/                → RabbitMQ
/zookeeper/               → ZK
/eureka/                  → Eureka
/nacos/                   → Nacos
/nacos/v1/ns/service/list → Nacos服务列表
/sentinel/                → Sentinel
/dubbo/                   → Dubbo
/rocketmq/                → RocketMQ
/xxl-job/                 → XXL-JOB
/phpmyadmin/              → phpMyAdmin
/adminer/                 → Adminer
/pgadmin/                 → pgAdmin
/sqlpad/                  → SQLPad
/redis/                   → Redis管理
/kafka/                   → Kafka
/mongo-express/           → MongoDB UI
/zentao/                  → 禅道
/jira/                    → Jira
/confluence/              → Confluence
/gitlab/                  → GitLab
/jenkins/                 → Jenkins
/sonarqube/               → SonarQube
```

### 网络设备 (30条)
```
/cgi-bin/luci             → OpenWrt/锐捷
/home/login.html          → 飞鱼星路由器
/userlogin.html           → 华为设备
/login.cgi                → 通用登录
/webmain/                 → H3C/Cisco
/web/                     → 通用Web管理
/sys/                     → 系统管理
/diag/                    → 诊断
/tools/                   → 工具
/cgi-bin/                 → CGI入口
/portal/                  → 华为Portal
/logon/                   → 准入登录
/bauth/                   → 认证
/auth/                    → 认证
/logout/                  → 登出
/selfservice/             → 自助服务
/wlan/                    → 无线管理
/ac/                      → AC管理
/ap/                      → AP管理
/dhcp/                    → DHCP
/dns/                     → DNS
/nat/                     → NAT
/firewall/                → 防火墙配置
/vpn_config/              → VPN配置
/routing/                 → 路由
/switch/                  → 交换机
/snmp/                    → SNMP
/ntp/                     → 时间同步
/rest/                    → REST API
/graph/                   → 流量图
```

### 面板/建站/CMS (40条)
```
/example.com                    → 宝塔面板
/wp-admin/                → WordPress
/wp-content/              → WP资源
/wp-includes/             → WP核心
/administrator/            → Joomla
/user-login               → Drupal
/modules/                 → Drupal模块
/sites/                   → Drupal站点
/thinkphp/                → ThinkPHP
/index.php                → PHP通用
/install/                 → 安装页
/setup/                   → 安装
/update/                  → 更新
/upgrade/                 → 升级
/config/                  → 配置
/cache/                   → 缓存
/upload/                  → 上传目录
/uploads/                 → 上传
/files/                   → 文件
/attachment/              → 附件
/assets/                  → 资源
/static/                  → 静态
/public/                  → 公共
/storage/                 → 存储
/backup/                  → 备份
/bak/                     → 备份
/db/                      → 数据库
/sql/                     → SQL
/data/                    → 数据
/tmp/                     → 临时
/temp/                    → 临时
/log/                     → 日志
/logs/                    → 日志
/debug/                   → 调试
/test/                    → 测试
/api/                     → API
/rest/api                 → REST
/soap/                    → SOAP
/graphql/                 → GraphQL
/rpc/                     → RPC
```

## 404页面指纹库

### 各框架/服务器默认404特征
| 系统 | 404特征文字 | 识别确定性 |
|------|------------|-----------|
| Spring Boot | Whitelabel Error Page | ⭐⭐⭐⭐⭐ |
| Tomcat | Apache Tomcat/{version} | ⭐⭐⭐⭐⭐ |
| Nginx | nginx/{version} | ⭐⭐⭐⭐⭐ |
| IIS 6 | The page cannot be found | ⭐⭐⭐⭐⭐ |
| IIS 7+ | IIS {version} Detailed Error | ⭐⭐⭐⭐⭐ |
| ThinkPHP | ThinkPHP {version} | ⭐⭐⭐⭐⭐ |
| Laravel | Laravel {version} | ⭐⭐⭐⭐ |
| example.com | Server Error in '/' Application | ⭐⭐⭐⭐⭐ |
| WebLogic | BEA WebLogic Server | ⭐⭐⭐⭐⭐ |
| JBoss | JBoss Web/{version} | ⭐⭐⭐⭐⭐ |
| Jetty | Jetty({version}) | ⭐⭐⭐⭐ |
| Resin | Resin/{version} | ⭐⭐⭐⭐ |
| Node.js Express | Cannot GET /path | ⭐⭐⭐⭐ |
| Python Flask | Not Found - Flask | ⭐⭐⭐⭐ |
| Python Django | Django: 404 Page Not Found | ⭐⭐⭐⭐ |
| PHP (默认) | File not found. | ⭐⭐⭐ |
| Apache | 404 Not Found - Apache | ⭐⭐⭐⭐⭐ |
| Caddy | 404 Not Found - Caddy | ⭐⭐⭐⭐⭐ |
| OpenResty | 404 Not Found - OpenResty | ⭐⭐⭐⭐ |
| Varnish | 404 - Varnish Cache | ⭐⭐⭐⭐ |
| 宝塔 | 404 - 宝塔面板 | ⭐⭐⭐⭐ |
| 通达OA | 404 Not Found - OA | ⭐⭐⭐ |
| 泛微 | 404 - 泛微 | ⭐⭐⭐ |

### 404页面隐藏信息提取
```bash
# 分析404页源码
curl -s http://example.com/nonexistent | grep -E "(framework|version|powered|server|engine)"
curl -s http://example.com/nonexistent | grep -oP '(?<=path=")[^"]+'

# 404页面常见泄露
# - 物理路径: /home/www/...
# - 框架版本号: Spring 5.3.20, Tomcat 9.0.62
# - 服务器信息: Server: nginx/1.20.1
# - 数据库类型: MySQL, PostgreSQL, MSSQL
# - 内部组件名: controller/service/mapper
```

## 500错误堆栈分析

### 堆栈信息提取
```bash
# 触发500错误
curl -v http://example.com/?id='
curl -v http://example.com/api/v1/users/abc
curl -v -X POST http://example.com/api/login -d '{"user":null}'

# 典型500泄露
# Java: java.lang.RuntimeException: ...
# PHP: Fatal error: Uncaught PDOException: ...
# Python: Traceback (most recent call last):
# .NET: at System.Web.HttpRuntime.ProcessRequest
# Node: TypeError: Cannot read property 'x' of undefined

# 利用500提取信息
curl -s http://example.com/api/v1/users/abc | grep -oP '(?<=at )[^)]+'  # Java堆栈
curl -s http://example.com/?id=' | grep -oP '(?<=/var/www/html/)[^"]+'  # PHP路径
```

### 框架特定500触发技巧
```bash
# Spring Boot: 触发Whitelabel Error Page
curl -v http://example.com/actuator/env?test
curl -v http://example.com/error?test
curl -v -X POST http://example.com/api/v1/users -H "Content-Type: application/json" -d '{invalid json}'

# ThinkPHP: 触发调试页面
curl http://example.com/index.php?s=index/\think\app/invokefunction
curl http://example.com/?a=test&b=test  # 参数不匹配触发报错

# example.com: 触发黄色报错
curl -v http://example.com/?id='
curl -v http://example.com/trace.axd
curl -v http://example.com/elmah.axd

# PHP原生: 触发错误信息
curl http://example.com/test.php
curl http://example.com/index.php?test=test  # 未定义数组索引

# Django: 触发DEBUG页面
curl http://example.com/admin/
curl http://example.com/settings/
```

## WhatWeb实战用法

### 基础命令
```bash
# 单目标识别
whatweb https://example.com

# 仅识别插件列表
whatweb https://example.com --list-plugins 2>/dev/null | grep -i "cms\|wp\|joomla\|drupal"

# 详细输出
whatweb https://example.com -v

# 批量扫描
whatweb -i alive_urls.txt -o whatweb_results.txt --log-json whatweb.json

# 自定义User-Agent
whatweb https://example.com -U "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# 认证
whatweb https://example.com --cookie "session=xxx"
whatweb https://example.com --header "Authorization: Bearer xxx"

# 输出格式
whatweb https://example.com --log-verbose verbose.txt
whatweb https://example.com --log-xml result.xml
whatweb https://example.com --log-sql result.db  # 直接入sqlite库
```

### 插件分类体系
```bash
# 插件筛选使用
whatweb https://example.com | grep -iE "wordpress|joomla|drupal|thinkphp|laravel"
whatweb https://example.com | grep -iE "apache|nginx|iis|tomcat"
whatweb https://example.com | grep -iE "jquery|vue|react|angular|bootstrap"
whatweb https://example.com | grep -iE "php|asp|jsp|python|ruby"

# 常用插件组
# CMS: wordpress, joomla, drupal, magento, shopex, discuz, dedecms
# 框架: thinkphp, laravel, symfony, rails, django, spring
# 服务器: apache, nginx, iis, tomcat, lighttpd, caddy
# JS库: jquery, vue, react, angular, express, nextjs, nuxtjs
# 数据库: mysql, postgresql, mongodb, redis, elasticsearch
```

### 实战输出解读
```
# 典型输出
http://example.com [200 OK] Apache[2.4.41], PHP[7.4.33], JQuery[3.5.1], 
WordPress[5.8.3], MySQL, X-Powered-By[PHP/7.4.33]

# → 服务器: Apache 2.4.41
# → 语言: PHP 7.4.33
# → CMS: WordPress 5.8.3 (已知CVE)
# → JS: JQuery 3.5.1
# → DB: MySQL
```

## Nuclei技术对比 — 主动指纹识别

### 内置技术识别模板
```bash
# Nuclei技术检测
nuclei -l alive.txt -t ~/nuclei-templates/technologies/ -o tech_results.txt

# 分类模板
# 操作系统识别: os-detection/
# 框架识别: frameworks/
# 面板识别: panels/
# CMS识别: cms/
# 中间件识别: middleware/
# 云服务识别: cloud/

# 典型输出
[tech-detect] http://example.com [nginx] [nginx/1.20.1]
[tech-detect] http://example.com [php] [php/7.4.33]
[tech-detect] http://example.com [wordpress]
[tech-detect] http://example.com [mysql]
```

### WhatWeb vs Wappalyzer vs Nuclei对比

| 维度 | WhatWeb | Wappalyzer | Nuclei tech-detect |
|------|---------|-----------|--------------------|
| 指纹库 | 1800+插件 | 1100+技术 | 800+模板(Nuclei生态) |
| 工作原理 | HTTP响应+Header+Body+Cookie | HTTP+JS+Meta+DOM | YAML模板匹配 |
| 运行方式 | CLI | 浏览器插件/CLI/API | CLI |
| 批量能力 | 强(内置) | 弱(插件单页) | 强(可管道) |
| 主动扫描 | 是 | 被动监听为主 | 主动发包 |
| 响应头解析 | ⭐⭐⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐ |
| JS特征解析 | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐ |
| 错误页分析 | ⭐⭐⭐⭐ | ⭐⭐ | ⭐⭐⭐ |
| 自定义扩展 | Ruby插件 | API扩展 | YAML模板 |
| 误报率 | 中等 | 低 | 中低 |
| 速度 | 快(单目标<1s) | 快(被动) | 较快(并发) |
| 社区维护 | 活跃 | 活跃 | 非常活跃(Nuclei生态) |

**实战推荐策略：**
```
T-0秒 → Wappalyzer(浏览器被动) + httpx-tech-detect(批量存活)
P0阶段 → WhatWeb(深度框架识别) + Nuclei(技术CVE关联)
主动探测 → 200+路径HEAD请求 + 错误页分析
综合确认 → 三工具交叉验证 → 命中率>95%
```

## Wappalyzer自动化集成

### Chrome自动化调用
```bash
# 通过Chrome DevTools Protocol获取Wappalyzer数据
# 注入Wappalyzer JS到页面

// 在Chrome evaluate_script中执行
const results = await chrome.tabs.sendMessage(tabId, {
  action: 'get_technologies'
});
console.log(results);

# 脚本方式
const wappalyzer = require('wappalyzer');
const instance = new wappalyzer();
await instance.init();
const { technologies } = await instance.open('https://example.com');
technologies.forEach(t => console.log(t.name, t.version, t.categories));
await instance.destroy();
```

### Wappalyzer检测范围
```
# 全部分类(50+大类)
CMS: WordPress, Joomla, Drupal, Shopify, Magento
框架: React, Vue, Angular, Next.js, Nuxt.js
编程语言: PHP, Java, Python, Ruby, .NET, Go
数据库: MySQL, PostgreSQL, MongoDB, Redis
服务器: Nginx, Apache, IIS, Tomcat, Caddy
CDN: Cloudflare, Akamai, Fastly, CloudFront
分析: Google Analytics, Baidu Tongji
广告: Google Ads, Baidu Ads
支付: Alipay, WeChat Pay, PayPal
安全: Cloudflare WAF, AWS WAF, ModSecurity
社交媒体: WeChat, Weibo, QQ
JavaScript库: jQuery, jQuery UI, Bootstrap, Lodash
字体: Google Fonts, Font Awesome
```

### 结果自动化录入
```bash
# Wappalyzer + httpx + WhatWeb → 统一指纹数据库
# 流程:
# 1. httpx -tech-detect → 快速技术栈
# 2. Wappalyzer → JS特征覆盖
# 3. WhatWeb → 深度框架识别
# 4. Nuclei tech-detect → CVE关联验证
# 5. 三源交叉 → FINAL指纹

# 集成脚本
httpx -l all_subdomains.txt -tech-detect -json -o httpx_tech.json
whatweb -i all_subdomains.txt --log-json whatweb_tech.json
# 合并去重: 高可信度=三工具同时命中 > 两工具 > 单工具
```

## hfinger — 高性能指纹识别 (2025)

```bash
# CT Stack社区工具
# 指纹库: 1177个产品/框架, 1412条规则

# 主动模式
hfinger -t https://example.com

# 被动模式(代理监听)
hfinger -p 8080

# 输出格式
hfinger -t https://example.com -o json -f result.json
hfinger -t https://example.com -o xlsx -f result.xlsx

# 匹配优先级
# 1级: 响应Header/Cookie特定字段(最可靠)
# 2级: JS文件路径/错误页特征
# 3级: 网站图标Hash/页面Title
```

## DesJsFinder — 红队API挖掘 (2025)

```bash
# GitHub: Dest1ny-Sec/DesJsFinder
# 功能: 被动JS分析+框架识别+主动Fuzz+响应指纹

# 框架识别(主动模式)
desjsfinder -u https://example.com -m active
# → 自动识别Spring Boot/ThinkPHP/example.com/Laravel/Vue/React等10+框架

# 错误页分析
# → 自动检测Whitelabel Error Page(Spring Boot)
# → ThinkPHP调试信息
# → SQL语法错误

# 16种响应指纹
# Actuator暴露, SQL报错, 凭据泄露, ThinkPHP调试
# API文档泄露, 堆栈信息, 目录遍历, 文件读取
# SSRF检测, 命令注入, XSS回显, 开放重定向
# 服务器信息, 框架版本, CDN识别, WAF检测
```

## 被动+主动结合工作流

### 实战全流程
```
┌─────────────────────────────────────────────────────┐
│                    T-0 秒级检测                       │
├─────────────────────────────────────────────────────┤
│ ① Wappalyzer(浏览器) → JS特征提取 → 被动框架识别    │
│ ② httpx -tech-detect → 批量存活+技术栈               │
│ ③ 响应头 Server/X-Powered-By → 快速定位               │
│ ④ /favicon.ico hash → 已知CMS匹配                    │
│ ⑤ /robots.txt → Disallow路径提取                     │
│ ⑥ 403/404响应特征 → 初步过滤                         │
└─────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────┐
│                  P0 阶段主动探测                       │
├─────────────────────────────────────────────────────┤
│ ① 200+路径HEAD请求 → 覆盖所有已知CMS+安全设备        │
│ ② WhatWeb深度扫描 → 1800+插件识别                    │
│ ③ Nuclei tech-detect → 800+CVE关联                   │
│ ④ 错误页分析(404/500) → 框架版本号+物理路径           │
│ ⑤ 触发报错(参数注入) → 500堆栈提取                   │
│ ⑥ hfinger被动监听 → 无接触指纹采集                    │
└─────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────┐
│          三层交叉验证 → FINAL指纹                     │
├─────────────────────────────────────────────────────┤
│ WhatWeb命中 + Wappalyzer命中 + Nuclei命中 = 确认     │
│ WhatWeb命中 + Wappalyzer命中 = 高概率                │
│ 单工具命中 = 人工验证                                 │
└─────────────────────────────────────────────────────┘
```

### 自动化多层指纹采集脚本
```bash
#!/bin/bash
# 完整指纹采集流水线
TARGET=$1
OUTDIR="${TARGET}_fingerprints"
mkdir -p $OUTDIR

# Layer 1: 被动(不触碰目标)
echo "[1/5] Fetching crt.sh..."
curl -s "https://crt.sh/?q=%25.${TARGET}&output=json" | jq -r '.[].name_value' | sort -u > $OUTDIR/crt_subdomains.txt

echo "[2/5] httpx batch tech-detect..."
cat $OUTDIR/crt_subdomains.txt | httpx -sc -title -tech-detect -ip -o $OUTDIR/httpx_alive.txt

# Layer 2: 主动
echo "[3/5] WhatWeb deep scan..."
whatweb -i $OUTDIR/httpx_alive.txt --log-json $OUTDIR/whatweb.json -v

echo "[4/5] Nuclei tech-detect..."
nuclei -l $OUTDIR/httpx_alive.txt -t ~/nuclei-templates/technologies/ -o $OUTDIR/nuclei_tech.txt

# Layer 3: 错误页分析
echo "[5/5] Error page analysis..."
for url in $(cat $OUTDIR/httpx_alive.txt | awk '{print $1}'); do
  echo "=== $url ==="
  curl -s "$url/nonexistent123456" | head -20
done > $OUTDIR/error_pages.txt

echo "Done → $OUTDIR/"
```

## 新增信号表
| 信号 | 动作 |
|------|------|
| 被动指纹未命中(840条) | 追加200+主动路径+WhatWeb+Wappalyzer+Nuclei三重交叉 |
| 404含框架特征文字 | 版本号提取→CVE关联→攻击链触发 |
| 500含堆栈信息 | 物理路径+框架版本+数据库类型提取 |
| httpx-tech-detect发现框架 | WhatWeb深度确认+Nuclei CVE关联 |
| 多工具结果不一致 | 以WhatWeb+Wappalyzer同时命中为确认标准 |
| 发现默认错误页面 | 框架版本→CVE速查表→对应利用链 |
| API返回200但内容为空 | DesJsFinder框架识别+SPA路由遍历 |
