---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# 1124条被动指纹库 v2.0 (840原有 + 204 xray PoC + 80 7z综合)

## 指纹总览

| 类别 | 数量 | 代表系统 |
|------|------|---------|
| **OA/办公** | 40+ | 泛微E-cology/致远OA/蓝凌/用友/万户/帆软/契约锁/易宝OA |
| **网络设备** | 100+ | 锐捷/华为/Cisco/H3C/飞鱼星/D-Link/TP-Link/Zyxel/Ruckus |
| **安全产品** | 55+ | 深信服/360天擎/齐治堡垒机/网御/F5 BIG-IP/Fortinet/Citrix/天融信 |
| **CMS/建站** | 45+ | 骑士74CMS/PHPCMS/WordPress/Joomla/Drupal/Discuz/Doccms |
| **中间件/服务** | 35+ | Apache/Tomcat/Nginx/WebLogic/JBoss/ZLMediaKit/ActiveMQ/Hadoop |
| **数据库** | 25+ | MySQL/PostgreSQL/MongoDB/Redis/ClickHouse/Oracle/MindsDB |
| **IoT/嵌入式** | 40+ | 海康/大华/摄像头/路由器/打印机(Brother/Samsung/Fuji)/智能设备 |
| **企业应用** | 50+ | 财务一体化/鸿翼云文档/运输管理系统/ERP/HR |
| **云/DevOps** | 20+ | VMware ESXi/Harbor/KubePi/MinIO/Nexus/Kibana/Grafana |
| **信息泄露** | 38 | .svn/.git/.env/.DS_Store/WEB-INF/备份/日志/调试 |
| **其他** | 680+ | 各类专业系统/国产软件 |

## 四维指纹匹配

| 维度 | 表达式格式 | 示例 |
|------|-----------|------|
| **body** | `body="特征字符串"` | `body="/build/passport/static/js/lib.js"` |
| **title** | `title="页面标题"` | `title="欢迎登录易宝OA系统"` |
| **faviconhash** | `faviconhash="数字"` | `faviconhash="1622043013"` |
| **header** | `header="响应头特征"` | `header="ZLMediaKit"` |

## 实战集成：workflow-auto-match

### T-0阶段自动触发
```
Chrome打开目标 → 雪瞳被动收集JS → 自动提取:
  - 页面body特征 → 匹配840指纹库
  - 页面title → 匹配指纹库
  - favicon hash → 匹配指纹库
  - Server/X-Powered-By响应头 → 匹配指纹库
```

### 命中→自动触发攻击链
```
命中OA系统 → 触发OA专项攻击链:
  泛微 → ExcelUploadServlet上传/bsh.servlet.BshServlet RCE
  致远 → ajax.do任意文件上传/XXE→SSRF→RCE
  用友 → NC反序列化/文件上传
  通达 → SQL注入/文件上传

命中网络设备 → 触发网络设备攻击链:
  锐捷 → 默认凭据/SSLVPN RCE
  华为 → 默认密码/SNMP community
  Cisco → Smart Install/默认凭据

命中安全产品 → 触发安全产品攻击链:
  齐治堡垒机 → 默认凭据/越权
  360天擎 → 未授权访问
  深信服 → VPN漏洞
```

## Top20 高频命中指纹 (实战频率排序)

| # | 系统 | 指纹类型 | 攻击方向 |
|---|------|---------|---------|
| 1 | 泛微E-cology | body | BshServlet RCE+文件上传 |
| 2 | 致远OA | body | ajax.do上传+XXE→RCE |
| 3 | 契约锁 | body/header | 电子签章认证绕过 |
| 4 | 齐治堡垒机 | body | 默认凭据+越权 |
| 5 | 飞鱼星行为管理 | body | 默认密码 |
| 6 | ZLMediaKit | header | 流媒体未授权 |
| 7 | wdCP面板 | body | 默认凭据+文件管理RCE |
| 8 | 74CMS | body | SQL注入+后台getshell |
| 9 | 锐捷SSLVPN | body/favicon | VPN漏洞 |
| 10 | 用友GRP-U8 | body | SQL注入+文件上传 |
| 11 | 鸿翼云文档 | body | 未授权+信息泄露 |
| 12 | 360天擎 | body | 堡垒机越权 |
| 13 | 网御防火墙 | body | 默认凭据 |
| 14 | 青年软件OA | body | SQL注入 |
| 15 | 华为交换机/路由器 | body/title | SNMP/Telnet默认密码 |
| 16 | Cisco设备 | body | Smart Install |
| 17 | Apache Server | header | 版本+CVE匹配 |
| 18 | VMware ESXi | body/title | CVE-2021-21974 |
| 19 | 群晖NAS | body | 默认凭据+photo station |
| 20 | Dahua摄像头 | body | 默认凭据+RTSP |

## 信号表
| 发现信号 | 自动触发 |
|---------|---------|
| 命中840指纹库任一 | 查攻击方向→自动触发对应skill |
| body/title/favicon/header命中 | 四维交叉确认→提高准确率 |
| OA系统指纹命中 | 全OA漏洞链启动 |
| 网络设备指纹命中 | 默认凭据+已知CVE |
| 安全产品指纹命中 | 越权+默认配置检测 |

## 新增: xray PoC默认凭据库 (171组去重，v2.0)

| 系统类型 | 凭据 | 来源 |
|---------|------|------|
| 通用弱口令 | admin/admin, admin/admin123, admin/123456, admin/password, root/root, guest/guest, test/123456 | xray通用 |
| 海康威视 | admin/admin, admin/12345, admin/admin12345, admin/Admin123 | xray PoC |
| 大华 | admin/admin, admin/admin123, 888888/888888 | xray PoC |
| VMware ESXi | root/root, admin/VMware1! | xray PoC |
| Harbor | admin/Harbor12345 | xray PoC |
| KubePi | admin/kubepi | xray PoC (Critical) |
| Jenkins | admin/admin, admin/password, system/manager | xray PoC |
| Gitea | gitea/gitea, admin/admin123 | xray PoC |
| Grafana | admin/admin | xray PoC |
| SonarQube | admin/admin | xray PoC |
| Zyxel | admin/admin, admin/1234, admin/Cisco123 | xray PoC |
| F5 BIG-IP | admin/admin | xray PoC |
| Citrix ADC | nsroot/nsroot | xray PoC |
| Brother 打印机 | admin/access, admin/1111 | xray PoC |
| Samsung 打印机 | admin/sec00000 | xray PoC |
| Fuji Xerox | admin/1111, admin/admin | xray PoC |
| wdCP面板 | admin/example.com, admin/admin | xray PoC |
| ClickHouse | default/default, admin/admin | xray PoC |
| Ruijie 锐捷 | admin/admin, admin/ruijie | xray PoC |
| H3C 华为 | admin/admin, admin/h3c, admin/Password@123 | xray PoC |

## 新增: 7z综合漏洞库指纹 (v2.0，80+产品)

| 产品 | 指纹类型 | 攻击方向 |
|------|---------|---------|
| 亿赛通电子文档 | CNVD | XStream反序列化+文件上传 |
| 通天星CMS | CNVD | SQL注入+默认口令 |
| 飞企互联 | CNVD | SQL注入 |
| 蓝凌OA | body | /sys/ui/extend/ + XXE→SSRF |
| 万户OA | body | /defaultroot/ + 文件上传 |
| 帆软FineBI | body/title | /webroot/decision/login + 默认凭据 |
| 用友GRP-U8 | body | SQL注入+文件上传+反序列化 |
| 用友NC Cloud | body | /NCCloud/ + 反序列化 |
| DedeCMS | body | SQL注入+后台getshell |
| Discuz! | body | SQL注入+后台+UC Key |
| ThinkPHP | body/500 | 多版本RCE |
| Apache系列 | header | 全CVE覆盖 (Log4j/Shiro/Struts/ActiveMQ) |

## ★ 与漏洞库中枢联动 (github-vulndb-master-skill v4.0)

```
指纹命中 → 自动触发:
  ① 查fingerprint-passive-840 → 确认产品
  ② 调github-vulndb-master → 查该产品全部CVE+PoC
  ③ 查fingerprint-active-probe → 主动确认路径
  ④ 命中凭据库 → 自动入池爆破
  ⑤ EHole 26098规则二层确认
  ⑥ 全部结果 → 写入DuckDB fingerprints表
```
