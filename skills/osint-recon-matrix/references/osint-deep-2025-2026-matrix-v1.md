---
name: osint-deep-2025-2026-matrix-v1
description: OSINT深度信息收集全矩阵 v1.0 — 实战导向 2024-2026最新技术 中文互联网特化，人员/组织/代码泄露/元数据/暗网/Shodan/ZoomEye/Google Dork全矩阵
metadata: 
  node_type: memory
  type: reference
  originSessionId: ed2b371a-3751-4bc7-883b-58072c52d132
---

# OSINT深度信息收集全矩阵 v1.0
> 实战导向 · 2024-2026最新技术 · 中文互联网特化

---

## 目录
1. [OSINT基础框架](#1-osint基础框架)
2. [人员信息收集](#2-人员信息收集)
3. [组织架构与公司情报](#3-组织架构与公司情报)
4. [代码泄露与Pastebin监控](#4-代码泄露与pastebin监控)
5. [文件元数据提取](#5-文件元数据提取)
6. [地理位置情报(GEOINT)](#6-地理位置情报geoint)
7. [暗网情报](#7-暗网情报)
8. [数据泄露数据库](#8-数据泄露数据库)
9. [空间搜索引擎高级查询](#9-空间搜索引擎高级查询)
10. [Google Dork全矩阵](#10-google-dork全矩阵)
11. [OSINT工具链全景](#11-osint工具链全景)
12. [自动化Agent OSINT (2025-2026)](#12-自动化agent-osint-2025-2026)

---

## 1. OSINT基础框架

### 1.1 情报循环 (Intelligence Cycle)

```
定义问题 → 数据采集(OSD) → 信息提取(OSIF) → 
发现/利用(OSINT) → 分析与验证(OSINT-V) → 报告
```

### 1.2 四步OSINT方法论

| 步骤 | 内容 | 输出 |
|------|------|------|
| 1. 定义问题 | 确定目标、范围、关键问题 | 情报需求清单 |
| 2. 识别源 | 根据数据类型匹配工具和来源 | 采集计划 |
| 3. 采集 | 手动+自动化并行采集 | 原始数据集 |
| 4. 验证与记录 | 截图、哈希、时间戳、example.com | 可验证报告 |

### 1.3 2025-2026 OSINT 关键趋势

- **AI增强OSINT (OSINT 2.0):** LLM自主决定工具调用，跨身份关联，生成结构化档案
- **PromptINT:** 利用泄露的LLM对话和系统提示作为情报来源（2026 SANS OSINT峰会引入）
- **Agent化框架:** 从手动收集转向自主Agent管道，7×24小时采集/过滤
- **多语言OSINT:** 英文/中文/西语/葡语/阿拉伯语/俄语成为标准
- **6维认知画像:** 身份/地理-时间/心理/技术/意识形态/行动安全

---

## 2. 人员信息收集

### 2.1 用户名枚举 (Username Enumeration)

| 工具 | 覆盖平台 | 特点 |
|------|---------|------|
| Sherlock | 400+ | Python, 速度适中 |
| Maigret | 2500+ | 覆盖最广, 含中文平台 |
| WhatsMyName | 400+ | Web版, 社区维护 |
| Social Analyzer | 1000+ | 含API分析 |
| Snoop | 200+ | 轻量级 |

```bash
# Sherlock 标准使用
sherlock target_username

# Maigret（覆盖中国平台）
maigret target_username --all --timeout 10

# 批量用户名校验
for user in $(cat targets.txt); do
    maigret $user --quiet --output $user.json
done
```

### 2.2 邮箱情报 (Email Intelligence)

| 工具/平台 | 能力 | 限制 |
|-----------|------|------|
| theHarvester | 搜索关联域名 | 被动dorking |
| example.com | 邮箱验证+关联 | 免费25/月 |
| h8mail | 泄露搜索+密码复用检查 | 需API密钥 |
| Holehe | 注册平台检测 | 免费 |
| HaveIBeenPwned | 泄露数据库查询 | 需API密钥(3.5$/月) |
| example.com | 信誉评分 | 开源API |

```bash
# theHarvester 标准使用
theharvester -d example.com -b google,linkedin,yahoo

# Holehe 检查注册平台
holehe [REDACTED-EMAIL]

# h8mail 泄露搜索
h8mail -t [REDACTED-EMAIL] -bc "/path/to/breachcompilation"
```

### 2.3 社交媒体情报 (Social Media OSINT)

| 平台 | 工具 | 能力 |
|------|------|------|
| Instagram | Instaloader | 个人资料、帖子、故事、关注关系 |
| Twitter/X | Twint (Nitter) | 无需API的时间线抓取 |
| LinkedIn | CrossLinked | 员工列表、组织结构 |
| Facebook | Osintgram | 媒体、评论、位置 |
| Telegram | TgSearch/Telegago | 搜索频道/群组 |
| 微博 | WeiboScraper | 帖子、关注、位置 |

```bash
# 企业LinkedIn员工提取
crosslinked -f '{first}.{last}@example.com' -t 'company_name' --safe

# 企业人员信息自动收集
# 工具：LinkedIn到Email转化
crosslinked -f '[REDACTED-EMAIL]' -t '公司名' --safe
```

### 2.4 WHOIS历史查询

| 服务 | URL | 免费能力 |
|------|-----|---------|
| Whoxy | https://example.com | 历史WHOIS, 限额 |
| ViewDNS | https://example.com | 反向WHOIS, 每天有限 |
| DomainTools | https://example.com | 最强但付费 |
| WhoisXMLAPI | https://example.com | API, 免费限额 |
| SecurityTrails | https://example.com | DNS+WHOIS历史 |

```bash
# 通过WHOIS注册人关联域名
# 1. 查目标域名WHOIS → 提取注册人姓名/邮箱
# 2. 反向WHOIS → 查找同一注册人的其他域名
# 3. 域名注册模式分析 → 发现隐藏资产
```

---

## 3. 组织架构与公司情报

### 3.1 中国企业情报（中文互联网特化）

| 平台 | URL | 能力 |
|------|-----|------|
| 企查查 | https://example.com | 工商信息、股权结构、法律诉讼、招投标 |
| 天眼查 | https://example.com | 类似企查查，覆盖广 |
| 启信宝 | https://example.com | 企业信用信息 |
| 爱企查 | https://example.com | 百度系，免费查询 |
| 看准网 | https://example.com | 工资、面试评价 |
| 脉脉 | https://example.com | 职场社交、人脉分析 |

**企业情报提取流程：**
```
目标公司名
    ├→ 企查查/天眼查: 子公司、股东、法人、董监高
    ├→ 招聘平台: 技术栈、人员规模、部门结构
    ├→ 招投标: 技术方案、供应商
    ├→ 合作方: 上下游企业
    └→ 域名注册: 关联域名、子域名
```

### 3.2 国际企业情报

| 平台 | URL | 能力 |
|------|-----|------|
| Crunchbase | https://example.com | 融资、收购、创始团队 |
| OpenCorporates | https://example.com | 全球公司注册信息 |
| LittleSis | https://example.com | 人际关系/权力结构 |
| LinkedIn Sales Navigator | https://example.com | 企业人员架构 |
| Glassdoor | https://example.com | 员工评价、薪资 |
| SEC EDGAR | https://sec.gov/edgar | 美股上市公司财报 |

### 3.3 子公司与资产发现

```bash
# 通过Crunchbase API获取子公司信息
crunchbase --company target --acquisitions

# 通过公开数据发现关联资产
# - 统一SSL证书
# - 统一ASN
# - 统一WHOIS注册信息
# - 统一GA/分析ID

# amass 企业资产发现
amass intel -org "Target Company" -whois
amass intel -asn AS12345,AS67890
```

---

## 4. 代码泄露与Pastebin监控

### 4.1 代码平台泄露监控

| 平台 | 工具 | 搜索策略 |
|------|------|---------|
| GitHub | GitLeaks / TruffleHog | 历史commit扫描 |
| GitHub | GitHub Search API | dorking + 正则 |
| GitLab | GitLab Search | 公开仓库扫描 |
| Bitbucket | Bitbucket Search | 公开仓库 |

```bash
# GitLeaks 全量扫描
gitleaks detect --source /path/to/repo --verbose

# TruffleHog 深度扫描
trufflehog github --repo https://github.com/target/repo --debug

# GitHub Dorking
# site:github.com "example.com" "API_KEY"
# site:github.com "target" "password" OR "secret" OR "token"
# site:github.com "target" filename:.env

# GitHub 搜索特定文件类型
site:github.com "example.com" filename:config.json
site:github.com "example.com" filename:credentials.json
site:github.com "example.com" extension:pem
site:github.com "example.com" extension:ppk
```

### 4.2 Pastebin监控

| 服务 | 工具 | 频率 |
|------|------|------|
| Pastebin | pastebin-scraper | 实时 |
| 各类paste网站 | Psychson | 聚合 |
| 暗网paste | DarkSearch | 定期 |

```bash
# Pastebin 监控脚本 (Python化)
# 使用Google dorking: site:example.com "example.com"
# 自动检查新paste并关键词过滤

# 使用psbdmp.ws API查询
curl "https://psbdmp.ws/api/v3/search?q=example.com&auth=<KEY>"
```

### 4.3 凭证泄露检测综合流程

```bash
# 1. Git历史扫描
trufflehog github --org target-org

# 2. 公开仓库搜索
python -c "
import requests
query = 'example.com secret'
url = f'https://example.com/search/code?q={query}'
headers = {'Authorization': 'token YOUR_TOKEN'}
r = requests.get(url, headers=headers)
print(r.json())
"

# 3. AWS/GCP/Azure密钥检测
# 正则匹配：AKIA..., XXXX..., etc.
grep -rP 'AKIA[0-9A-Z]{16}' /path/to/scan
```
---

## 5. 文件元数据提取

### 5.1 ExifTool 全能命令速查

| 用途 | 命令 |
|------|------|
| 读取所有元数据 | `exiftool -a -u -g1 file.jpg` |
| GPS坐标提取 | `exiftool -gpslatitude -gpslongitude file.jpg` |
| 所有时间戳 | `exiftool -time:all file.jpg` |
| 文档元数据(PDF/DOCX) | `exiftool document.pdf` |
| 视频元数据 | `exiftool video.mp4` |
| 嵌入式数据检测 | `exiftool -ee file.jpg` |
| 快速GPS导出KML | `exiftool -p kml.fmt -ext jpg DIR > photos.kml` |
| 清除所有元数据 | `exiftool -all= file.jpg` |
| 仅提取GPS信息 | `exiftool -gps:all -n file.jpg` |
| JSON格式输出 | `exiftool -json file.jpg` |

### 5.2 PDF元数据提取

```bash
# ExifTool方式
exiftool doc.pdf
# 输出示例
# PDFVersion     : 1.7
# CreateDate     : 2024:12:15 14:30:00+08:00
# Creator         : Microsoft Word
# Author          : 张三
# Producer        : Microsoft:macOS

# pdf-parser方式（更深入）
pdf-parser doc.pdf                    # 所有对象和流
pdf-parser --search Author doc.pdf    # 搜索作者元数据
pdf-parser --object 551               # 检查特定对象
```

### 5.3 DOCX/DOC元数据提取

```bash
# DOCX本质是ZIP文件
unzip doc.docx -d /tmp/docx_extract
cat /tmp/docx_extract/docProps/core.xml

# 使用xmlstarlet提取
xmlstarlet sel -N ns="http://example.com/package/2006/metadata/core-properties" \
    -t -v "//ns:creator" /tmp/docx_extract/docProps/core.xml
```

### 5.4 Metagoofil (公开文档收割)

```bash
# 从目标域名下载公开文档 + 提取元数据
metagoofil -d example.com -t pdf -l 200 -n 50 -o output -f results.html

# 提取元数据
exiftool -r output/*.pdf | grep -i "Author\|Creator\|Email\|Company"
```

### 5.5 FOCA (自动化文档元数据)

- 支持：PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, ODT, ODP, ODS
- 能力：自动下载 → 提取 → 分析 → 网络地图构建
- 关键提取字段：用户名、打印机名、MAC地址、创建软件、操作者GUID

### 5.6 OSINT元数据分析流程

```
1. 搜索目标域公开文档
   (site:example.com filetype:pdf)
2. 批量下载文档
3. 提取元数据（Author, Creator, Company, 打印机, GPS）
4. 信息关联
   ├→ 用户名 → 社交账号搜索
   ├→ 公司名 → 企业情报
   ├→ 打印机 → 物理位置
   └→ GPS → 地理定位
```
---

## 6. 地理位置情报 (GEOINT)

### 6.1 图像地理位置分析工具

| 工具/平台 | 能力 |
|-----------|------|
| Google Earth | 3D地形/建筑物对比 |
| Google Maps / 百度地图 | 街景、路牌、店铺名 |
| Picarta (AI) | AI预测照片拍摄位置 |
| SunCalc | 根据影子角度推算时间/位置 |
| Overpass Turbo | OpenStreetMap高级查询 |
| Shadow Finder | 阴影分析工具 |
| What3Words | 3词地理编码 |

### 6.2 图像逆向搜索

```python
# Google Lens API / Yandex / TinEye 多源搜索
# 寻找照片在互联网上的其他版本

# Google Images dorking
site:example.com "unique_description"
site:example.com "keyword" "location"
```

### 6.3 卫星图像分析流程

```
照片输入
├→ 在照片中寻找线索:
│   ├→ 路牌/招牌文字
│   ├→ 植被类型（地区特征）
│   ├→ 建筑风格（国家/地区）
│   ├→ 车牌/标志（国家标识）
│   ├→ 天气/光线（地理-时间）
│   └→ 手机信号塔（唯一标识）
│
├→ Picarta AI: 预测坐标
├→ SunCalc: 根据阴影反推时间/纬度
└→ Google Earth: 地标比对
```
---

## 7. 暗网情报

### 7.1 暗网搜索工具

| 工具/服务 | 类型 | 能力 |
|-----------|------|------|
| Ahmia | 搜索引擎 | Tor .onion索引 |
| DarkSearch | 搜索引擎 | 暗网搜索引擎 |
| OnionScan | 扫描器 | .onion站点安全扫描 |
| TorBot | 爬虫 | 暗网数据采集 |
| Recon-ng | 框架 | 含暗网模块 |

### 7.2 Tor监控设置

```bash
# 启动Tor代理
sudo systemctl start tor
# socks5代理: <IP>:9050

# 通过Tor访问暗网资源
curl --socks5-hostname <IP>:9050 http://exampledarknet.onion

# TorBot 暗网爬取
torbot --url http://target.onion --crawl

# 通过Ahmia API搜索
curl "https://ahmia.fi/search/?q=example.com" | python -c "import sys; from bs4 import BeautifulSoup; ..."
```

### 7.3 暗网泄露监控

- 监控泄露论坛（Raidedforums, Exploit.in, XSS.is等）
- 自动化TG Bot监控泄露频道
- 监控暗网市场中的数据出售信息

---

## 8. 数据泄露数据库

### 8.1 泄露查询服务

| 服务 | URL | 查询内容 | 费用 |
|------|-----|---------|------|
| HaveIBeenPwned | https://example.com | 邮箱/手机 | 免费(Web), API付费 |
| DeHashed | https://example.com | 邮箱/用户名/密码/电话/IP | 付费 |
| IntelX | https://example.com | 深度数据归档 | 付费 |
| LeakCheck | https://example.com | 70亿+记录 | 付费/免费 |
| Snusbase | https://example.com | 多维度搜索 | 付费 |
| LeakPeek | https://example.com | 速度快 | 付费 |
| OSINT Industries | https://osint.industries | 深度查询 | 付费 |

### 8.2 HIBP API使用

```bash
# HIBP v3 API
curl -H "hibp-api-key: YOUR_KEY" \
     "https://example.com/api/v3/breachedaccount/[REDACTED-EMAIL]"

# 批量检查
for email in $(cat emails.txt); do
    curl -s -H "hibp-api-key: $KEY" \
         "https://example.com/api/v3/breachedaccount/$email" | \
         python -c "import sys,json; d=json.load(sys.stdin); print([b['Name'] for b in d])"
done
```

### 8.3 DeHashed高级查询

- 搜索语法：
  - `email:[REDACTED-EMAIL]`
  - `username:target`
  - `password:target123`
  - `ip_address:<IP>`
  - `hash:5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8`
- 2025年新增：WHOIS域名注册信息搜索
- Monitor功能：最多10个监控任务主动告警

### 8.4 泄露数据实战利用

```
泄露数据发现
├→ 旧密码复用检测（公司密码策略评估）
├→ 密码重用 → 其他平台登录
├→ 密码模式分析（如Company2024! → Company2025!）
├→ 企业内部系统访问（VPN/Email/VPN）
└→ 完整攻击链组合
```

### 8.5 开源泄露工具

```bash
# WhatBreach (聚合多数据源工具)
git clone https://github.com/Ekultek/WhatBreach
python whatbreach.py -e [REDACTED-EMAIL]
```
---

## 9. 空间搜索引擎高级查询

### 9.1 三大引擎语法对比

| 操作 | Shodan | Censys | ZoomEye |
|------|--------|--------|---------|
| 等于 | `filter:value` | `filter:value` | `filter=value` |
| AND | 空格 | `AND` | `&&` |
| OR | `,` (部分) | `OR` | `\|\|` |
| NOT | `-filter:value` | `NOT filter:value` | `!=` / `!` |
| 精确匹配 | N/A | N/A | `==` (大小写敏感) |
| 分组 | N/A | `()` | `()` |
| 通配符 | 有限 | 有限 | `*` |

### 9.2 Shodan 高级查询

**基础过滤：**
```shodan
org:"Target Company"                    # 组织
asn:AS12345                              # ASN
port:3389                                # 端口
country:US                               # 国家
city:"London"                            # 城市
product:"Apache httpd"                   # 产品
os:"Windows Server 2019"                 # 操作系统
hostname:"example.com"                    # 主机名
net:<IP>                       # 网段
```

**HTTP/Web 过滤：**
```shodan
http.title:"Login"                       # HTML标题
http.status:200                          # HTTP状态码
http.html:"copyright target"             # 页面内容
http.favicon.hash:-1126928638            # Favicon哈希
http.component:php                       # 技术组件
http.server:"nginx"                      # Server头
```

**SSL/证书：**
```shodan
example.com:"example.com"         # 证书CN
ssl.cert.expired:true                    # 过期证书
example.com:"DigiCert"           # 发行者
ssl:organization:"Target Inc"            # 证书组织
```

**漏洞/设备：**
```shodan
vuln:CVE-2021-44228                      # CVE搜索
device_type:camera                       # 设备类型
has_screenshot:true                      # 有截图(RDP/VNC)
```

**组合高级查询：**
```shodan
# 目标公司在UK的Apache服务器
product:"Apache" country:"GB" http.title:"Index of"

# 非标准端口RDP
port:3389 country:US -port:3389

# Jenkins服务器
org:"TargetCompany" product:jenkins

# 过期证书+登录面板
org:"TargetCompany" ssl.cert.expired:true http.title:Login

# 无认证MongoDB
"MongoDB Server Information" port:27017 -authentication
```

### 9.3 Censys 高级查询

```censys
autonomous_system.asn: AS12345
autonomous_system.organization:"Intigriti"
services.port: 443
services.service_name: HTTP
services.http.response.body:"copyright"
services.http.response.html_title: {"Login", "Register"}
services.http.response.status_code: [300 TO 399]
services.tls.certificate.names: "example.com"
services.tls.certificate.parsed.subject.organization: "Target"
services.software.product: "PHP"
services.software.vendor: "Jenkins"
tags: "self-signed"
```

### 9.4 ZoomEye 高级查询 (2025版)

**基础过滤：**
```zoomeye
title=="Knownsec"                        # 精确匹配（大小写敏感）
title="Knownsec"                         # 包含匹配
country="CN" && port=80                  # AND
service="ssh" || service="http"          # OR
country="US" && subdivisions!="ny"       # NOT
title="google*"                          # 通配符
```

**网络/组织：**
```zoomeye
ip="<IP>"
cidr="<IP>"
port=80
hostname="example.com"
domain="example.com"
org="Target Company"
isp="China Mobile"
asn=42893
```

**SSL/证书：**
```zoomeye
ssl="target"
ssl.cert.fingerprint="F3C9..."
example.com="example.com"
ssl.jarm="29d29d15d29d29d0..."
ssl.ja3s="45094d08156d110d8..."
```

**环境指纹：**
```zoomeye
app="Cisco ASA SSL VPN"
service="ssh"
device="router"
os="RouterOS"
title="Cisco"
vul.cve="CVE-2021-44228"     # CVE搜索
iconhash="f3418a443e7d84..." # 图标哈希
```

**高级组合查询：**
```zoomeye
# 中国Cisco设备
device="router" && country="CN" && product="Cisco"

# Log4Shell潜在目标
vul.cve="CVE-2021-44228"

# 新发现的漏洞赏金资产
is_bugbounty=true && is_new=true

# 华北地区外的资产
country="CN" && subdivisions!="beijing"
```

### 9.5 其他空间搜索引擎

| 引擎 | URL | 特点 |
|------|-----|------|
| FOFA | https://example.com | 中文界面, 全球引擎, 免费版受限 |
| BinaryEdge | https://example.com | 威胁情报API |
| Criminal IP | https://example.com | 威胁情报关联 |
| Netlas | https://example.com | 新引擎, 实时扫描 |
| Shodan | https://example.com | 最广泛 |
| Censys | https://example.com | 证书分析最强 |
| ZoomEye | https://example.com | 中文+亚洲数据最强 |

---

## 10. Google Dork全矩阵

### 10.1 核心操作符

| 操作符 | 说明 | 示例 |
|--------|------|------|
| `site:` | 限定域名 | `site:example.com` |
| `inurl:` | URL中包含关键词 | `inurl:admin` |
| `intitle:` | HTML标题包含 | `intitle:"index of"` |
| `intext:` | 页面正文包含 | `intext:password` |
| `filetype:` | 文件类型 | `filetype:pdf` |
| `cache:` | Google缓存 | `cache:example.com` |
| `" "` | 精确短语 | `"MySQL dump"` |
| `OR` / `\|` | 逻辑或 | `inurl:admin OR inurl:login` |
| `-` | 排除 | `-site:example.com` |
| `*` | 通配符 | `"target * password"` |
| `..` | 数字范围 | `2024..2025` |
| `()` | 分组 | `(site:gov OR site:edu)` |
| `after:` | 日期后 | `after:2024-06-01` |
| `before:` | 日期前 | `before:2025-01-01` |

### 10.2 信息泄露型Dork

**目录遍历：**
```
intitle:"index of" site:example.com
intitle:"index of" "backup" site:example.com
intitle:"index of" "parent directory" site:example.com
intitle:"index of" "config" site:example.com
```

**配置文件/密码泄露：**
```
filetype:env site:example.com
filetype:sql intext:"INSERT INTO" site:example.com
inurl:wp-config.php intext:"DB_PASSWORD"
filetype:log intext:"password" site:example.com
filetype:conf OR filetype:config site:example.com
filetype:ini "DB_PASSWORD" site:example.com
```

**API密钥/密钥泄露：**
```
ext:env "API_KEY" OR "API_SECRET" OR "DB_PASSWORD"
filetype:xml intext:"apikey" site:example.com
filetype:json intext:"aws" intext:"secret" site:example.com
filetype:yaml intext:"api_key" site:example.com
```

### 10.3 后台入口型Dork

```
inurl:admin OR inurl:login site:example.com
intitle:"admin login" site:example.com
inurl:phpmyadmin site:example.com
inurl:wp-admin site:example.com
inurl:admin.php site:example.com
intitle:"login" inurl:admin site:example.com
inurl:/manager/ site:example.com
inurl:console site:example.com
```

### 10.4 Git/源码泄露型Dork

```
inurl:"/.git" site:example.com
inurl:.svn OR inurl:.hg site:example.com
filetype:log "git" site:example.com
inurl:.gitignore site:example.com
"target" "git config" site:github.com
```

### 10.5 云存储型Dork

```
site:example.com "example.com"
site:example.com "target"
site:example.com "target"
site:example.com "target" "secret"
site:example.com "target"
```

### 10.6 错误信息泄露型Dork

```
intext:"SQL syntax near" OR intext:"mysql_fetch" site:example.com
intext:"Warning: mysql_connect()" site:example.com
intext:"Warning: require_once" site:example.com
intext:"stack trace" site:example.com
intext:"Call to undefined function" site:example.com
intext:"Fatal error" site:example.com
```

### 10.7 设备/摄像头Dork

```
inurl:"view/view.shtml" -inurl:login        # 网络摄像头
intitle:"Live View / - AXIS"                  # AXIS摄像头
inurl:"top.htm" inurl:"current"               # 路由器
intitle:"webcamXP"                            # webcamXP
```

### 10.8 GitHub Dork

```
# 特定组织的代码泄露
org:target-org password
org:target-org secret
org:target-org api_key
org:target-org aws_key

# 文件名搜索
filename:.env "target"
filename:credentials "target"
filename:config.json "target"
filename:settings.py "DATABASES"

# 扩展名搜索
extension:pem "target"
extension:ppk "target"
extension:jks "target"
extension:ovpn "target"
```

### 10.9 Google Hacking Database (GHDB)

**类别：**
- **Footholds** — 初始访问配置
- **文件包含用户名/密码** — 暴露的凭据
- **敏感目录** — 开放目录列表
- **Web服务器检测** — 服务器版本识别
- **漏洞文件** — 已知漏洞的文件
- **漏洞服务器** — 特定CVE的服务器
- **错误消息** — 信息泄露错误
- **登录门户** — 管理面板
- **各类在线设备** — IoT/摄像头

**URL:** https://example.com/google-hacking-database

### 10.10 Dork组合策略

```python
# Python自动化Dorking框架
import requests
from googlesearch import search

def dork_target(domain, dork_list):
    results = []
    for dork in dork_list:
        query = dork.format(target=domain)
        try:
            for url in search(query, num_results=10):
                results.append({'dork': query, 'url': url})
        except:
            continue
    return results

dorks = [
    "site:{target} intitle:\"index of\"",
    "site:{target} filetype:env",
    "site:{target} inurl:admin",
    "site:{target} inurl:\"/.git\"",
    "site:github.com \"{target}\" \"password\"",
]
```

---

## 11. OSINT工具链全景

### 11.1 工具分类总表

| 类别 | 工具 | 最佳场景 |
|------|------|---------|
| **全能框架** | SpiderFoot | 全自动OSINT收集（200+模块） |
| **全能框架** | Recon-ng | 模块化Web侦察框架 |
| **全能框架** | OSINT Recon Suite | 100+工具整合 |
| **子域名** | Amass | 深度子域名枚举 |
| **子域名** | Subfinder | 快速被动子域名收集 |
| **子域名** | Assetfinder | 轻量级资产发现 |
| **邮箱** | theHarvester | 邮箱+子域名收集 |
| **邮箱** | Holehe | 注册平台检测 |
| **用户名** | Sherlock | 400+平台 |
| **用户名** | Maigret | 2500+平台(含中文) |
| **DNS** | dnsx | DNS解析/验证 |
| **HTTP探测** | httpx | HTTP端点健康+指纹 |
| **截图** | gowitness | 批量网页截图 |
| **技术识别** | Wappalyzer | Web技术栈识别 |
| **资产下载** | gau / waybackurls | 历史URL获取 |
| **爬虫** | katana | 深度爬虫 |
| **内容发现** | feroxbuster / ffuf | 目录/参数爆破 |
| **社交** | CrossLinked | LinkedIn员工提取 |
| **多源搜索** | WhatBreach | 泄露数据聚合 |
| **元数据** | ExifTool | 文件元数据提取 |
| **元数据** | FOCA | 文档元数据+网络 |
| **元数据** | Metagoofil | 公开文档收割 |
| **图像** | Picarta | AI照片定位 |
| **图像** | ExifTool | 多格式元数据 |
| **暗网** | Ahmia | 暗网搜索引擎 |
| **暗网** | TorBot | 暗网爬虫 |

### 11.2 SpiderFoot 自动化OSINT

```bash
# 启动 Web UI
python sf.py -l <IP>:5001

# 命令行扫描
python sf.py -s example.com -t IP_ADDRESS,NETBLOCK_OWNER,DOMAIN_OWNER -o csv

# 全量扫描（所有200+模块）
python sf.py -s example.com -t ALL -o json

# 扫描类型选择：
# - T: 目标自身
# - I: 互联网上公开信息  
# - H: 被动扫描（无接触目标）
# - A: 主动扫描
# - R: 渗透测试扫描（高风险）
```

### 11.3 Maltego 可视化OSINT

- **Transform Hub** 含众多集成：
  - 社交媒体（Twitter, Facebook, Instagram）
  - DNS（通过多种服务）
  - WHOIS 查询
  - Shodan / Censys
  - HaveIBeenPwned
  - 漏洞数据
- **中国企业OSINT转换：** 需要使用自定义转换或配合企查查API

### 11.4 Recon-ng 模块化框架

```bash
# 启动
recon-ng

# 市场安装模块
marketplace install all

# 工作流示例
workspaces create target_company
db insert companies
db insert domains
modules load recon/contacts-contacts/mailtester
run

# 常用模块
recon/domains-contacts/whois_pocs          # WHOIS联系信息
recon/domains-vulnerabilities/xssed        # XSS漏洞历史
recon/contacts-domains/mailtester          # 邮箱验证
recon/companies-contacts/bing_linkedin     # Linkedin员工
recon/contacts-credentials/haveibeenpwned  # 泄露检查
```

### 11.5 中国特化OSINT工具

| 工具/脚本 | 来源 | 能力 |
|-----------|------|------|
| WeiboScraper | GitHub | 微博数据采集 |
| CN_OSINT_Tools | GitHub | 中国互联网OSINT工具集 |
| 企查查API | 企查查开放平台 | 企业数据API |
| 天眼查API | 天眼查开放平台 | 企业数据API |

---

## 12. 自动化Agent OSINT (2025-2026)

### 12.1 AI增强OSINT框架

**OSINT D2 (Agentic OSINT):**
- 自主身份三角测量（30+平台）
- 6维认知画像构建
- CLI优先，5种语言支持

**HECATE (2026):**
- AI驱动工具选择
- 攻击路径自动生成
- 无监督domain→报告管线

### 12.2 OSINT 2.0 AI集成模式

```
传统OSINT                  AI增强OSINT
手动工具选择    →    LLM自主决策工具调用
手工关联数据    →    跨平台身份自动关联
人为分析报告    →    结构化自动生成Dossier
单一数据源      →    多源数据融合+可信锚点验证
```

### 12.3 PromptINT — 新情报学科 (2026 SANS)

- **来源：** 泄露的LLM对话、系统提示、共享链接
- **数据：** 数百万条暴露的ChatGPT对话
- **信息价值：** 内部流程、升级路线、业务逻辑、安全假设
- **寻找方式：** site:example.com "target" / site:example.com "target"

### 12.4 自动化OSINT管线示例

```bash
# 全套自动OSINT流水线
#!/bin/bash
TARGET=$1

echo "=== Phase 1: 域名信息 ==="
whois $TARGET
amass intel -whois -d $TARGET

echo "=== Phase 2: 子域名枚举 ==="
subfinder -d $TARGET | httpx -title -tech-detect -status-code

echo "=== Phase 3: 历史URL ==="
gau $TARGET | head -1000

echo "=== Phase 4: 技术栈 ==="
webanalyze -host $TARGET -crawl 50

echo "=== Phase 5: Google Dorks ==="
# (使用Python脚本执行批量dork搜索)

echo "=== Phase 6: 公开文档 ==="
metagoofil -d $TARGET -t pdf -l 50 -n 20 -o output/$TARGET
exiftool -r output/$TARGET/*

echo "=== Phase 7: 空间搜索引擎 ==="
# Shodan: org:"$TARGET_ORG"
# ZoomEye: domain="$TARGET"

echo "=== Phase 8: 泄露检查 ==="
# whatbreach -e "admin@$TARGET"
```

---

### 附录A：OSINT验证与文档化

所有发现的证据需要：
1. 截图 + Wayback Machine 存档
2. 文件哈希 (SHA256)
3. 时间戳记录
4. 引用来源URL

### 附录B：法律与道德边界

- 公开数据 ≠ 合法使用（GDPR/CCPA/Budapest Convention）
- 仅限授权范围（漏洞赏金/渗透合同/自有资产）
- 切勿尝试利用发现的密码登录他人账户
- 切勿将泄露数据上传到公共仓库

### 附录C：关键参考文献

| 资源 | URL |
|------|-----|
| OSINT BIBLE (2026) | https://github.com/frangelbarrera/OSINT-BIBLE |
| Bellingcat OSINT Toolkit | https://example.com/toolkit |
| OSINT框架 | https://example.com |
| IntelTechniques | https://example.com |
| GHDB | https://example.com/google-hacking-database |
| SANS OSINT Summit | https://example.com/osint-summit |

---

> 本文档持续更新中。所有数据基于2026年6月公开信息。
