---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# OSINT+信息收集深度 v1.0

## 五维信息收集

| 维度 | 工具 | 目标 |
|------|------|------|
| 域名/DNS | Amass/Subfinder/crt.sh/DNSDumpster | 子域名+历史DNS |
| IP/端口 | Shodan/Censys/FOFA/ZoomEye | 服务+漏洞 |
| 人员/社交 | Sherlock/Maigret/GHunt/PhoneInfoga | 数字足迹 |
| 代码/泄露 | GitHub Dork/TruffleHog/Gitleaks | 密钥/源码 |
| 历史/存档 | Wayback Machine/CommonCrawl | 历史端点 |

## 核心工具链

### Amass 子域名枚举
```bash
amass enum -passive -d example.com
amass enum -active -d example.com -brute -w subdomains.txt
amass intel -org "Company" -d example.com
```

### SpiderFoot 全自动
```bash
sf.py -s example.com -m all                    # 全模块扫描
sf.py -l <IP>:5001                       # Web界面
```

### Sherlock 跨平台搜索
```bash
sherlock username1 username2                  # 400+站点
```

### Shodan测绘
```bash
shodan domain example.com
shodan search 'ssl:"example.com"'
shodan search 'org:"Company" port:3389'
```

### Google Dork速查
```
site:example.com filetype:pdf
site:example.com inurl:admin
site:github.com "example.com" password
site:example.com ext:env
site:example.com intitle:"index of"
```

## 信息收集自动流水线
```bash
# 一键: 子域名→存活→指纹→漏洞
subfinder -d example.com | httpx | nuclei
amass enum -d example.com | httpx -sc -title -server | tee alive.txt
```

## 信号表
| 信号 | 动作 |
|------|------|
| 新目标 | Amass+SpiderFoot+Google Dork |
| 发现邮箱 | GHunt+HaveIBeenPwned+Holehe |
| 发现用户名 | Sherlock跨平台搜索 |
| 发现IP段 | Shodan+FOFA+Censys |
| GitHub/代码库 | TruffleHog+Gitleaks扫描 |

---

## SpiderFoot 深入 — 200+模块体系

### 12大类情报模块
| 类别 | 模块数 | 典型模块 |
|------|--------|---------|
| IP/DNS | 30+ | sfp_dnsresolve, sfp_dnsbrute, sfp_reversewhois |
| 域名 | 20+ | sfp_domaintool, sfp_certspotter, sfp_crt |
| 邮箱 | 15+ | sfp_email, sfp_emailformat, sfp_hunter |
| 社交账号 | 25+ | sfp_socialmedia, sfp_github, sfp_twitter |
| 漏洞情报 | 15+ | sfp_cve, sfp_exploitsearch, sfp_nvd |
| 威胁情报 | 20+ | sfp_abuseipdb, sfp_threatcrowd, sfp_alienvault |
| 暗网 | 5+ | sfp_tor, sfp_onioncity |
| 地理定位 | 10+ | sfp_geoip, sfp_ip2location |
| 搜索引擘 | 20+ | sfp_google, sfp_bing, sfp_shodan, sfp_censys |
| 区块链 | 5+ | sfp_bitcoin, sfp_eth |
| 文件/元数据 | 10+ | sfp_pgp, sfp_whois |
| 综合 | 20+ | sfp_portscan, sfp_webanalytics |

### 关联分析引擎（37条规则）
```bash
# 自动关联: 发现同IP多个域名 → 确认关联资产
# 自动关联: 发现同邮箱注册者 → 关联多个域名
# 威胁评分: 每个发现自动计算可信度+风险分
```

### 自定义工作流
```bash
# Web界面创建工作流
sf.py -l <IP>:5001  # 打开 → 创建Scan → 选模块 → 设参数

# 命令行产出报告
sf.py -s example.com -m all -o report.html  # HTML报告
sf.py -s example.com -m all -o report.json  # JSON输出
```

## Amass高级用法

### intel模块 — 组织关联发现
```bash
# 通过ASN/组织名发现所有关联域名
amass intel -org "Company Name" -max-dns-data 500
amass intel -asn 12345,67890 -whois

# 通过CIDR发现所有域名
amass intel -cidr <IP>
```

### 数据库集成
```bash
# 启用持久化存储
amass enum -d example.com -o results.txt -dir ./amass_db/

# 后续枚举增量合并
amass enum -d example.com -config config.ini -dir ./amass_db/

# 可视化图形输出
amass viz -d example.com -dir ./amass_db/ -o ./graph/
```

### API配置增强
```yaml
# ~/.config/amass/config.ini 关键配置
[data_sources]
# 启用全部被动数据源
[data_sources.Censys]
api_key = "xxx"
secret = "xxx"

[data_sources.Shodan]
api_key = "xxx"

[data_sources.SecurityTrails]
api_key = "xxx"

[data_sources.VirusTotal]
api_key = "xxx"

[bruteforce]
# 启用暴力枚举
enabled = true
wordlist = "deep_dicc.txt"
recursive = true
```

## theHarvester高级用法

### 多数据源联合
```bash
# 全源扫描(30+数据源)
theHarvester -d example.com -b all -l 500 -f recon_results

# 特定数据源组合
theHarvester -d example.com -b urlscan,shodan,certspotter -l 200 --shodan

# 代理绕过限速
theHarvester -d example.com -b baidu,bing,duckduckgo --proxies proxies.txt

# 输出格式
# → recon_results.json + recon_results.xml
```

### API Key配置
```yaml
# api-keys.yaml
shodan: YOUR_SHODAN_API_KEY
hunterio: YOUR_HUNTER_API_KEY
securitytrails: YOUR_SECURITYTRAILS_API_KEY
github: YOUR_GITHUB_TOKEN
urlscan: YOUR_URLSCAN_API_KEY
```

### 实战输出解读
```
# 输出结果分类
[*] IPs:     公司IP段信息
[*] Emails:  员工邮箱(可喂谷歌账户检测)
[*] Hosts:   关联子域名
[*] ASN:     AS自治域信息
[*] URLs:    历史URL路径
```

## GHunt — Google账号情报

```bash
# 安装
git clone https://github.com/mxrch/GHunt
cd GHunt
pip install -r requirements.txt

# 提取Google cookies (Chrome)
# → 从已登录Chrome提取 → cookies.pkl

# 查询Google账号
ghunt email [REDACTED-EMAIL]
# → 谷歌头像 + 用户名 + 是否已注册
# → Google+ 公开信息
# → 关联Google服务

# 检查Google账号有效性
ghunt check [REDACTED-EMAIL]
# → exists: true/false
# → profile photo URL
# → 覆盖范围分析

# 组合应用
# 邮箱列表 → GHunt筛选真实谷歌账号 → 社工更多信息
```

## sn0int — 半自动化OSINT框架

### 初始化与模块加载
```bash
# 安装
sn0int pkg install kpcyrd/ctlogs
sn0int pkg install kpcyrd/dns-resolve
sn0int pkg install kpcyrd/waybackurls
sn0int pkg install kpcyrd/hackertarget-subdomains
sn0int pkg install kpcyrd/otx-subdomains
sn0int pkg install kpcyrd/passive-spider
sn0int pkg install kpcyrd/url-scan
sn0int pkg install kpcyrd/threatminer-subdomains
sn0int pkg install kpcyrd/geoip
sn0int pkg install kpcyrd/asm
```

### 管线式侦察
```
domain example.com
# → 注册域信息

run kpcyrd/ctlogs
# → 证书透明度 → 子域名列表

run kpcyrd/dns-resolve
# → 子域名 → IP解析

run kpcyrd/url-scan
# → 存活Web服务

run kpcyrd/passive-spider
# → 页面URL提取

run kpcyrd/threatminer-subdomains
# → 威胁情报交叉验证

run kpcyrd/geoip
# → IP地理分布

run kpcyrd/asm
# → ASN归属分析
```

## Shodan CLI高级查询

```bash
# 精确搜索语法
shodan search 'example.com:"example.com"'
shodan search 'http.title:"Login" org:"Company"'
shodan search 'port:9200 org:"Company"'
shodan search 'org:"Company" vuln:cve-2025'

# 网络设备专项
shodan search 'port:161 org:"Company"'                       # SNMP
shodan search 'port:443 product:nginx hostname:example.com'   # Nginx
shodan search 'port:23 org:"Company"'                        # Telnet暴露

# 批量统计
shodan stats --facets product port:443 org:"Company"
shodan stats --facets vuln org:"Company"

# 主机详情
shodan host <IP>                      # 端口+服务+漏洞
shodan host --save output.json <IP>   # 保存

# 域名关联查询
shodan domain example.com                 # DNS+子域名+主机

# 下载数据
shodan download company-data org:"Company" --limit 10000
shodan parse --fields ip_str,port,org company-data.json.gz
```

## Google Dork高级语法

### 组合查询（2025实战）
```
# 高精度组合
site:example.com intitle:"index of" intext:"parent directory"
site:example.com intitle:"dashboard" "login" "email" "password"
site:example.com (inurl:api OR inurl:rest OR inurl:graphql) intext:token
site:example.com filetype:log intext:password

# 云服务泄露
site:example.com "example.com" OR "example.com" OR "example.com"
site:example.com "example.com" -www
site:example.com "example.com" password

# 第三方平台泄露
site:github.com "example.com" "api_key" OR "secret_key" OR "token" OR "password"
site:example.com "example.com" "password" OR "secret"
site:example.com "example.com" "private_token" OR "api_key"

# 文件泄露
site:example.com ext:sql "INSERT INTO" "password"
site:example.com ext:pdf "confidential" "password"
site:example.com ext:docx intitle:passwords

# API/配置暴露
site:example.com intext:"apiVersion" OR intext:"swagger" OR intext:"openapi"
site:example.com ext:yml OR ext:yaml "jdbc" OR "connection_string"
site:example.com ext:json "accessKeyId" OR "secretAccessKey"

# 内部系统泄露
site:example.com intitle:"phpMyAdmin" "Welcome to phpMyAdmin"
site:example.com intitle:"Grafana" "Dashboard"
site:example.com inurl:/actuator/ OR inurl:/swagger-ui/

# 子域名盘点
site:*example.com -site:example.com
site:*.example.com intitle:"login" OR intitle:"admin" OR intitle:"dashboard"
```

## 多工具联动管线

```
# 完整OSINT流水线 (一键收集)
#!/bin/bash
# Step 1: 子域名枚举
subfinder -d $1 -all -o subfinder_$1.txt
amass enum -passive -d $1 -o amass_$1.txt
cat subfinder_$1.txt amass_$1.txt | sort -u > all_subdomains_$1.txt

# Step 2: 存活+指纹
httpx -l all_subdomains_$1.txt -sc -title -tech-detect -ip -o alive_$1.txt

# Step 3: 端口扫描
naabu -l alive_ips_$1.txt -p 80,443,8080,8443,7001,3306,6379,27017,9200,6443 -o ports_$1.txt

# Step 4: Shodan/FOFA交叉
shodan search "hostname:$1" --fields ip_str,port,org
fofa search "domain=$1" --size 100

# Step 5: GitHub泄露
trufflehog --regex --entropy=True github --org=$1

# Step 6: 历史端点
waybackurls $1 | sort -u > wayback_$1.txt

# Step 7: 证书透明度
curl -s "https://crt.sh/?q=%25.$1&output=json" | jq -r '.[].name_value' | sort -u > crt_$1.txt

# Step 8: 技术栈检测
nuclei -l alive_$1.txt -t ~/nuclei-templates/tech-detect/ -o tech_$1.txt
```

## ★ 测绘引擎四引擎联动（2026-07-26实战验证）

### Fofa（中文资产主力）
```python
# API: https://example.com/api/v1/search/all
# 语法: domain="" title="" body="" ip="" icp="" 
# ★核心铁律: city=""字段中文不可靠(返回0), 用domain+title代替★
domain="example.com" && title="交通"     # ✅ 正确
city="某市" && title="交通"                   # ❌ 返回0条

# 逐条资产搜索（最可靠方式）
domain="example.com"   # 每个具体子域名单独搜
ip="<IP>"              # 每个IP单独搜
title="某市公交" && country="CN"  # 每个公司名单独搜
```

### Hunter/鹰图（IP反查专用）
```python
# ★中文必须GBK编码后Base64★
query_b64 = base64.b64encode(query.encode('gbk')).decode()
# page_size最大10，不能设更大!
# icp.name搜索不稳定(常返回0)，仅IP搜索可靠
```

### Quake/360（补充引擎）
```python
# 语法: domain:"" ip:"" title:"" 
# city字段同样中文不可靠
```

### Bing/WebSearch（域名发现补充）
```
site:example.com           # 发现子站结构  
"example.com" 某市公交         # 公交公司域名发现
```

### ★ 八维度搜索矩阵
1. domain+title（最有效）| 2. 逐条表格资产 | 3. 公交/[某地]专项
4. Bing辅助发现 | 5. gov域名组合 | 6. IP反查
7. 子公司逐条 | 8. body/cert辅助

### ★ 六条实战铁律
1. Excel所有Sheet全读（漏Sheet=漏城市）
2. 逐条资产搜索（98域名=98次Fofa搜索）
3. Fofa city不可靠→用domain+title
4. Hunter中文GBK编码→否则400
5. 公交/[某地]域名独立→Bing补充
6. 审计补漏→对比表格清单vs查询记录

详见 [[internet-asset-collection-skill]]

## 新增信号表
| 信号 | 动作 |
|------|------|
| 发现关联邮箱 | GHunt谷歌账户验证+Holehe跨平台检测 |
| 发现SNI/cert | crt.sh + CertSpotter全子域名提取 |
| 发现ASN/IP段 | Shodan+FOFA+Censys三重交叉验证 |
| 发现Git仓库 | trufflehog+gitleaks双工具并行 |
| 需要深度OSINT | sn0int管线全模块连锁执行 |
