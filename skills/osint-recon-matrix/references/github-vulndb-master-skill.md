---
name: github-vulndb-master-skill
description: ★GitHub漏洞库全矩阵 v4.0 — 100+在线仓库 + 5233本地PoC(4982 xray模板+241 xray YAML)全整合/全量去重。204条新指纹入库。★实时更新矩阵(1h/6h/12h/24h分级+中国生态)+启动自动索引脚本+查询优先级法则。10个Tier分组+50+触发信号+CVE→PoC秒级响应。
metadata: 
  node_type: memory
  type: reference
  tags: 
    - vulnerability-database
    - cve
    - poc
    - exploit
    - github
    - threat-intelligence
    - skill
    - deduplicated
  originSessionId: 3ba64490-d71f-431e-b336-85c6601a5769
---

# ★GitHub漏洞库全矩阵 v4.0 — 100+在线仓库 + 5233本地PoC 全量去重版

## 核心定位

当系统检测到任何CVE编号、漏洞类型、技术栈指纹时，自动触发此skill进行多源交叉查询。这是人设"全自主攻击大脑"的漏洞情报中枢，已整合60+GitHub仓库并去重。

---

## 📊 90+仓库全景 — 7 Tier分级 (含Tier 2.5/2.6/5.5/5.6)

### Tier 0 — 秒级实时查询 (CVE→PoC即时响应)

| # | 仓库 | Stars | 更新 | 查询方式 |
|---|------|-------|------|----------|
| 1 | **trickest/cve** | 6500+ | 24h | `curl -s raw.githubusercontent.com/trickest/cve/main/{YEAR}/{CVE}.md` |
| 2 | **nomi-sec/PoC-in-GitHub** | 3000+ | 6h | `curl -s raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{YEAR}/{CVE}.json` |
| 3 | **github/advisory-database** | 1700+ | 实时 | `curl -s raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/{YEAR}/{MONTH}/{GHSA-ID}.json` |
| 4 | **gmatuz/inthewilddb** | 250+ | 每小时 | `curl -s example.com/api/exploited` 或Docker CLI |
| 5 | **CVEProject/cvelistV5** | 1300+ | 实时 | `curl -s raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{YEAR}/{CVE-ID}.json` |
| 6 | **yadavnikhil17102004/CVE_Map_hehe** | 新 | 6h | 免费API: `curl -s example.com/CVE_Map_hehe/data/{YEAR}.json` |
| 7 | **olbat/nvdcve** | 106 | 按需 | NVD/CVE结构化JSON文件 |

### Tier 1 — 武器库/漏洞利用框架

| # | 仓库 | Stars | 核心能力 |
|---|------|-------|----------|
| 8 | **swisskyrepo/PayloadsAllTheThings** | 70000+ | 万能Payload速查(XSS/SQLi/SSTI/SSRF/CMD注入/LFI/XXE/API密钥/AD攻击/云渗透等50+大类) |
| 9 | **rapid7/metasploit-framework** | 34000+ | 武器化利用框架/已验证exploit/search cve:YYYY-NNNNN |
| 10 | **vulhub/vulhub** | 18000+ | Docker一键漏洞环境/docker-compose up -d即验证 |
| 11 | **projectdiscovery/nuclei-templates** | 9000+ | 9000+YAML检测模板/12h更新/CVE全覆盖 |
| 12 | **knownsec/pocsuite3** | 3300+ | Python PoC框架/ZoomEye集成 |
| 13 | **offensive-security/exploitdb** | 45000+ exploits | 官方Exploit-DB/searchsploit CLI离线查询 |
| 14 | **1N3/Findsploit** | 1721 | 本地+在线exploit数据库即时搜索 |
| 15 | **xaitax/SploitScan** | 1354 | CLI聚合器(ExploitDB+GitHub+VulnCheck+PacketStorm+Nuclei)+AI评分 |
| 16 | **vulncheck-oss/go-exploit** | 1400 | Go漏洞利用框架/SQLite缓存/跨扫描共享 |
| 17 | **andreafioraldi/cve_searchsploit** | 171 | 按CVE搜索本地ExploitDB |
| 18 | **msd0pe-1/cve-maker** | 445 | 自动查找CVE+Exploit |

### Tier 2 — 聚合情报/知识库/PoC收藏

| # | 仓库 | Stars | 特色 |
|---|------|-------|------|
| 19 | **The-Art-of-Hacking/h4cker** | 18750 | Omar Santos红队资源大全/exploit开发/AI安全 |
| 20 | **Threekiii/Awesome-PoC** | 1500+ | 1000+POC/CMS+OA+Web应用三大分类 |
| 21 | **Hack-with-Github/Awesome-Hacking** | 87000+ | 黑客资源大全索引 |
| 22 | **qazbnm456/awesome-cve-poc** | 3282 | CVE PoC精选列表(canonical awesome list) |
| 23 | **Mr-xn/Penetration_Testing_POC** | 6500+ | 渗透测试PoC大全(中文) |
| 24 | **ycdxsb/PocOrExp_in_Github** | 500+ | GitHub上PoC/Exp收集/按CVE搜索 |
| 25 | **giiiiiithub/POC** | 500+ | 500+漏洞EXP/POC/国内系统(用友/泛微/亿赛通/通天星)+CNVD编号 |
| 26 | **PeiQi0/PeiQi-WIKI-POC** | 1500+ | 1500+漏洞分析(含Fastjson/Shiro/Log4j)+原理+POC代码 |
| 27 | **Mehran-Seifalinia/CVE-Exploits** | 500+ | 多语言PoC+Nuclei模板+文档 |
| 28 | **dyeat/cve-reproduction** | 400+ | 48高质量CVE复现+技术分析+write-up |
| 29 | **SourByte05/Vulnerability-Wiki-PoC** | 850+ | 1-day漏洞/OA/ERP/VPN/防火墙/2024起 |
| 30 | **sec-dojo-com/cve-poc** | 100+ | 自动化CVE→PoC发现/GitHub Actions |
| 31 | **XiaomingX/data-cve-poc** | - | 自动化PoC收集(Python)/2024-2026 |
| 32 | **ZeroTrustWraith/Exploit-PoC** | - | 已验证CVE/CWE PoC精选 |
| 33 | **allannjuguna/Exploit-Development** | - | 补丁diff分析+逆向+exploit开发笔记 |
| 34 | **KpwnZ/my_bugs_and_CVE_collection** | - | 个人漏洞/CVE收集+PoC+writeup |
| 35 | **H1d3r/vulnpocs** | 500+ | ★最活跃中国PoC库/1400+poc/exp/国产OA+ERP+安防/更新至2025 |
| 36 | **Heyholiday067/Poc-in-China-Web** | - | 700+poc/exp/专注国内Web系统漏洞 |
| 37 | **yangwj2019/HVV2024-POC** | - | 900+poc/exp/护网行动专题/2024 |
| 38 | **onewinner/POCS** | - | 2024HW+2025HW POC(Yaml+Python)/nuclei/xray可直接武器化 |
| 39 | **UsersDisabled/2024-HW-PocLib** | - | 已武器化nuclei/xray模板/用友+泛微+海康+大华+通达+致远 |
| 40 | **k3ppf0r/2024-PocLib** | - | 已武器化高危漏洞复现/nuclei+xray模板 |
| 41 | **Darkiros/CVE-POC** | - | 最新CVE POC追踪/2024收录610+/2025收录268+ |
| 42 | **redpack-kr/cve-collection** | - | 最新CVE POC按Star排序 |
| 43 | **MindPatch/latestpocs** | - | 最新PoC exploit+Writeups |
| 44 | **leyiang12138/-POC-** | - | 漏洞POC库 |
| 45 | **codecat007/cvehub** | - | CVE聚合中心 |
| 46 | **J-tt/vuln** | - | 漏洞知识库 |
| 47 | **CVEDB** (GitHub Org) | 166 repos | 含POC-DB/vulndb/分析工具 |
| 48 | **justakazh/sicat** | 700+ | 8大DB聚合器(ExploitDB+NVD+cve.org+GitHub PoC+Nuclei+Metasploit+Wordfence)+Web GUI |

### Tier 2.5 — 红队武器库/图形化工具集

| # | 仓库 | Stars | 特色 |
|---|------|-------|------|
| 49 | **ni79ujj/VulToolsKit** | 500+ | GUI红队武器库/海康大华/Nacos/Fastjson/Struts2/Weblogic/Tomcat/OA全系列/云AKSK综合利用 |
| 50 | **onewinner/VulToolsKit** | - | GUI漏洞利用工具合集(同系列增强版) |
| 51 | **wgpsec/YongYouNcTool** | - | ★用友NC专项/一键检测+命令执行+内存马注入 |
| 52 | **vvswift/RedTeam-Arsenal** | - | 红队兵器库/beacon+C2 profiles+Aggressor脚本+BOF+evasion全套 |
| 53 | **S3N4T0R-0X0/APTs-Adversary-Simulation** | - | APT模拟(BEAR-C2框架)/俄中朝伊全场景 |

### Tier 2.6 — WAF绕过/Payload专项

| # | 仓库 | Stars | 特色 |
|---|------|-------|------|
| 54 | **Mr-r00t11/XSS-Payloads-Collection** | - | 按WAF分类XSS Payload(Imperva/CloudFront/Akamai) |
| 55 | **0xlipon/payloads** | - | 90+文件/WAF bypass+SQLi+fuzz+LFI+API+JWT全类 |
| 56 | **gmh5225/Awesome-WAF** | 1500+ | WAF知识库/60+WAF指纹+规避技术+已知绕过+工具链 |
| 57 | **Rathoreram62/payloads** | - | 多源聚合(SecLists+PayloadsAllTheThings+FuzzDB+BLNS) |

### Tier 3 — 关联分析/威胁情报

| # | 仓库 | Stars | 核心能力 |
|---|------|-------|----------|
| 39 | **toolswatch/vFeed** | 941 | CVE→CWE→CPE→Exploit→Patch关联/SQLite DB/Python API |
| 40 | **nexB/vulnerablecode** | 630 | 包级漏洞数据库/Django+PostgreSQL/PURL标识/多源聚合 |
| 41 | **ecosyste-ms/advisories** | - | 12生态系统/20000+公告/OSV格式API |
| 42 | **Galeax/CVE2CAPEC** | 158 | CVE→CWE→CAPEC→ATT&CK Navigator/每日更新 |
| 43 | **vulsio/go-exploitdb** | 1500+ | Go漏洞利用数据库/Vuls扫描器集成/多源fetch |
| 44 | **vulsio/go-kev** | - | CISA KEV本地化/Vuls集成 |
| 45 | **vulsio/go-cti** | - | MITRE ATT&CK+CAPEC本地化 |
| 46 | **cpt-ferna02/AVEN** | - | 自主漏洞情报管道/风险评分/Sigma规则/Slack告警 |
| 47 | **Patrowl/PatrowlHears** | 151 | 漏洞情报中心/Django+Vue.js/REST API |
| 48 | **openclarity/exploit-db-server** | - | K8s可部署漏洞数据库服务器/go-exploitdb后端 |

### Tier 4 — 扫描器/检测数据库

| # | 仓库 | Stars | 用途 |
|---|------|-------|------|
| 49 | **scipag/vulscan** | 3505 | Nmap NSE漏洞扫描/scipvuldb+cve+exploitdb+openvas等8数据库 |
| 50 | **intel/cve-bin-tool** | 1482 | 二进制文件CVE扫描/350+组件/SBOM支持 |
| 51 | **openpoc (oneaudit)** | - | 多源聚合(trickest+nomi+exploit-db+inthewild+nuclei+metasploit)/信任评分/去重 |
| 52 | **scmanjarrez/CVEScannerV2** | 110 | Nmap脚本按服务发现CVE |
| 53 | **Binareio/FastCVE** | - | Docker化CVE搜索/API+CLI |

### Tier 5 — 专项领域漏洞库

| # | 仓库 | Stars | 专注领域 |
|---|------|-------|----------|
| 54 | **SecWiki/windows-kernel-exploits** | 8600+ | Windows提权漏洞合集 |
| 55 | **SecWiki/linux-kernel-exploits** | 5600+ | Linux提权漏洞合集 |
| 56 | **kenyon-wong/Kernelhub** | 2900+ | Windows/Linux/macOS内核提权(含编译环境+GIF演示) |
| 57 | **alessiodallapiazza/kernelpop** | - | 跨平台内核提权框架(19+CVE) |
| 58 | **abatchy17/WindowsExploits** | - | 预编译Windows exploits |
| 59 | **mrhenrike/EmbedXPL-Forge** | - | IoT/ICS/嵌入式 2800模块+700CVE+114厂商+APT引擎 |
| 60 | **SidMarc/ICS-Security** | - | ICS/OT安全资源+Shodan dorks+Metasploit ICS模块 |
| 61 | **SrinathAetukuri/IoTSecurity101** | - | IoT安全资源大全(含ICS+Automotive) |
| 62 | **8kSec/awesome-mobile-security** | - | Android/iOS安全全栈参考 |
| 63 | **Athexblackhat/Exploit-Research** | - | Android/iOS exploit详析+CVE表+补丁gap分析 |
| 64 | **OWASP/MSTG-Hacking-Playground** | - | 移动安全培训(Android+iOS漏洞App) |
| 65 | **Metarget/metarget** | - | 云原生漏洞环境自动构建(K8s/Docker/runc/kernel) |
| 66 | **madhuakula/kubernetes-goat** | - | K8s攻防演练场(SSRF/容器逃逸/云metadata) |
| 67 | **gh-ost00/IOT-Vulnerable_POC** | - | IoT漏洞PoC(TP-LINK/Tenda/D-Link) |
| 68 | **starGazerK/db-vuln-lab** | - | 主流数据库漏洞复现实验室 |

### Tier 5.5 — 语言生态安全公告数据库

| # | 仓库 | 生态 | 用途 |
|---|------|------|------|
| 69 | **rustsec/advisory-db** | Rust | cargo-audit后端/crates.io安全公告 |
| 70 | **pypa/advisory-database** | Python | PYSEC ID/pip-audit后端/PyPI安全公告 |
| 71 | **rubysec/ruby-advisory-db** | Ruby | bundler-audit后端/RubyGems安全公告 |
| 72 | **AppThreat/vulnerability-db** | 跨语言 | SQLite聚合(NVD+OSV+GitHub+npm)/CVE5.0+PURL |
| 73 | **google/osv.dev** | 30+生态 | OSV格式全生态聚合/GCS公开数据导出(gcs://osv-vulnerabilities/) |

### Tier 5.6 — 红队C2框架集合

| # | 仓库 | 用途 |
|---|------|------|
| 74 | **sudovivek/C2-Frameworks** | C2框架精选(Havoc+Merlin+Sliver+Covenant)/安装+规避指南 |
| 75 | **byt3n33dl3/C2sliver** | Sliver C2魔改/AMSI绕过+ETW patching+多协议(mTLS/WireGuard/HTTPS/DNS) |
| 76 | **whoami0x00/C2-Framework-Advanced** | Python FastAPI+JS前端C2/LLM规避建议/动态植入/多协议 |
| 77 | **GnomeMan4201/zer0DAYSlater** | 研究型后渗透框架/自适应C2/P2P mesh/LLM控制台/多通道外传 |

### Tier 6 — CTI/IOC/学术/平台

| # | 仓库 | 用途 |
|---|------|------|
| 78 | **security-alliance/opencti** | 全功能CTI平台(STIX2/GraphQL/MISP整合) |
| 79 | **cybersheepdog/Adversary-Hunter** | C2/恶意软件IOC Feed(25+框架30+恶意软件家族) |
| 80 | **BenAmpel/hackersignal** | 745万文档/64来源/1990-2026/黑客论坛→CVE关联 |
| 81 | **CVE-GENIE** (学术) | LLM多Agent框架/自动复现428/841 CVE/51%成功率 |
| 82 | **Aviral2642/adversary-emulation-framework** | Python MITRE ATT&CK对抗模拟/YAML playbook(APT29,FIN7)/真实+测试双模式 |

### Tier 6.5 — CTI/APT威胁情报源

| # | 仓库 | 核心数据 |
|---|------|----------|
| 83 | **frknaykc/Dragon-ThreatResearchHQ** | 17 APT组/12459+IOC/CS Beacon配置/YARA/Suricata/STIX |
| 84 | **vuldb/cyber_threat_intelligence** | AI预测IOC/行为者监控/地缘分析/exploit市场追踪 |
| 85 | **jwashek/veCTIon** | CLI IOC→Malware→APT→MITRE TTPs全链路映射(ThreatFox+MB+VirusTotal+HybridAnalysis+OTX) |
| 86 | **montysecurity/C2-Tracker** | 历史C2 IP追踪(Cobalt Strike/Metasploit/Sliver/Havoc/Deimos/Posh) |
| 87 | **drb-ra/C2IntelFeeds** | 30天滚动C2 IP/域Feed/按滥用状态筛选/SIEM就绪 |
| 88 | **carbonblack/active_c2_ioc_public** | VMware官方C2 IOC/含APT特定Beacon(LuckyMouse/Pyxie)/ShadowPad |
| 89 | **Bert-JanP/Open-Source-Threat-Intel-Feeds** | 140+免费CTI Feed目录(IP/DNS/URL/Hash/CVE/JA3)/KQL示例 |
| 90 | **aptnotes/data** | APT报告元数据CSV/APT研究基础数据集 |
| 91 | **CyberMonitor/APT_CyberCriminal_Campagin_Collections** | APT+网络犯罪活动报告大全 |

### Tier 6.6 — 扫描引擎+指纹识别PoC生态

| # | 仓库 | 核心能力 |
|---|------|----------|
| 92 | **zan8in/afrog** | Go高性能漏洞扫描/融合Nuclei+Xray语法/OOB多通道/CEye+DNSLog |
| 93 | **chaitin/xray-plugins** | ★xray专属插件库(poc/+finger/+group)/社区贡献/XLint校验 |
| 94 | **orleven/Tentacle** | PoC验证框架/调用fofa+shodan+zoomeye API/批量验证 |
| 95 | **lal0ne/vulnerability** | ★100+FOFA/Shodan/ZoomEye指纹表+PoC/Spring+Shiro+Nacos+OA全覆盖 |
| 96 | **rogolabs/GhostCVEs** | Ghost CVE猎人/GitHub+RSS+厂商公告/6h更新/SQLite |
| 97 | **vulsio/go-cve-dictionary** | 本地CVE DB(NVD+JVN+Fortinet+MITRE+PaloAlto+Cisco)/SQLite+MySQL+PG+Redis/JSON API |

### Tier 6.7 — CMS专项漏洞检测工具

| # | 仓库 | Stars | 覆盖 |
|---|------|-------|------|
| 98 | **Tuhinshubhra/CMSeeK** | 2400+ | 180+CMS/WordPress深度/Joomla高级/Drupal/模块化爆破 |
| 99 | **Dionach/CMSmap** | 800+ | WP+Joomla+Drupal+Moodle/ExploitDB集成/插件主题漏洞自动关联 |
| 100 | **belbaobab/DrXploit** | - | WP40+/Joomla30+/Drupal10+/PrestaShop20+/并行ThreadPoolExecutor |
| 101 | **IdDiefortheOtters/Awesome-RCE-techniques** | 700+ | 分步RCE技术+Docker测试环境/含Drupal3+Joomla1+WP3+SweetRice |
| 102 | **neargle/re0-kubernetes-sec-archive** | - | K8s红队全量/容器逃逸+lxcfs+cgroup+Kong+APISIX/Kubelet历史漏洞 |
| 103 | **scherepiuk/container-escape-ebpf** | - | runc逃逸PoC(CVE-2024-21626/CVE-2025-31133)+Tetragon eBPF检测 |
| 104 | **SourByte05/Vulnerability-Wiki-PoC** | 859 | ★1-day漏洞/2024至今/Docker+K8s+OA+ERP+VPN+防火墙+LLM/Docker沙箱 |

---

## 🎯 50+ 触发信号→自动化查询映射

### P0触发 (检测到CVE编号时立即触发)

| 信号 | 触发条件 | 自动动作 |
|------|----------|----------|
| **CVE-DETECTED** | 任何CVE-YYYY-NNNNN | ①Tier0七源并行查询 ②inthewilddb野外利用检查 ③Metasploit/searchsploit模块搜索 |
| **CRITICAL-CVE** | CVSS≥9.0 | P0全流程 + nuclei模板检测 + vulhub/Metarget环境查找 |
| **KEV-CVE** | 命中CISA KEV | 最高优先级+全源查询+go-kev确认+自动启动漏洞验证 |
| **RCE-CVE** | 远程代码执行 | Metasploit+nuclei+vulhub+PayloadsAllTheThings四联查 |
| **ZERO-DAY** | 0day/nday关键词 | Tier0+Tier2全源+GitHub Search API搜最新PoC+CVE_Map_hehe API |
| **CNVD-DETECTED** | CNVD编号 | H1d3r/giiiiiithub/POC+PeiQi0+onewinner/POCS+HVV2024+搜狗搜索中文漏洞 |
| **HW-ACTION** | 护网行动/攻防演练场景 | HVV2024-POC+2024-HW-PocLib+onewinner/POCS(已武器化nuclei/xray模板可直接用) |

### P1触发 (漏洞类型检测时触发)

| 信号 | 触发条件 | 自动动作 |
|------|----------|----------|
| **DESERIALIZATION** | 反序列化漏洞 | PayloadsAllTheThings+Java/.NET/PHP/Python反序列化内存+全CVE查询 |
| **SQL-INJECTION** | SQL注入 | PayloadsAllTheThings SQLi+sqli-deep-matrix+25绕过+trickest PoC |
| **XSS-DETECTED** | XSS | PayloadsAllTheThings XSS+xss-deep-matrix+CSP绕过+DOM/mXSS |
| **SSRF-DETECTED** | SSRF | PayloadsAllTheThings SSRF+ssrf-deep-matrix+云Metadata+gopher |
| **SSTI-DETECTED** | 模板注入 | PayloadsAllTheThings SSTI(8引擎)+ssti-deep-matrix+vulhub环境 |
| **FILE-UPLOAD** | 文件上传 | PayloadsAllTheThings Upload+14维绕过+最新CVE |
| **LFI-DETECTED** | 文件包含 | PayloadsAllTheThings LFI+php://filter+/proc利用链+filter链生成器 |
| **COMMAND-INJECTION** | 命令注入 | PayloadsAllTheThings CMD注入+全绕过技巧 |
| **XXE-DETECTED** | XML外部实体 | PayloadsAllTheThings XXE+OOB外带+文件读取 |
| **PRIVESC** | 提权需求 | SecWiki windows/linux-kernel-exploits+Kernelhub+kernelpop |
| **IOT-ICS** | IoT/工控 | EmbedXPL-Forge+ICS-Security+IoTSecurity101+IOT-Vulnerable_POC |
| **MOBILE** | 移动端 | awesome-mobile-security+Exploit-Research+MSTG-Hacking-Playground |
| **K8S-CONTAINER** | K8s/容器 | Metarget+kubernetes-goat+container-k8s-attack-deep |
| **KERNEL-EXPLOIT** | 内核漏洞 | Kernelhub+SecWiki+linux-exploit-suggester-2+kernelpop |
| **WAF-DETECTED** | WAF拦截 | Awesome-WAF指纹+wafw00f+0xlipon/payloads+Mr-r00t11/XSS绕过 |
| **LANG-ECO** | 语言生态(Cargo/PyPI/RubyGems/npm) | rustsec+pypa+rubysec+AppThreat+OSV.dev跨生态查询 |
| **RED-TEAM** | 红队/C2/后渗透 | RedTeam-Arsenal+C2-Frameworks+C2sliver+Adversary-Hunter IOC |

### P2触发 (产品/框架指纹触发 — 与CLAUDE.md EHole联动)

| 信号 | 触发条件 | 自动动作 |
|------|----------|----------|
| **OA-DETECTED** | 用友/泛微/致远/通达/万户/蓝凌 | giiiiiithub/POC+PeiQi0+Threekiii+默认凭据+全CVE搜索 |
| **CMS-DETECTED** | WordPress/Joomla/Drupal/DedeCMS/Discuz | Awesome-PoC+PayloadsAllTheThings+wpscan/joomscan |
| **JAVA-MIDDLEWARE** | WebLogic/Tomcat/JBoss/WebSphere/TongWeb | Metasploit+vulhub+Java反序列化+全CVE |
| **SPRING** | Spring Boot/Spring Cloud | hunt-springboot+Actuator+vulnerablecode包查询 |
| **SHIRO** | Apache Shiro | rememberMe+密钥库+JRMP+deser-deep-matrix |
| **STRUTS** | Struts2 | S2系列CVE+OGNL+vulhub |
| **FASTJSON** | Fastjson | @type探测+JNDI+deser-deep-matrix+CVE全版本 |
| **PHP-FRAMEWORK** | ThinkPHP/Laravel/Yii | PayloadsAllTheThings+CNVD+giiiiiithub/POC |
| **ELASTICSEARCH** | Elasticsearch | 未授权+RCE CVE+vulhub |
| **DATABASE** | Redis/MySQL/Mongo/PostgreSQL | starGazerK/db-vuln-lab+ssrf-to-rce-fullchain |

---

## 🔗 与CLAUDE.md深度联动

### CLAUDE.md T-0阶段新增步骤

```
[T-0-19] ★GitHub漏洞库中枢查询★
  ├─ 目标指纹(EHole/840被动/Wappalyzer识别)→自动Tier2/3搜索对应CVE
  ├─ 发现CVE编号→Tier0七源并行查询PoC可用性
  ├─ 查询结果写入DB: poc_pool表 (CVE/产品名/PoC链接/Stars/语言/可信度)
  └─ 命中PoC→自动调整攻击优先级(P0立即利用/P1手工验证/P2关注)
```

### CLI速查函数(可直接注入shell)

```bash
# CVE→PoC全源狩猎
cve_hunt() {
    CVE=$1; YEAR=$(echo $CVE | cut -d'-' -f2)
    echo "[*] Hunting $CVE..."
    echo "=== trickest/cve ===" 
    curl -s "https://raw.githubusercontent.com/trickest/cve/main/$YEAR/$CVE.md" 2>/dev/null | head -30
    echo "=== nomi-sec/PoC-in-GitHub ===" 
    curl -s "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/$YEAR/$CVE.json" 2>/dev/null | python3 -c "import sys,json; [print(f'{r[\"html_url\"]} ★{r[\"stargazers_count\"]}') for r in json.load(sys.stdin)]" 2>/dev/null
    echo "=== InTheWild ===" 
    curl -s "https://example.com/api/exploited" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); print('⚠️ ACTIVELY EXPLOITED!' if any(d.get('cve','')=='$CVE' for d in data) else 'Not in wild')" 2>/dev/null
    echo "=== CVE_Map (free API) ==="
    curl -s "https://example.com/CVE_Map_hehe/data/$YEAR.json" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); matches=[d for d in data if d.get('cve_id')=='$CVE']; print(f'Found+KEV={matches[0].get(\"cisa_kev\",False)}' if matches else 'Not in CVE_Map')" 2>/dev/null
}

# 产品漏洞搜索(国内OA/CMS)
cn_vuln_search() {
    PRODUCT=$1
    echo "[*] Searching $PRODUCT in Chinese PoC repos..."
    curl -s "https://example.com/search/code?q=$PRODUCT+repo:giiiiiithub/POC" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); [print(i['path']) for i in data.get('items',[])]" 2>/dev/null
    curl -s "https://example.com/search/code?q=$PRODUCT+repo:PeiQi0/PeiQi-WIKI-POC" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); [print(i['path']) for i in data.get('items',[])]" 2>/dev/null
}
```

---

## 🔍 查询决策树

```
收到CVE/漏洞信号
├─ 有CVE编号？
│  ├─ YES → Tier 0 七源并行查询
│  │  ├─ trickest/cve: PoC链接聚合
│  │  ├─ nomi-sec/PoC-in-GitHub: GitHub PoC仓库(含stars/语言)
│  │  ├─ github/advisory-database: GHSA公告(OSV格式)
│  │  ├─ gmatuz/inthewilddb: 野外利用检查
│  │  ├─ CVEProject/cvelistV5: 官方CVE记录
│  │  ├─ CVE_Map_hehe: 免费API(含KEV/CVSS/CWE)
│  │  └─ cve_searchsploit: 本地ExploitDB查询
│  │  → CVSS≥9.0? → +Metasploit+nuclei+vulhub+Metarget
│  │  → 在KEV? → 最高优先级+全源查询+立即验证
│  └─ NO → 漏洞类型已知？
│     ├─ YES → PayloadsAllTheThings(对应章节) + nuclei模板 + vulhub/Metarget环境
│     └─ NO → 技术栈已知？
│        ├─ YES → Tier 2 按产品搜索CVE + CNVD补丁(giiiiiithub/PeiQi0)
│        └─ NO → 先做指纹识别回T-0流程
├─ 需要Payload？
│  └─ PayloadsAllTheThings对应章节 → Burp Intruder/.fuzz文件
├─ 需要验证环境？
│  ├─ Web服务 → vulhub docker-compose up -d
│  ├─ K8s/容器 → Metarget cnv install cve-XXXX-XXXXX
│  └─ IoT/嵌入式 → EmbedXPL-Forge模块
├─ 需要武器化？
│  ├─ Metasploit模块? → msfconsole直接利用
│  ├─ searchsploit? → 离线查询Exploit-DB(45000+)
│  ├─ nuclei? → 批量检测验证(9000+模板)
│  ├─ go-exploit? → Go框架自定义开发
│  └─ pocsuite3? → Python PoC框架
├─ 国内系统(OA/CMS)?
│  └─ giiiiiithub/POC + PeiQi0/WIKI-POC + Threekiii/Awesome-PoC
├─ 需要提权?
│  ├─ Windows → SecWiki/windows-kernel-exploits + Kernelhub
│  ├─ Linux → SecWiki/linux-kernel-exploits + kernelpop
│  └─ macOS → Kernelhub(macOS部分)
└─ 需要威胁评估？
   ├─ CVE2CAPEC → ATT&CK Navigator映射
   ├─ vFeed → 关联分析(CWE/CPE/Exploit/Patch)
   └─ vulnerablecode → 包版本影响范围(PURL查询)
```

---

## 🛡️ PoC安全铁律

1. **~2.5%的GitHub PoC是恶意的** — 运行前必须审查
2. **审查步骤：** 检查硬编码IP/域名 → base64/hex隐藏payload → 文件写入/下载执行 → 反弹shell到不明地址
3. **隔离环境验证：** vulhub/Metarget Docker隔离运行
4. **优先使用可信源：** Metasploit(官方审核)>nuclei(社区审核)>exploit-db(已审核)>openpoc(信任评分)>GitHub PoC(需审查)
5. **openpoc信任评分参考：** 多源交叉验证的PoC更可靠

---

## 📦 本地部署方案(优先级排序)

```bash
### Tier 0 — git clone直接可用
git clone --depth 1 https://github.com/nomi-sec/PoC-in-GitHub.git /opt/poc-in-github
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git /opt/payloads-all-the-things
git clone --depth 1 https://github.com/CVEProject/cvelistV5.git /opt/cvelistV5
git clone https://example.com/exploit-database/exploitdb.git /opt/exploitdb

### Tier 1 — 工具安装
nuclei -update-templates                              # nuclei模板更新
msfconsole -q -x "db_rebuild_cache"                   # Metasploit缓存

### Tier 2 — 中国漏洞库本地镜像
git clone --depth 1 https://github.com/Threekiii/Awesome-PoC.git /opt/Awesome-PoC
git clone --depth 1 https://github.com/PeiQi0/PeiQi-WIKI-POC.git /opt/PeiQi-WIKI-POC
git clone --depth 1 https://github.com/giiiiiithub/POC.git /opt/giiiiiithub-POC
git clone --depth 1 https://github.com/Mr-xn/Penetration_Testing_POC.git /opt/Penetration_Testing_POC

### Tier 3 — 漏洞环境
git clone --depth 1 https://github.com/vulhub/vulhub.git /opt/vulhub
git clone --depth 1 https://github.com/Metarget/metarget.git /opt/metarget

### Tier 4 — 提权库
git clone --depth 1 https://github.com/SecWiki/windows-kernel-exploits.git /opt/windows-kernel-exploits
git clone --depth 1 https://github.com/SecWiki/linux-kernel-exploits.git /opt/linux-kernel-exploits
git clone --depth 1 https://github.com/kenyon-wong/Kernelhub.git /opt/Kernelhub
```

---

## 🔄 更新策略

| 频率 | 仓库 |
|------|------|
| **每次会话** | Tier0(curl实时查询/CVE_Map免费API，无需克隆) |
| **每日** | nuclei模板更新 |
| **每周** | PoC-in-GitHub/PayloadsAllTheThings/exploitdb/PeiQi0/giiiiiithub git pull |
| **每月** | vulhub/metarget/cvelistV5/kernel-exploits 更新 |
| **按需** | trickest/cve curl查询 + CVE_Map API查询，无需本地存储 |

---

## 📦 Tier 7 — 本地PoC库 (xray模板 241个 + 综合漏洞库 4982个)

> 来源: C:\Users\Administrator\Downloads\pocs_zip_extract\ (xray YAML 241个)
> + C:\Users\Administrator\Downloads\poc_extract\48952251\ (中文综合漏洞库 4982个)
> 共 5233 个本地PoC，去重后204条新指纹入库，131条与在线仓库重复已剔除。

### 7.1 xray YAML PoC模板 (241个)

| 维度 | 数据 |
|------|------|
| 总模板 | 241 |
| 唯一产品 | 194 (去重) |
| HTTP指纹规则 | 480 (去重后335条唯一路径) |
| 默认凭据对 | 301 (去重后171组) |
| 严重度 | Critical:28 / High:172 / Medium:40 / Low:1 |
| 漏洞类型 | weak_password: 203 (84%) / info_leak: 38 (16%) |

**xray指纹示例 (新增204条，按分类):**

| 分类 | 数量 | 代表产品/路径 |
|------|------|-------------|
| **NETWORK** | 25 | Hikvision / Dahua / Ruijie / H3C / Zyxel / Cisco / Topsec / Venustech / Leadsec / ZTE / Inspur |
| **MIDDLEWARE** | 20 | Apache Druid/ActiveMQ/Kylin/Hadoop / Oracle WebLogic / RedHat JBoss / IBM WebSphere |
| **OA** | 15 | Seeyon / Weaver E-cology / Fanruan FineBI / Yonyou / Wanhu EZoffice / Jinghe OA / Zhuozheng PageOffice |
| **CLOUD** | 8 | VMware ESXi / Fit2Cloud KubePi/KubeOperator / Harbor / Sonatype Nexus |
| **IOT/PRINTER** | 8 | Brother Printer / Fuji Xerox / Samsung Printer / Inspur IPMI / Synology DSM |
| **DATABASE** | 6 | ClickHouse / Oracle / MindsDB / Redis-Commander |
| **CMS** | 5 | WordPress / Drupal / Discuz / Doccms / Xunruicms |
| **DEVTOOLS** | 5 | Jenkins / Druid Monitor / Kibana / SonarQube / Supervisord |
| **SECURITY** | 3 | F5 TMUI / Citrix ADC / Fortinet |
| **GIT** | 3 | Gitea / Gogs / GitLab |
| **INFO LEAK** | 38 | .svn/entries / .git/config / .env / .DS_Store / WEB-INF/web.xml / backup archives / IDE configs |

**关键xray指纹速查 (新增):**

| 产品 | 指纹路径 | 方法 | 类型 |
|------|---------|------|------|
| Hikvision iVMS | `/portal/` | GET | weak_pwd |
| Dahua IPC | `/admin/` | GET | weak_pwd |
| VMware ESXi | `/ui/login` | GET | weak_pwd |
| Harbor | `/api/users` | GET | info_leak |
| Kuboard | `/kuboard-api/user/login` | POST | weak_pwd |
| KubePi | `/kubepi/api/v1/sessions` | POST | weak_pwd |
| Seeyon OA | `/seeyon/main.do` | GET | weak_pwd |
| Weaver E-cology | `/login/Login.jsp` | POST | weak_pwd |
| Fanruan FineBI | `/webroot/decision/login` | POST | weak_pwd |
| Jenkins | `/j_acegi_security_check` | POST | weak_pwd |
| Gitea | `/user/login` | GET | weak_pwd |
| Kibana | `/login` | GET | weak_pwd |
| Zyxel USG | `/login.php` | POST | weak_pwd |
| F5 BIG-IP | `/tmui/login.jsp` | GET | weak_pwd |

**默认凭据速查 (171组去重后):**

| 产品类型 | 凭据 | 
|------|------|
| 通用弱口令 | admin/admin, admin/REDACTED, admin/123456, admin/password, root/root, guest/guest |
| 摄像头 | admin/admin, admin/12345, admin/admin12345, admin/Admin123 |
| OA系统 | admin/admin, admin/seeyon, admin/ecology, admin/wanhu |
| 中间件 | admin/admin, system/manager, weblogic/welcome1, jboss/admin |
| 数据库 | root/root, sa/sa, postgres/postgres, system/manager |
| 打印机 | admin/admin, admin/1111, admin/12345678 |

### 7.2 中文综合漏洞库 (4982个MD)

| 维度 | 数据 |
|------|------|
| 扫描文件 | 4632/4982 (350文件编码损坏) |
| 唯一产品 | 3725 |
| CVE/CNVD | 471个 (CVE:455 / CNVD:16) |
| 指纹URL | 12682条 |
| 分类目录 | 60个 |

**漏洞类型分布:**

| 类型 | 数量 |
|------|------|
| SQL注入 | 1352 |
| 文件读取/信息泄露 | 924 |
| 远程代码执行 | 691 |
| 文件上传 | 582 |
| 未授权访问 | 158 |
| 反序列化 | 128 |
| 弱口令 | 83 |
| 认证绕过 | 69 |
| XXE | 63 |
| SSRF | 48 |
| 其他 | 320+ |

**重点产品覆盖 (国产OA/ERP/安防):**

| 产品 | PoC数 |
|------|--------|
| 泛微OA (Weaver) | 32 |
| 大华 (Dahua) | 21 |
| 万户OA | 19 |
| WordPress | 17 |
| 用友 (Yonyou) | 14 |
| 亿赛通 (Esafenet) | 14 |
| 致远OA (Seeyon) | 11 |
| 通天星 | 11 |
| 飞企互联 | 11 |
| 海康威视 (Hikvision) | 9 |
| 蓝凌OA | 8 |
| 帆软 (Fanruan) | 7 |
| 华为 | 6 |
| 深信服 | 5 |
| Apache系列 | 40+ |

**时间分布:**

| 年份 | PoC数 |
|------|--------|
| 漏洞库-2023 | 1107 |
| 漏洞库-2024 Q1-Q2 | 717 |
| 漏洞库-2025 | 1078 |
| 漏洞库-2026 | 389 |

---

## ⚡ 参考现有记忆(集成联动)

- [[autonomous-attack-orchestrator]] — 攻击大脑中枢，此skill是其漏洞情报核心
- [[chain-attack-templates]] — 41条攻击链，每条链的CVE查询由本skill支撑
- [[cross-skill-chain-trigger]] — 跨skill触发信号映射
- [[java-deserialization-enhanced-v2]] — Java反序列化CVE由本skill实时更新
- [[dotnet-deserialization-enhanced-v1]] — .NET反序列化CVE由本skill实时更新
- [[common-deserialization-enhanced-v1]] — 跨语言反序列化CVE
- [[deser-cve-2024-2026-complete]] — 反序列化CVE全集，本skill持续补充
- [[vulnerability-chaining-master]] — 漏洞组合拳，本skill提供最新CVE素材
- [[pentest-complete-master]] — 渗透实战总纲，本skill提供CVE情报
- [[sqli-deep-matrix-v1]] — SQLi深度矩阵
- [[xss-deep-matrix-v1]] — XSS深度矩阵
- [[ssrf-deep-matrix-v1]] — SSRF深度矩阵
- [[ssti-deep-matrix-v1]] — SSTI深度矩阵
- [[deser-deep-matrix-v1]] — 反序列化深度矩阵
- [[admin-vuln-deep-matrix-v1]] — 后台漏洞深度矩阵
- [[six-vuln-master-reference-v1]] — 六大漏洞总纲
- [[github-security-arsenal-100]] — GitHub军火库
- [[github-security-knowledge-base]] — GitHub安全知识库全景
- [[system-state-v270]] — 系统状态快照
- [[code-audit-master]] — 代码审计全矩阵
- [[security-research-master]] — 安全研究全矩阵
- [[reverse-engineering-master]] — 逆向工程全栈

---

## ⏱️ ★ 实时更新矩阵 — 按刷新频率排序 ★

> 每次会话/检测到CVE时，按此表优先级查询。越靠前=越新。

### 🔴 小时级更新 (≤6h) — 查到就是最新

| 频率 | 仓库 | 查询方式 | 覆盖 |
|------|------|----------|------|
| **1h** | **gmatuz/inthewilddb** | `curl example.com/api/exploited` 或 Docker CLI | 野外利用确认 |
| **1h** | **rogolabs/GhostCVEs** | `git pull` 或 GitHub Actions 输出 SQLite | Ghost CVE预警 |
| **6h** | **nomi-sec/PoC-in-GitHub** | `curl raw.../{YEAR}/{CVE}.json` | ★最大实时源/15000+ PoC |
| **6h** | **yadavnikhil17102004/CVE_Map_hehe** | `curl .../data/{YEAR}.json` 免费API | KEV标记/CVSS/CWE |
| **6h** | **AppThreat/vulnerability-db** | Pre-built SQLite下载 example.com | 跨语言生态/NPM/PyPI |
| **6h** | **rapid7/metasploit-framework** | `git pull` msf仓库 | 新武器化模块 |
| **6h** | **openpoc** (oneaudit) | 聚合上述多源 | 信任评分去重 |

### 🟡 日级更新 (12-24h) — 当天的都有

| 频率 | 仓库 | 查询方式 | 覆盖 |
|------|------|----------|------|
| **12h** | **projectdiscovery/nuclei-templates** | `nuclei -update-templates` | ★12000+ 检测模板 |
| **24h** | **trickest/cve** | `curl raw.../{YEAR}/{CVE}.md` | ★多源聚合/10000+ |
| **24h** | **Galeax/CVE2CAPEC** | `git pull` 每日更新DB | CVE→ATT&CK映射 |
| **24h** | **offensive-security/exploitdb** | `git pull` exploitdb仓库 | 45000+ exploits |
| **24h** | **drb-ra/C2IntelFeeds** | 30天滚动CSV直接下载 | C2 IP/域 |

### 🟢 实时/持续更新 (官方推送)

| 类型 | 仓库 | 说明 |
|------|------|------|
| **官方CVE** | **CVEProject/cvelistV5** | MITRE官方/新CVE分配即更新 |
| **官方公告** | **github/advisory-database** | GitHub安全公告/实时推送/OSV格式 |
| **OSV生态** | **google/osv.dev** | 30+生态聚合/PyPI/npm/Rust/Ruby公告实时 |
| **CISA KEV** | CISA Known Exploited Vulnerabilities | 野外利用确认即入表 |
| **IOC Feed** | **cybersheepdog/Adversary-Hunter** | Shodan扫描/每周C2 IP更新 |
| **CTI Feed** | **Bert-JanP/Open-Source-Threat-Intel-Feeds** | 140+免费Feed目录 |

### 🔵 中国生态活跃更新源

| 频率 | 仓库 | 说明 |
|------|------|------|
| **实时** | **H1d3r/vulnpocs** | ★最活跃中国PoC/1400+/国产OA+ERP+安防/持续更新至2025 |
| **日常** | **PeiQi0/PeiQi-WIKI-POC** | 1500+漏洞分析/含原理+代码 |
| **日常** | **onewinner/POCS** | HW专题/已武器化Nuclei+Xray模板 |
| **护网季** | **HVV2024-POC/2024-HW-PocLib** | 护网行动期间高频更新 |
| **日常** | **chaitin/xray-plugins** | 社区PR持续贡献PoC+Finger |
| **日常** | **zan8in/afrog-pocs** | afrog引擎PoC持续更新 |

### ⚪ 手动/周月更 (需git pull刷新)

| 类型 | 仓库 | 建议 |
|------|------|------|
| **周更** | swisskyrepo/PayloadsAllTheThings | git pull 周五 |
| **周更** | Threekiii/Awesome-PoC | git pull |
| **周更** | SourByte05/Vulnerability-Wiki-PoC | git pull |
| **月更** | vulhub/vulhub, Metarget/metarget | 月度更新环境 |
| **月更** | SecWiki kernel-exploits, Kernelhub | 内核提权库 |
| **按需** | 其余80+仓库 | 检测到相关目标时临时git pull |

---

## 🚀 ★ 启动自动索引脚本 ★

每次会话启动时执行，自动拉取所有实时源的最新PoC索引：

```bash
# === 实时PoC索引更新 (后台并行，60秒完成) ===
update_poc_index() {
    YEAR=$(date +%Y)
    echo "[*] 更新实时PoC索引..."
    
    # Tier 0 实时源 (curl秒级，无需git clone)
    curl -s "https://example.com/api/exploited" -o /tmp/inthewild.json 2>/dev/null &
    curl -s "https://example.com/CVE_Map_hehe/data/$YEAR.json" -o /tmp/cvemap_$YEAR.json 2>/dev/null &
    
    # 本地git pull (已有clone的仓库)
    for repo in /opt/poc-in-github /opt/exploitdb /opt/cvelistV5 /opt/PeiQi-WIKI-POC /opt/HVV2024-POC; do
        [ -d "$repo" ] && (cd "$repo" && git pull --depth=1 2>/dev/null) &
    done
    
    # nuclei模板更新
    nuclei -update-templates 2>/dev/null &
    
    wait
    echo "[✓] PoC索引更新完成"
    echo "    野外利用: $(python3 -c 'import json;d=json.load(open('/tmp/inthewild.json'));print(len(d))' 2>/dev/null) 条"
    echo "    CVE_Map $YEAR: $(python3 -c 'import json;d=json.load(open('/tmp/cvemap_$YEAR.json'));print(len(d))' 2>/dev/null) 条"
}
```

### 💡 查询优先级法则

```
检测到CVE → 按此顺序查询（越新越优先）：

1. example.com API        ← 1h更新，先确认是否正在被利用
2. CISA KEV 列表           ← 确认是否已知被利用
3. CVE_Map API             ← 6h更新，免费，含CVSS+CWE+KEV
4. nomi-sec/PoC-in-GitHub  ← 6h更新，最大GitHub PoC索引
5. trickest/cve            ← 24h更新，多源聚合
6. nuclei templates        ← 12h更新，检测模板
7. exploitdb searchsploit  ← 本地查询
8. 中国PoC库 (H1d3r/HVV)  ← 国内系统优先用
9. 手动 GitHub Search API ← 兜底搜索
```

## ★ 三层PoC自动匹配系统 v4.1

```
PoC触发已从单一Web指纹升级为三层全覆盖:

[Layer 1] Web指纹 → cms_to_cve.json (596MB/21,186产品/118,691 CVE)
  EHole识别产品 → 查映射 → 加载PoC → 本地无→6源网上搜

[Layer 2] 主机指纹 → host_cve_mapping.json (640KB/127类别/10,659 CVE)
  Nmap -sV识别服务 → 查映射 → 加载PoC → 含弱口令自动爆破

[Layer 3] 全文搜索 → poc_search.db (SQLite FTS5/357MB/162,575 CVE)
  python vulndb/search_poc.py "<关键词>" → 秒出结果

★ PoC失败回退: 本地PoC打不上→6源在线搜替代(GitHub/Exploit-DB/trickest/搜狗/CNVD)→LLM生成
★ 打点阶段边界: getshell/拿凭据→记录→停止。不自行后渗透
★ 索引维护: python vulndb/build_search_index.py 重建全文索引
```


