---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# GitHub安全军火库 v1.0 — 204个仓库精华

## 全景速览

| 象限 | 仓库数 | Top Star | 代表库 |
|------|--------|----------|--------|
| **红队/攻击** | 45 | PayloadsAllTheThings(73k) | 红队/渗透/C2/AD/漏洞/SSRF/SQLi/WAF绕过 |
| **蓝队/防御** | 30 | Sigma(10.5k) | SOC/IR/威胁狩猎/取证/逆向/加固/供应链 |
| **CTF/学习/工具** | 47 | SecLists(63.8k) | CTF/靶场/速查/认证/书籍/字典/数据集 |

## 十大神器（按实战频次）

| # | 仓库 | Stars | 一句话 | 何时用 |
|---|------|-------|--------|--------|
| 1 | **PayloadsAllTheThings** | 73k | 50+漏洞类Payload+绕过，渗透万能参考 | 任何Web攻击 |
| 2 | **SecLists** | 63.8k | 渗透字典标准：密码/目录/子域名/API | 任何爆破场景 |
| 3 | **Awesome-Hacking** | 85k | 155+精选清单元索引，安全资源总入口 | 找任何安全资源 |
| 4 | **BloodHound** | 10k+ | AD攻击路径可视化，自动发现提权链 | 域渗透/内网 |
| 5 | **Sliver** | 11k | Cobalt Strike顶级开源替代，多协议C2 | 后渗透持久化 |
| 6 | **Hashcat** | 19.8k | GPU密码破解，300+哈希类型 | 凭据爆破 |
| 7 | **Sigma** | 10.5k | 3k+检测规则，25+SIEM后端 | 检测规则对标 |
| 8 | **Amass** | 14.7k | OWASP子域名枚举，Maltego集成 | 资产发现 |
| 9 | **MobSF** | 18k | 移动端自动化渗透，Android/iOS一体 | 移动安全 |
| 10 | **Trivy** | 23k | 容器/IaC/漏洞/密钥/SBOM五合一扫描 | DevSecOps/云安全 |

## 按攻击阶段工具矩阵

| 阶段 | 顶级仓库 (Stars) |
|------|-----------------|
| **OSINT** | SpiderFoot(12.9k) / theHarvester(10.5k) / sn0int(2.5k) |
| **子域名** | Amass(14.7k) / Subfinder / OneForAll(8k) |
| **扫描** | Nuclei / ZAP / WPScan |
| **漏洞库** | PoC-in-GitHub(7k) / trickest/cve(7k) / Exploit-DB |
| **Web利用** | PayloadsAllTheThings(73k) / ysoserial(8k) / PHPGGC(4k) |
| **WAF绕过** | evilwaf / Advanced-SQL-Injection-Cheatsheet / bypassXSS |
| **C2** | Sliver(11k) / Havoc(7k) / Mythic |
| **AD攻击** | BloodHound(10k+) / Impacket / CrackMapExec |
| **提权Linux** | GTFOBins / LinPEAS / Linux Exploit Suggester |
| **提权Win** | LOLBAS / winPEAS / PowerUp / Mimikatz |
| **密码破解** | Hashcat(19.8k) / John(10.2k) / Probable-Wordlists(8.3k) |
| **字典** | SecLists(63.8k) / fuzzdb(8.6k) / OneListForAll(2.4k) |
| **云安全** | Prowler(11k) / cloudgoat(3k) / awesome-cloud-security(1.7k) |
| **容器/K8s** | Trivy(23k) / Falco / kube-hunter |

## 每库独特能力标注

| 仓库 | 独特之处 |
|------|---------|
| **PayloadsAllTheThings** | Burp Intruder专用文件+WAF绕过变体+CORS混淆 |
| **SecLists** | 2026新增LLM注入/K8s字典/MCP服务发现 |
| **Sliver** | mTLS+HTTPS+DNS+WireGuard多协议+会话劫持恢复 |
| **Havoc** | Demon反射DLL+睡眠混淆+调用栈欺骗 |
| **SigmaHQ/sigma** | 供应商无关→25+SIEM后端自动转换 |
| **0xFuffM3/BadSuccessor** | CVE-2025-53779 dMSA KDC逻辑缺陷, 微软不修 |
| **praetorian-inc/GitPhish** | 动态Device Code生成绕过15分钟过期 |
| **TCA-ISCAS/PromeFuzz** | LLM驱动Fuzzer, ACM CCS 2025论文 |
| **JulietSecurity/abom** | 递归解析GitHub Action传递依赖(Trivy攻击后构建) |
| **Metbcy/bomdrift** | 检测"年轻维护者接管"模式(xz后门模式) |
| **f6-dfir/Ransomware** | 唯一含工作解密器+威胁行为者追踪 |
| **KazKozDev/system-prompt-benchmark** | 唯一专注系统提示红队测试 |
| **ahow2004/injectlab** | 首个MITRE ATT&CK风格LLM安全框架 |
| **Dragon-ThreatResearchHQ** | 12k+IOC+17APT组织+每个威胁独立README |
| **allsmog/detonate** | 可自托管开源沙箱+AI报告, 无需第三方API |

**Why:** 3路Agent并行搜索115+个GitHub顶级仓库，覆盖红队45库/蓝队30库/CTF学习工具47库。每个仓库标注独特能力而非简单罗列。按攻击阶段组织便于实战速查。

**How to apply:** 
1. 需要Payload→PayloadsAllTheThings
2. 需要字典→SecLists
3. 需要C2→Sliver/Havoc
4. 需要AD攻击→BloodHound
5. 需要检测规则→Sigma
6. 需要云审计→Prowler
7. 需要容器扫描→Trivy

## ★ 测绘引擎工具矩阵（2026-07-26新增）

| 工具 | 类型 | 用途 |
|------|------|------|
| Fofa | 测绘引擎 | ★主力引擎,domain+title组合,逐条资产搜索 |
| Hunter(鹰图) | 测绘引擎 | IP反查,中文需GBK编码 |
| Quake(360) | 测绘引擎 | 补充搜索,全端口服务识别 |
| Bing/WebSearch | 搜索引擎 | 域名发现,公交/交投独立域名补充 |
| EHole | 指纹识别 | 与测绘引擎联动,发现资产→自动指纹→PoC匹配 |
| openpyxl | Excel解析 | 多Sheet资产清单全量读取 |

★优先使用Fofa(中文支持最好)→Hunter补IP→Quake补服务→Bing补域名
详见 [[internet-asset-collection-skill]]
