---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# GitHub安全知识库全景 v1.0

## 四大象限

```
           攻击 (Attack)
    Pentest/RedTeam/Exploit
    Web/Cloud/AD/Wireless
            │
  情报 ←───┼───→ 防御
  OSINT    │    BlueTeam/Hardening
  ThreatIntel  IR/Forensics/Malware
            │
           基础 (Foundation)
       Learning/CTF/Cert/Books
```

## 十大顶级资源速查

| # | 资源 | Stars | 一句话 | 何时用 |
|---|------|-------|--------|--------|
| 1 | **SecLists** | 53k | 渗透词库标准：目录/密码/子域名/API | 任何爆破场景 |
| 2 | **Nuclei** | 26k | YAML模板漏洞扫描，5000+社区模板 | 漏洞快速批量检测 |
| 3 | **BloodHound** | — | AD攻击路径可视化，自动找提权链 | 内网/域渗透 |
| 4 | **Maltego** | — | OSINT关系图谱，人员/域名/IP关联 | 信息收集阶段 |
| 5 | **Hashcat** | — | GPU密码破解，300+哈希类型 | 凭据爆破 |
| 6 | **CyberChef** | — | "网络瑞士军刀"，Web数据编解码 | 数据解码/编码 |
| 7 | **PayloadsAllTheThings** | — | Web攻击Payload全覆盖 | 注入/SSRF/SSTI/XSS |
| 8 | **Amass** | — | DNS/子域名枚举之王 | 资产发现 |
| 9 | **SpiderFoot** | — | 100+模块自动化OSINT | 被动信息收集 |
| 10 | **GTFOBins** | — | Linux提权速查：可用二进制绕过 | Linux提权 |

## RTX能力缺口对照 (31库分析)

### P0 — 立即补 (影响攻击成功率)

| 缺口 | 来源库 | 解决方案 |
|------|--------|---------|
| **Azure AD攻击** | Kyuu-Ji/Awesome-Azure-Pentest | ROADtools+MicroBurst+PowerZure → 新Azure skill |
| **2FA绕过** | awesome-social-engineering | Evilginx2 MITM代理 → 登录流程增强 |
| **云IAM深入** | JoasASantos/Cloud-PenTest | PMapper权限路径+Prowler反向利用 |
| **社工钓鱼框架** | awesome-social-engineering | SET+Gophish+Evilginx2组合 |
| **跨平台用户名关联** | jivoi/awesome-osint | Sherlock(400+站)+WhatsMyName+Holehe |

### P1 — 尽快补

| 缺口 | 解决方案 |
|------|---------|
| Nuclei模板驱动扫描 | 引入YAML模板机制 |
| Sigma/YARA规则集成 | 检测规则引擎 |
| linPEAS/winPEAS自动化 | 提权枚举增强 |
| Awesome-POC中文POC库 | 1000+POC直接复用 |
| OSINT API定价目录 | 自动选择最优API |

### P2 — 增强完善

| 缺口 | 解决方案 |
|------|---------|
| SpiderFoot全模块 | OSINT全面增强 |
| 安全数据集ML训练 | EMBER/BODMAS数据集 |
| 影片OSINT (yt-dlp) | 视频元数据提取 |
| 隐写检测 (StegOnline) | 图片分析增强 |
| Velociraptor端点采集 | 大规模证据提取 |

## 渗透阶段工具速查矩阵

| 阶段 | Top 5 工具 |
|------|-----------|
| **Recon** | Nmap, Masscan, Amass, SpiderFoot, Shodan |
| **OSINT** | theHarvester, Sherlock, Maltego, PhoneInfoga, GHunt |
| **Scan** | Nuclei, Nikto, WPScan, SQLmap, OpenVAS |
| **Exploit** | Metasploit, Commix, BeEF, Empire, Covenant |
| **PrivEsc(Linux)** | LinPEAS, GTFOBins, Linux Exploit Suggester, pwnkit, dirtycow |
| **PrivEsc(Win)** | winPEAS, PowerUp, BloodHound, Mimikatz, PrintSpoofer |
| **AD** | BloodHound, CrackMapExec, Impacket, Rubeus, PingCastle |
| **PostExploit** | Empire, Merlin, TrevorC2, dnscat2, Covenant |
| **Exfil** | DET, Iodine, Cloakify, DNSteal, PyExfil |
| **Cracking** | Hashcat, John, CeWL, hydra, Medusa |
| **Cloud** | Prowler, ScoutSuite, CloudMapper, S3Scanner, PMapper |
| **Web** | Burp, ZAP, sqlmap, ffuf, feroxbuster |

## 顶级学习资源

| 类型 | 资源 | 说明 |
|------|------|------|
| **书籍** | Web Application Hacker's Handbook | Web安全圣经 |
| **书籍** | RTFM (Red Team Field Manual) | 红队速查 |
| **书籍** | Hacker Playbook 3 | 渗透实战 |
| **课程** | OSCP/PEN-200 | 渗透认证 |
| **课程** | Open Security Training | 免费逆向/利用 |
| **靶场** | HackTheBox / TryHackMe / VulnHub | 实战环境 |
| **靶场** | PortSwigger Web Security Academy | Web专项 |
| **CTF** | CTFtime / picoCTF | 竞赛训练 |

## 自动触发信号

| 发现信号 | 自动执行 |
|---------|---------|
| Azure/O365域名 | AzureAD枚举(ROADtools+MicroBurst) |
| AD环境发现 | BloodHound采集+PingCastle评估 |
| MFA/2FA登录页 | Evilginx2 MITM代理尝试 |
| 社工钓鱼场景 | SET+Gophish框架部署 |
| 大数据量目标 | SpiderFoot全模块+ML异常检测 |
| Linux主机权限 | linPEAS+GTFOBins自动枚举 |
| Windows主机权限 | winPEAS+PowerUp自动枚举 |
| 云环境(AWS/Azure/GCP) | ScoutSuite+Prowler多平台审计 |
| 大量子域名 | Amass被动+主动+DNS暴力 |
| 未知文件/样本 | YARA+capa+沙箱分析 |

**Why:** 31个GitHub顶级安全知识库(合计200万+ Stars)的精华提炼。覆盖攻击/防御/情报/基础四大象限，每象限10+个专项仓库。发现RTX平台的Azure攻击、2FA绕过、云IAM深入等P0缺口。

**How to apply:** 
1. 渗透前查"工具速查矩阵"选对阶段工具
2. 发现信号→查"自动触发信号"→执行对应动作
3. 对照"能力缺口"逐步补强
4. 参考"学习资源"持续提升
