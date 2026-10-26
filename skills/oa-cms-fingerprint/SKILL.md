---
name: oa-cms-fingerprint
description: 涉及国产 OA/CRM/CMS（用友/泛微/致远/蓝凌/万户等）、Shiro/Spring 系中间件指纹识别与已知漏洞匹配时调用本 skill。
---

# 国产 OA/CMS/中间件漏洞与指纹（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [active-framework-detection](references/active-framework-detection.md)
- [active-version-probing](references/active-version-probing.md)
- [advanced-cve-precision-enhancements](references/advanced-cve-precision-enhancements.md)
- [china-oa-cms-vuln-2025-2026-v1](references/china-oa-cms-vuln-2025-2026-v1.md)
- [cms-cve-mapping-system-v1](references/cms-cve-mapping-system-v1.md)
- [ehole-fingerprint-tool](references/ehole-fingerprint-tool.md)
- [fingerprint-active-probe](references/fingerprint-active-probe.md)
- [fingerprint-driven-poc-matching](references/fingerprint-driven-poc-matching.md)
- [fingerprint-passive-840](references/fingerprint-passive-840.md)
- [poc-full-coverage-system](references/poc-full-coverage-system.md)
- [precision-cve-matching](references/precision-cve-matching.md)
- [shiro-attack-enhanced](references/shiro-attack-enhanced.md)
- [springboot-actuator-attack](references/springboot-actuator-attack.md)
