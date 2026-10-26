---
name: osint-recon-matrix
description: 涉及外部资产收集、GitHub 泄露挖掘、漏洞情报检索（CVE/NVD/公开武器库）时调用本 skill。
---

# OSINT 与资产收集矩阵（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [github-security-arsenal-100](references/github-security-arsenal-100.md)
- [github-security-knowledge-base](references/github-security-knowledge-base.md)
- [github-vulndb-master-skill](references/github-vulndb-master-skill.md)
- [internet-asset-collection-skill](references/internet-asset-collection-skill.md)
- [osint-deep-2025-2026-matrix-v1](references/osint-deep-2025-2026-matrix-v1.md)
- [osint-recon-master](references/osint-recon-master.md)
- [public-vuln-search-workflow](references/public-vuln-search-workflow.md)
- [secknowledge-essence](references/secknowledge-essence.md)
- [sogou-vuln-search](references/sogou-vuln-search.md)
- [tide-wiki-redteam](references/tide-wiki-redteam.md)
