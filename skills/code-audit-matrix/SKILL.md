---
name: code-audit-matrix
description: 涉及源码/泄露代码审计（Java/PHP/.NET/Python）找漏洞链时调用本 skill。
---

# 代码审计矩阵（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [code-audit-2025-2026-enhanced-v1](references/code-audit-2025-2026-enhanced-v1.md)
- [code-audit-master](references/code-audit-master.md)
- [source-leak-code-audit-master](references/source-leak-code-audit-master.md)
