---
name: report-evidence-standards
description: 撰写渗透测试报告、整理证据链、复核判定标准时调用本 skill（与平台一键报告导出互补）。
---

# 报告与证据链标准（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [coverage-gate-checklist](references/coverage-gate-checklist.md)
- [failure-mode-tables](references/failure-mode-tables.md)
- [one-pass-validation-lessons](references/one-pass-validation-lessons.md)
- [pentest-evidence-chain-automation-v1](references/pentest-evidence-chain-automation-v1.md)
- [pentest-evidence-chain-automation](references/pentest-evidence-chain-automation.md)
- [pentest-id-chaining-iron-rule](references/pentest-id-chaining-iron-rule.md)
- [pentest-labs-150-final-state](references/pentest-labs-150-final-state.md)
- [pentest-report-skill-v2](references/pentest-report-skill-v2.md)
- [pentest-report-standards](references/pentest-report-standards.md)
- [progress-report-protocol](references/progress-report-protocol.md)
