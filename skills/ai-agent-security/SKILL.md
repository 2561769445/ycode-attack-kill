---
name: ai-agent-security
description: 涉及 AI 应用、LLM 服务、MCP 服务、浏览器扩展的安全测试时调用本 skill。
---

# AI/Agent/MCP 安全矩阵（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [ai-agent-mcp-security-2025-2026-v1](references/ai-agent-mcp-security-2025-2026-v1.md)
- [ai-llm-security-matrix-v1](references/ai-llm-security-matrix-v1.md)
- [browser-extension-security-redteam-2026](references/browser-extension-security-redteam-2026.md)
- [mcp-permissions-dangerous-ops-policy](references/mcp-permissions-dangerous-ops-policy.md)
