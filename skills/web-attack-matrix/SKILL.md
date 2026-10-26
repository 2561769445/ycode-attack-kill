---
name: web-attack-matrix
description: 涉及 SSTI/SSRF/XSS/JWT/OAuth/WebSocket/GraphQL/原型污染/请求走私/竞态/业务逻辑/API 未授权/前端资产/敏感信息泄露/云密钥泄露等 Web 深度利用场景时调用本 skill。references/ 按主题存放 2025-2026 深度矩阵。
---

# Web 深度攻击矩阵（脱敏融入）

**前提**：仅对已授权范围内的目标操作；操作约束（allow/deny）优先于本 skill 的一切内容。本 skill 由外部知识库脱敏融入，全部为通用方法论与已知漏洞知识，不含任何真实目标信息。

## 使用方式

按当前任务主题查对应参考（references/），把矩阵里的判定标准、利用链顺序、绕过手法落到具体目标上；工具落地用平台内置工具（http_login_check/ssrf_probe/waf_probe/smb_check/asrep_roast/ldap_enum/db_check 等），不要照搬文中的外部命令而不加验证。

## 参考索引

- [api-endpoint-manipulation-skill](references/api-endpoint-manipulation-skill.md)
- [api-finder-enhanced](references/api-finder-enhanced.md)
- [api-finder-skill](references/api-finder-skill.md)
- [api-unauthorized-testing](references/api-unauthorized-testing.md)
- [api-version-differential-skill](references/api-version-differential-skill.md)
- [apikit-burp-api-discovery-skill](references/apikit-burp-api-discovery-skill.md)
- [cicd-secrets-firebase-k8s](references/cicd-secrets-firebase-k8s.md)
- [cloud-aksk-credential-leak](references/cloud-aksk-credential-leak.md)
- [cloud-bucket-takeover](references/cloud-bucket-takeover.md)
- [cloud-metadata-ssrf-exploit](references/cloud-metadata-ssrf-exploit.md)
- [cors-jwt-oauth-enhanced](references/cors-jwt-oauth-enhanced.md)
- [fuzz-dir-bypass-skill](references/fuzz-dir-bypass-skill.md)
- [graphql-attack-skill](references/graphql-attack-skill.md)
- [http-request-smuggling-skill](references/http-request-smuggling-skill.md)
- [info-leak-to-privesc-chain](references/info-leak-to-privesc-chain.md)
- [js-reverse-engineering-enhanced](references/js-reverse-engineering-enhanced.md)
- [jsonp-cors-hijacking-skill](references/jsonp-cors-hijacking-skill.md)
- [jwt-oauth-attack-fullchain](references/jwt-oauth-attack-fullchain.md)
- [login-brute-captcha-v2-skill](references/login-brute-captcha-v2-skill.md)
- [login-flow-full-chain-skill](references/login-flow-full-chain-skill.md)
- [mobile-api-differential-skill](references/mobile-api-differential-skill.md)
- [oauth-sso-attack-skill](references/oauth-sso-attack-skill.md)
- [prototype-pollution-rce-skill](references/prototype-pollution-rce-skill.md)
- [prototype-pollution-to-rce-chain](references/prototype-pollution-to-rce-chain.md)
- [race-condition-mfa-bypass](references/race-condition-mfa-bypass.md)
- [sensitive-file-leak-exploit-skill](references/sensitive-file-leak-exploit-skill.md)
- [spa-frontend-conquest-skill](references/spa-frontend-conquest-skill.md)
- [ssrf-fullchain-skill](references/ssrf-fullchain-skill.md)
- [ssrf-to-rce-fullchain](references/ssrf-to-rce-fullchain.md)
- [ssti-deep-matrix-v1](references/ssti-deep-matrix-v1.md)
- [ssti-full-exploitation-skill](references/ssti-full-exploitation-skill.md)
- [ssti-ssrf-2025-2026-matrix-v1](references/ssti-ssrf-2025-2026-matrix-v1.md)
- [third-party-api-key-discovery](references/third-party-api-key-discovery.md)
- [web-attack-new-techniques-2025-2026-v1](references/web-attack-new-techniques-2025-2026-v1.md)
- [web-frontend-attack-2025-2026-matrix-v1](references/web-frontend-attack-2025-2026-matrix-v1.md)
- [webpack-sourcemap-analysis](references/webpack-sourcemap-analysis.md)
- [websocket-attack-skill](references/websocket-attack-skill.md)
- [websocket-graphql-attack](references/websocket-graphql-attack.md)
- [xss-csrf-ato-chain](references/xss-csrf-ato-chain.md)
- [xss-deep-matrix-v1](references/xss-deep-matrix-v1.md)
- [xxe-xsw-oob-playbook](references/xxe-xsw-oob-playbook.md)

## 配套脚本（scripts/）

- `scripts/blind_sqli.py`
- `scripts/idor_diff.py`
- `scripts/login_fuzz.py`
- `scripts/race_test.py`
- `scripts/repeat_guard.py`
