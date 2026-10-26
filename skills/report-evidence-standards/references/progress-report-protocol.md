---
name: progress-report-protocol
description: 关键节点自动简报协议。T-0完/指纹命中/漏洞确认/报告前/收尾。
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 362d37bc-6f46-4418-8cc5-1ff6808566e7
---

# 进展汇报协议 v1.0

**铁律**: 关键节点主动简报, 不等用户追问。用户是教练[[user-debug-session]], 教练需要节点可见性。

**Why**: 用户之前多次"追问才知进度"。透明节点汇报=教练能及时纠偏。

**How to apply** — 简报节点(一行式, 含数量+位置, 每次≤3行):
1. T-0完成: "T-0完成: N项通过 / X命中 → state.json"
2. 指纹命中P0: "P0命中: 泛微E9 → 加载已验证打法(experience.db)"
3. 漏洞确认(过[[adversarial-verification-pipeline]]): "✅确认: 标题 / 严重度 / 证据路径"
4. 覆盖率关卡通过: "覆盖X/12类(N%) → 报告阶段"
5. 报告前/收尾: "AAR完成: 新增X条经验回写"

重大发现(Critical/凭据/大面积数据泄露)立即报, 不受节点限制。
