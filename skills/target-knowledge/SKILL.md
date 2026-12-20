---
name: target-knowledge
description: "目标知识库约定：渗透会话开工先调 moonfall-recon 的 knowledge_load 读取目标的既有结论（攻击面/指纹/已验证漏洞/失败路径/时间线），过程中每有新确认就 knowledge_save 增量沉淀，跨会话复用、避免重复侦察与重复踩坑。"
when_to_use: "当对授权目标开始一轮新的渗透测试、或任务预计跨多轮会话时使用。一次性问答、与具体目标无关的任务不需要本技能。"
---

# 目标知识库（target-knowledge）

同一目标的第二次侦察不该重复第一次的劳动。知识库按目标落盘在
`<workspace>/.moonfall/knowledge/<target>/knowledge.json`，由 moonfall-recon 的两个工具维护。

## 字段语义

| 字段 | 放什么 | 例 |
|------|--------|----|
| attackSurface | 测绘/端口/目录探测确认存在的攻击面 | `{"url":"https://t/admin","port":8443,"source":"fofa"}` |
| fingerprints | 组件指纹（名称+版本+来源） | `{"component":"fastjson","version":"1.2.47","evidence":"错误页"}` |
| verifiedVulns | 复现成立的漏洞（带证据路径） | `{"name":"…","severity":"高危","evidence":".moonfall/evidence/…"}` |
| failedPaths | 打不通的路径及原因——防止重复尝试 | `{"path":"shiro 反序列化","reason":"key 无效，3 key 全试"}` |
| timeline | 关键事件流水（ISO 时间+一句话） | `{"at":"2026-10-09T10:00:00Z","event":"确认 WAF=安全狗"}` |

支持任意自定义扩展字段；merge 模式下对象递归合并、数组去重追加、标量覆盖。

## 工作流

1. **开工先读**：`knowledge_load {workspacePath, target}`。返回非空骨架时，把
   verifiedVulns/failedPaths 当作既定事实直接采用，不再重复验证；把 failedPaths 当作路径
   黑名单，优先清单外路径。
2. **随做随存**：每确认一条新事实就 `knowledge_save {workspacePath, target, data}` 增量合并——
   测绘结果进 attackSurface、指纹进 fingerprints、验证成立的进 verifiedVulns、
   打不通的进 failedPaths。存的时候带上证据的 workspace 相对路径，能和 evidence/ 目录互相对应。
3. **失败也是知识**：某条利用路径尝试 3 次失败，写进 failedPaths（原因+已试过的变体），
   下次会话（包括别人接手）不重复交学费。
4. **收尾核对**：任务结束前把 timeline 补全（起止时间、关键转折），知识库即该目标的完整交接文档。

## 纪律

- 只存"验证过的事实"，猜测和待验证项不进 verifiedVulns（可先放 timeline 说明存疑）。
- target 标识全程一致（就用测试授权书里的域名/IP），不要同目标换写法导致知识库分裂。
- 知识库内容属于工作区交付物，对客户脱敏由报告环节负责，库里保留完整事实。
