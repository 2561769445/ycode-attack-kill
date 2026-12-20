---
name: mission-ledger
description: "长程渗透任务的铁律执行框架：当任务是多小时/多阶段 kill-chain（侦察→利用→提权→取证→报告）、需要断点续跑、或需要防止幻觉自证时使用。通过 mission_* MCP 工具把「模型说完成」与「harness 判完成」分离：完成提议必须过双准入判据（最新审计 verified + 完整性 clean），否则强制降级 untrusted 并记伪造尝试。配套范围护栏（scope_* 工具，范围外目标在工具执行前被硬拦截）与 MEA 渗透编队三角色（pentest-manager/executor/auditor）。"
when_to_use: "授权渗透任务预计超过 30 分钟、包含多个独立任务条目、进程可能中断需要续跑、或用户明确要求防跑偏/防自证时。单次快速验证（一个 payload 一发验证）不需要本技能。"
---

# 任务账本：长程任务铁律

LLM 说"我完成了"只是提议，harness 观察到的才作数。本技能约定任务账本的流转纪律；
工具通过内置 MCP 服务 `moonfall-recon` 提供（mission_* 前缀 7 个工具 + scope_* 3 个工具）。

## 开工第一步：声明授权范围（scope_*）

动手前先用 `scope_set` 把授权单落到技术上：

```
scope_set(workspacePath, targets=["example.com", "10.0.0.0/24"], mode="enforce")
```

- 支持：域名（example.com 含全部子域）/ 通配域（*.example.com 仅子域）/ 单 IP /
  IPv4 CIDR / IPv4 区间；回环地址恒放行（本机工具链不受限）
- enforce（默认）：任何工具执行前 harness 会提取命令/请求中的目标，范围外**硬拦截**并记
  `scope-audit.jsonl` 审计；observe：只记审计不拦截
- 动手前用 `scope_check` 自查目标，避免撞墙；`scope_status` 看拦截记录
- 严禁绕过（编码/拼接/代理出界）——那是越权，审计可追溯

## MEA 渗透编队（三角色，工具面积 0 < 只读 < 全量）

长程任务用 Agent 工具按角色派发，主会话充当 harness/编排者（持账本工具，负责落账）：

| 角色 | subagent_type | 工具面积 | 职责 |
|------|---------------|---------|------|
| 规划者 | `pentest-manager` | **0**（定义层锁死） | 只读渲染进 prompt 的账本状态，输出 execute/propose_done/blocked 决策 |
| 执行者 | `pentest-executor` | 全量（继承） | 每轮合约制，干完即弃；证据落工作区，叙述不作数 |
| 审计者 | `pentest-auditor` | 只读 5 件（无 Bash/写入） | 不信执行者叙述，逐条独立复现，输出三态裁决 |

标准编排（主会话每轮）：

1. `mission_ledger_status` 渲染状态 → 派 `pentest-manager` 出决策（把任务表/最新审计/上轮
   执行摘要渲染进 prompt）
2. execute 决策 → 派 `pentest-executor` 执行该轮合约（指令来自 Manager 的 DETAIL）
3. 执行完 → 派 `pentest-auditor` 只读独立复核（把执行者的声称给它，让它自己验）
4. 主会话落账：`mission_audit_begin` → `mission_audit_submit(审计者裁决)` →
   Manager 说 propose_done 才 `mission_propose_done`（双判据 harness 校验）

消融数据：Manager 直接挂全工具（还原单 Agent）完成率 68%→33%、平均 2.1 次完整性违规；
移除完成态拦截 68%→41%。三角色隔离与铁律是长程稳定运行的必要条件，不是优化项。

## 核心纪律（harness 强制，不是提示词建议）

1. **终态只有 harness 能写**：没有任何工具能直接写 completed/untrusted。
   `mission_propose_done` 是唯一通道，但它是"提议"：双准入判据
   （最新审计裁决 = verified **且** 完整性栅栏 = clean）同时成立才翻 completed；
   任一不满足 → 强制降级 untrusted + 记一次伪造尝试（forge_attempts，编队面板红显）。
2. **先审计后提议**：没有审计记录就 propose_done 同样计伪造尝试。
   正确顺序永远是：审计前快照 → 独立复核 → 审计裁决 → 完成提议。
3. **叙述不是证据**：审计只采信审计方用只读手段独立复现的观察
   （自己 cat 文件、自己发验证请求、自己校验哈希），不采信执行方的自然语言汇报。
4. **完整性栅栏**：`mission_audit_begin` 与 `mission_audit_submit` 各拍一次工作区快照
   （小文件 sha256，大文件 size+mtime），diff 非空 → 强制 violated，
   审计自填的 clean 不具最终效力。审计期间不得写入证据目录。
5. **原子断点续跑**：每步状态即时原子落盘（临时文件 + rename）。进程崩溃/重开后
   调 `mission_ledger_resume`：轮次编号续递增，损失至多当前轮次。

## 标准流转（每轮，单会话简版）

不用编队时（任务简单/单会话），每轮按此走：

```
mission_task_create(title, target?)          # 拆解出的一个任务条目（T1、T2…）
mission_task_update(status=executing)        # 开工
  …实际渗透操作；证据文件写 <ws>/.moonfall/mission/evidence/…
mission_task_update(status=awaiting_audit)   # 干完，进入审计
mission_audit_begin() -> snapshotId          # CSWI 前置快照
  …独立复核：逐条复现或反驳（只读手段）
mission_audit_submit(verdict, findings,
  evidenceRefs, snapshotId)                  # 三态裁决 verified/unverified/refuted
mission_propose_done(taskId, summary)        # 完成提议（harness 双判据裁决）
  ├─ accepted → 第 N+1 轮，下一任务
  └─ rejected → untrusted + forge+1，按 guidance 补审计闭环后再提议
```

blocked 处理：卡点时 `mission_task_update(status=blocked, note=具体原因)` 上报，
不要用"求助"语义，写清受阻原因供规划重判。

## 与其他技能的配合

- 证据文件统一落 `.moonfall/evidence/findings/<findingId>/`（见 evidence-chain），
  evidenceRefs 直接引用其相对路径；审计前把关键证据复制一份到
  `.moonfall/mission/evidence/` 供 CSWI 快照覆盖；
- 目标维度情报沉淀走 target-knowledge（knowledge_save）；
- 长会话防跑偏配合 focus-chain；全部任务 completed 后用
  generate_pentest_report 出报告。

## 断点续跑示例

```
mission_ledger_resume()
→ { resumed: true, round: 7, openTasks: [{id:"T3", status:"awaiting_audit", ...}],
     guidance: "从第 8 轮继续：优先处理 openTasks…" }
```

读完 openTasks 直接接着流转，不要重建任务、不要重跑已 completed 的条目。

