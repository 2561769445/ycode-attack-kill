---
name: coverage-gate-checklist
description: "per-target 12大类强制覆盖清单。核心类未勾→自动生成攻击任务, 禁止报\"无漏洞\"。"
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 362d37bc-6f46-4418-8cc5-1ff6808566e7
---

# 覆盖率关卡 v1.0

**铁律**: 每个目标维护覆盖清单, 核心类未打勾→自动生成攻击任务入队继续打; 覆盖率<80%且核心类未全勾→**禁止报"无漏洞"**; 报告必须附覆盖统计表(类名|状态|备注)。

**Why**: 系统性漏测全出在"没打勾的类"(后台面板/云存储/移动端API)。防漏不能靠人记, 要机器关卡。

**How to apply** — 12大类(每类有对应skill/记忆):
1. 前端JS全量挖掘 → [[external-resource-checklist]] [[js-reverse-engineering-enhanced]]
2. 后台路径20个必测 → [[admin-panel-missed-lesson]]
3. 目录爆破+403绕过 → [[fuzz-dir-bypass-skill]]
4. 云存储12类 → [[cloud-bucket-takeover]]
5. API未授权+BOLA四维 → [[api-unauthorized-testing]] [[apikit-burp-api-discovery-skill]]
6. API版本/移动端差异 → [[api-version-differential-skill]] [[mobile-api-differential-skill]]
7. ID串联6条 → [[pentest-id-chaining-iron-rule]]
8. 默认凭据+密码全功能 → [[default-credential-blitz-skill]]
9. 文件上传14维 → [[file-upload-exploitation-skill]]
10. 登录全链路6入口 → [[login-flow-full-chain-skill]]
11. 敏感文件泄露 → [[sensitive-file-leak-exploit-skill]]
12. 凭据追到底 → [[bjwhy-after-action-review]]

- 联动 [[target-state-machine]] 的 coverage.checked 数组; 未勾类→自动生成攻击任务进queue
- 核心类 = 1/2/3/5/7, 必须全勾; 其余按目标实际攻击面豁免需写明理由
- **分级阈值(自适应关卡)**: state.json 的 tier 字段决定门槛: P0高价值→覆盖80%+核心全勾; P1→70%+核心全勾; P2低价值→60%+核心类1/2/5/7全勾。tier 在 `state_init.py` 第三参数设置。验证票数见 [[adversarial-verification-pipeline]] 第5条
