---
name: battle-status
description: "实时战况查询：用户问'战况/进度/挖到几个洞了/挖到了哪些漏洞/打到哪一步了'时,调用 ycode-dashboard MCP 的 dashboard/findings/flow 工具,把结果渲染成 markdown 表格直接回复;用户要图形面板时调 open_panel 拿 URL 并用内置浏览器打开。"
when_to_use: "用户询问渗透任务的实时进度、漏洞产出、流程状态,或要求图形化战况面板时。"
---

# 实时战况（battle-status）

ycode-dashboard MCP 提供只读战况数据（任务库 + 各 workspace 的 .moonfall/ 证据/知识库/账本）。

## 问答路由

| 用户问法 | 调用 | 输出格式 |
|---|---|---|
| "战况/进度/挖到几个洞了" | `dashboard` | 统计行 + 每任务卡一行 |
| "挖到了哪些漏洞" | `findings` | 漏洞表格: 等级徽章(🔴crit/🟠high/🟡med/🟢low)/标题/目标/时间/证据路径 |
| "打到哪一步了/流程" | `flow`（可带 workspace） | 按任务分段时间线, 漏洞事件🎯标注 |
| "看面板/图形化" | `open_panel` | 拿 URL → 用浏览器工具 goto http://127.0.0.1:8917（客户端内置浏览器内打开） |

## 纪律

- 数据是只读快照,每次询问都现调工具取最新,不要引用旧结果。
- findings 返回的证据路径是 workspace 相对锚点,用户要证据时把 items 目录下的文件路径原样给出
  （截图/抓包 json 可触发文件预览卡）。
- 漏洞数据只在 agent 按 evidence-chain 约定落盘后存在——空结果时如实说"暂无落盘发现",
  不编造进度。
- 面板 URL 只在本机可访问(127.0.0.1),提醒用户保持面板进程在跑(open_panel 会自动拉起)。
