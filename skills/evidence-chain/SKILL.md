---
name: evidence-chain
description: "渗透测试证据链存证约定：当任务需要在内置浏览器(IAB)里对目标站点做安全验证并归档漏洞证据（截图、HTTP 请求/响应、cookie、复现录像）时使用。定义 <workspace>/.moonfall/evidence/findings/<findingId>/ 目录结构、finding.json 字段，以及 tab.network 网络捕获与 tab.recording 录像的配套用法。"
when_to_use: "仅当用户要求对授权目标做渗透验证/漏洞存证，或要求把网络证据、截图、录像归档成可评审的证据链时。普通网页浏览、抓包排查、数据抓取不需要本技能。"
---

# 证据链存证（IAB 网络捕获）

漏洞结论只有配上可复核的证据才成立。本技能约定证据落盘结构与配套 API 用法；
浏览器选择、tab 绑定与常规自动化请先读 `browser.documentation()`。

## 目录约定

每个漏洞一个目录，全部放在工作区内：

```
.moonfall/evidence/findings/<findingId>/
  finding.json          # { "title", "severity", "target", "capturedAt" }
  poc.md                # 可选：复现步骤
  items/                # 证据文件
    <n>-screenshot.png
    <n>-network.json
    <n>-recording.webm
```

- `findingId`：简短 kebab-case（如 `sqli-login-20261007`）。
- `finding.json`：`title` 结论标题；`severity` 取 critical/high/medium/low；`target` URL 或主机；
  `capturedAt` ISO 时间。没有验证证据的猜测不建目录、不进报告。
- 聊天回复里引用这些工作区相对路径会自动出现文件预览卡，评审者可直接点开核对——
  每写完一个证据文件，把路径原样输出。

## 网络证据：tab.network

`tab.network` 是 CDP Network 域的只读观察面（仅 IAB；跨 kernel 存续）：

```js
const stats = await tab.network.start();      // 开始记录
// ……用 tab.goto / click 触发目标流量……
const { entries, stats: cur } = await tab.network.poll({ sinceSequence: stats.latestSequence });
const fs = await import("node:fs");
fs.writeFileSync(
  ".moonfall/evidence/findings/<findingId>/items/1-network.json",
  JSON.stringify(entries, null, 2),
);
cur.latestSequence;                            // 下一次 poll 的游标
```

- poll 增量前 20 条自动带 ≤256KB 内存预览响应体；完整体用
  `await tab.network.getResponseBody(requestId)` 获取（零截断，磁盘偏移索引读回）。
- 完整数据包无截断留底：除 Image/Media/Font/Stylesheet 外的资源完整体与 WebSocket 每帧
  负载（`wsPayload`）实时写入 `captureFile` JSONL（大响应体在 `responseBodyFull`，跨
  `.part2.jsonl` 轮转完整保留）——复核注入点与接口返回时优先读落盘行，不必逐条重新请求。
- 开启捕获即自动落盘：`stats.captureFile` 是 JSONL 会话日志绝对路径（单文件 1GB 轮转不停盘、
  数据零丢弃，崩溃最多丢最后 300ms），归档时把它**复制**进 `items/<n>-network.jsonl`
  （复制而非移动，stop 前原文件仍追加；有多 part 按 rotated 行的 nextFile 链全部复制）。
- 敏感头（Cookie / Authorization）会出现在 `requestHeaders` 中；归档即存证，不要手工精简，
  但对外分享前自行脱敏。
- `await tab.network.getCookies()` 取会话 cookie；验证完 `await tab.network.stop()` 收口。

## 截图与录像

- 截图：`nodeRepl.emitImage(await tab.screenshot())` 同时把 PNG Buffer
  `writeFile` 到 `items/<n>-screenshot.png`。
- 录像：`const job = await tab.recording.start()`，复现完成后
  `await tab.recording.status(job.id, { outputPath: ".moonfall/evidence/findings/<findingId>/items/<n>-recording.webm" })`
  落盘（workspace 相对路径，.webm 结尾）。

## 纪律

- 只对授权目标取证；证据目录按 findingId 一漏洞一目录，补充证据追加不覆盖。
- 单条命令失败先换观察角度（不同注入点/协议层），不要同 payload 重试三次以上。
- 结论分级必须能被 items/ 里的证据独立复核；复核不了的降级为"待验证"，不入 finding.json。

## 全量数据包字段（2026-11-03 起强制 — 流程图"查看详情"直接渲染）

每个 finding.json 必须包含以下三个字段（缺一不可），它们会被主进程透传到渗透流程图，
用户点"查看完整报告"时**每一步的请求/响应数据包与截图**直接展示：

```json
{
  "description": "…(必填: 存在description才会透传整套字段)",
  "reproduction": ["步骤1…", "步骤2…"],
  "fix": "…",
  "stepPackets": [
    { "req": "GET /path HTTP/1.1\nHost: target\n(完整请求报文)", "resp": "HTTP/1.1 200 OK\n…(完整响应报文)" }
  ],
  "stepScreenshots": [
    { "step": 1, "note": "未授权访问返回学籍数据", "img": ".moonfall/evidence/findings/F-001/shot-1.png" }
  ],
  "evidenceImages": [".moonfall/evidence/findings/F-001/shot-1.png"],
  "derivedFrom": []
}
```

- `stepPackets`：与 reproduction 步骤一一对应，每元素 `{req,resp}` 纯文本完整 HTTP 报文
  （请求行+头+体 / 状态行+头+体；敏感令牌可截断中段但保留首尾）。
- `stepScreenshots`：`img` 用 workspace 相对路径；`note` 一句话说清截图证明什么。
- `evidenceImages`：全部证据图相对路径数组。
- 落盘每个 finding 时当场填；**任务收尾必须运行增强脚本兜底补全**：

```bash
python "C:/Users/Administrator/Desktop/ycode/resources/tools/ycode-dashboard/enrich_findings.py" --ws <workspace绝对路径>
```

脚本会从 capture JSONL / 端点矩阵 / 写矩阵 / traffic / probe-response 五路自动匹配补齐
stepPackets 与 stepScreenshots——即使 agent 漏填也会被补上，双保险。
