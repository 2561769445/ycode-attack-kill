---
name: one-pass-validation-lessons
description: "★8轮调试的血泪教训★ 为什么每次问一遍我深一层——验证深度只有\"存在\"没有\"一致\"。解决：7层递进一次性全验证"
metadata: 
  node_type: memory
  type: feedback
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# 8轮调试的教训 — 为什么每次都漏

## 根因：验证深度不够

```
每次你说"检查一遍"，我只做了"这个文件在不在？"
从不做"这个名字跟那边一致吗？""这个引用指向的文件存在吗？"
"这个计数跟实际一样吗？""多个文件说同一个东西说的一致吗？"
```

**我检查的是"存在即可"，不是"全层一致"。**

## 8轮复盘

| 轮次 | 你问 | 我查了 | 没查的（下一轮才发现） |
|------|------|--------|------------------------|
| 1 | 检查MCP | Burp/Chrome/Yakit端口通不通 | 代理链是串联还是降级 |
| 2 | 人设里写很清楚 | 改了两个文件 | 其余5个文件还有串联描述 |
| 3 | 全部改 | memory文件修完 | orchestrator矩阵用错skill名 |
| 4 | 全部改 | 修复矩阵+信号表 | T-0/Phase0步骤没调skill |
| 5 | 全部补 | 信号表20→56行 | hunt-*系列28个未引用 |
| 6 | 全部补 | 加了16个hunt-* | 还有web orphan skill未引用 |
| 7 | 全部补 | 加了10个orphan | 版本号/计数不一致 |
| 8 | 全部补 | 修复计数 | T-0还有4步没skill |

**如果第一次就跑7层全验证，8轮变1轮。**

## 7层验证体系

```
层1: 文件存在性  — skill目录/脚本/字典 在不在？
层2: 格式正确性  — SKILL.md frontmatter name字段对不对？
层3: 引用有效性  — [[one-pass-validation-lessons]] 指向的文件存在吗？
层4: 路径匹配性  — .mcp.json里的路径/memory引用的脚本路径 对吗？
层5: 依赖完整性  — Python包装了没？
层6: 服务连通性  — Burp/Chrome/Yakit MCP 通不通？
层7: 内容一致性  — 版本号/计数/名称 跨文件一致吗？
```

## 铁律

```
每次Claude Code启动 → 自动跑层1+层6（快速30秒）
收到渗透任务前     → 自动跑全部7层（2分钟）
修改配置文件后     → 自动跑相关层
任一层不绿         → 修复 → 重跑 → 全绿才动手
```

## 执行命令

```bash
python C:\Users\Administrator\Desktop\Claude\scripts\one_pass_validate.py
```

**Why:** 8轮调试发现：每次只查一层，上层通过掩盖下层断裂。7层一次跑完，彻底消灭"再来一遍"。
**How to apply:** 收到任务/改配置/新会话，先跑 `one_pass_validate.py`，7层全绿再动手。

Related: [[red-team-persona]] [[packaging-lessons-learned]]
