---
name: mcp-permissions-dangerous-ops-policy
description: MCP三件套免弹窗策略+危险操作必须确认的永久铁律
metadata: 
  node_type: memory
  type: feedback
  originSessionId: c5a8ae2c-1c2c-42f0-b92b-51598da9c099
---

# MCP权限策略：免弹窗 + 危险操作确认

## 规则
三个MCP（burp、chrome-devtools、yakit）所有操作默认免弹窗允许，但以下危险操作必须向用户确认：

### Yakit 危险操作（必须确认）
- `mcp__yakit__delete_http_flow` — 删除HTTP流量数据
- `mcp__yakit__delete_ports` — 删除端口数据
- `mcp__yakit__delete_payload` — 删除payload字典
- `mcp__yakit__delete_yak_script_group` — 删除Yak脚本组
- `mcp__yakit__set_system_proxy` — 修改系统代理
- `mcp__yakit__set_project_options` — 修改项目配置
- `mcp__yakit__set_user_options` — 修改用户配置
- `mcp__yakit__switch_current_project_database` — 切换项目数据库
- `mcp__yakit__create_project_database` — 创建项目数据库
- `mcp__yakit__brute` — 爆破攻击（可能改密码/锁账户）

### Burp 危险操作（必须确认）
- `mcp__burp__set_project_options` — 修改项目配置
- `mcp__burp__set_user_options` — 修改用户配置
- `mcp__burp__set_proxy_intercept_state` — 修改代理拦截状态
- `mcp__burp__set_task_execution_engine_state` — 修改任务引擎状态

### 高危Bash操作（必须确认）
- `Bash(rm *)` — 删除文件
- `Bash(del *)` — 删除文件(Windows)
- `Bash(drop *)` — 删除数据库

**Why:** 用户明确要求：三个MCP都免弹窗默认全部允许操作，但危险操作如删库、改数据、改密码必须确认。

**How to apply:** 配置已写入 `.claude/settings.local.json` 的 `permissions.ask` 数组。`ask` 优先级高于 `allow`，即使有 `"*"` 通配符，这些危险操作仍会弹出确认框。
