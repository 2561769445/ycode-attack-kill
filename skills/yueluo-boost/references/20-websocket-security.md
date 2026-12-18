# WebSocket 安全测试（现代 SPA 盲区）

## 攻击类型
| 类型 | 原理 | 严重度 |
|---|---|---|
| CSWSH | 跨站页面建立 WS 连接，浏览器自动带 Cookie | High |
| 每消息授权缺失 | 握手有认证但后续消息不检查 | High |
| WS 帧注入 | 通过 WS 帧传 SQL/XSS/命令注入 | High |
| WS 竞态 | 并发 WS 消息绕过限制 | Medium |
| Origin 不校验 | 任意 Origin 都能连接 | Medium |
| 消息注入→权限提升 | 发送 admin 消息获得特权 | Critical |

## 工具（已部署 scripts/websocket_test.py）
- websocket-client: `pip install websocket-client`
- wscat: `npm install -g wscat`
- 浏览器 DevTools → Network → WS 标签

## 测试流程
1. 找 WS 端点：JS 中搜索 `new WebSocket(` 或 `wss://`
2. 握手分析：Origin 校验 / Token / Session
3. 无认证连接测试
4. 消息注入：WS 帧内传 SQL/XSS/命令
5. 每消息授权：换用户后重用消息
6. CSWSH：跨域页面连接测试
7. 并发竞态：多 WS 连接并发消息

## 深化
- WS 消息中如果包含其他用户的 session/数据 → IDOR
- WS 消息中的角色/权限字段 → 修改后测试权限提升
- WS 广播消息中是否有其他用户的数据 → 信息泄露
- WS 断线重连时 token 是否更新 → token 固定
