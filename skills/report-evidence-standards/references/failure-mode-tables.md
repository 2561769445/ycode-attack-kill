---
name: failure-mode-tables
description: 攻击失败→最常见根因→次优路径速查。死胡同前先查表。
metadata: 
  node_type: memory
  type: reference
  originSessionId: 362d37bc-6f46-4418-8cc5-1ff6808566e7
---

# 失效模式表 v1.0

**用法**: 攻击受阻先查表, 不凭临场发挥。表中路径全部失败并记录原因到state.json, 才算真死胡同。

| 失败信号 | 最常见根因 | 次优路径 |
|---|---|---|
| 403目录 | 路径归一化/黑名单/方法限制 | HPP+41路径变形+17Header+HTTP降级 [[fuzz-dir-bypass-skill]] |
| 上传被拒 | 扩展名/内容/大小校验 | 14维矩阵降级(polyglot/.htaccess/路径穿越/竞态) [[file-upload-exploitation-skill]] |
| WAF拦注入 | 规则命中关键字 | Unicode/Hex/拼接/分块/垃圾参数 [[waf-bypass-enhanced-2025-2026-v3]] |
| 爆破锁定 | 频率/失败次数策略 | 低慢+凭证填充+多源分散 |
| IDOR无回显 | 参数名猜错 | 枚举20+同类端点变体+版本降级 [[pentest-id-chaining-iron-rule]] |
| SQLi无回显 | 盲注未接外带 | Error-based/OOB DNS+时间盲注 [[sqli-deep-matrix-v1]] |
| 默认凭据全失败 | 定制密码策略 | MD5优先爆破+JS找默认密码+重置流程 |
| 登录401/未登录/登录失败 | 接口格式不匹配(vul50实战13个未破项共同根因) | login_fuzz.py自动组合(端点×form/json×字段名×凭据), token找Cookie再Header |
| Fastjson/Log4j无回显 | 目标不出网或未接OOB | 先起callback平台+dnslog域名确认出网 [[xxe-xsw-oob-playbook]] |
| 只见登录页 | 前台无漏洞 | 20后台路径/API命名空间枚举/子域再收集 |
| 不出网 | 目标无外连 | DNS外带/写文件回显 [[deser-deep-matrix-v1]] |
| 上传成功不解析 | 路径/后缀不解析 | 找解析点+文件名竞态+覆盖config |

**死胡同判定流程**: 失败→查表→次优路径全部失败→记录原因进state.json tried字段→才允许标记"此路不通"。

## v4防御性模式表 (2026-08-14, deepseek defensive-patterns+postmortem移植)

| 失败信号 | 最常见根因 | 次优路径 |
|---|---|---|
| curl超时 | 代理/网络/目标无响应混为一谈 | 正交上报: 超时/非零退出/信号/网络错误各自独立记录; 没有连接拒绝证据不写"目标无响应" |
| exit 0但无输出 | 工具静默失败(fscan/curl -s常见) | "exit 0无输出"≠成功, 单独标记, 换工具复核 |
| 代理层错误被吞成"请求失败" | 上层适配泛化 | 保留下层具体错误码(407/证书错/超时), 报告写真实错误不写泛化失败 |
| 目标回显污染本地 | 目标HTML/JS/命令输出直接进本地执行/env | 清洗后才进本地命令; 临时文件0700+随机名防路径劫持 |
| 操作目标主机误删真实文件 | 符号链接/junction跟随 | 删除前先判link类型, 确认真实目录才递归 |
| 单个skill抛错杀死全链 | 无异常隔离 | 每skill独立try/catch, 失败记录后续步骤继续 |
| 多目标并发状态混乱 | 把"Agent running"当"任务有结果" | 显式等待区间(下发回执→idle), 处理"无事可等"分支 |
| 自检全绿但功能不可用 | 测试没走真实加载路径 | postmortem0001教训: 行覆盖≠行为覆盖, 验证必须走真实入口路径跑一次 |
| 诊断归因错误 | 共享前缀+非零退出当失败 | 多证据合取; 信息性通知与致命行区分(landlock教训) |
| HTTP 200当验证成功 | 就绪≠成功 | 验收命名确切origin(页面渲染/字段存在/数据包内容差异) |
| 重复发同一payload | 结果未分析就重试 | 防重守卫: 连续3次强制换路径(persona-tools/repeat_guard.py) |
