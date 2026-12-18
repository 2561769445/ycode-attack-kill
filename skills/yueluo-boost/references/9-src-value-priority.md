# SRC/众测价值优先挖掘流程（ycode 体系提炼）

## 核心顺序（打点顺序按"离价值多近"排）
```
①未授权访问/信息暴露（零成本高产出）
②换 ID 越权（IDOR：每个对象 id 换账号重放）
③认证接管链（枚举 oracle→重置链→验证码缺陷→JWT/会话）
④写逻辑缺陷（支付/优惠券/审批流状态机）
⑤JS 钥匙（bundle 里的隐藏 API/密钥/调试开关）
⑥信息泄露驱动 pivot（heapdump/.git/Swagger/Druid→凭据→RCE）
⑦注入/RCE 硬打（双轨的行为驱动全参数 Fuzz）
```

## 业务逻辑六阶段（状态机映射法）
1. 画状态机：注册→登录→找回→改资料→下单→支付→退款→审批
2. 每个状态迁移点问：能否跳步/回退/并发/替换主体
3. 滥用案例：优惠券并发 5 发、退款部分+全额并发、审批跳步、支付金额负数、0 元下单
4. 竞态：并发同请求 5 发（Web Turbo Intruder/多线程脚本）
5. 组合：低危串链（见 vulnerability-chaining-master 的 13 铁律）

## 全类型覆盖矩阵（每目标过一遍，不偏科）
SQLi / XSS / SSTI / SSRF / IDOR / 越权 / CORS / 上传 / 命令注入 / 未授权 API / 信息泄露 / 安全头 / 弱口令 / 竞态 / 逻辑 / 反序列化 / prototype pollution / OAuth / WebSocket / smuggling

## JS 钥匙三 grep（每 JS 文件必跑）
```bash
grep -rE '(api|endpoint|baseURL|fetch|axios)\b' *.js | sort -u
grep -rE 'Bearer|Authorization|token|apikey|secret|access.?key' *.js
grep -rE 'localhost|127\.0\.0\.1|debug|staging|test' *.js
# 加 source map 还原：*.js.map → 源码目录树
```

## 框架指纹 → 专项字典
| 框架 | 指纹 | FUZZ 目标 |
|---|---|---|
| Spring Boot | Whitelabel Error | /actuator/heapdump /env /mappings /druid |
| ThinkPHP | thinkphp/runtime | 日志路径/历史 RCE 路由 |
| Laravel | csrf-token/XSRF | /.env /storage/logs /telescope |
| ASP.NET | __VIEWSTATE | web.config / elmah.axd |
| 芋道 | /admin-api/ | admin/system/user/page |
| Next.js | __NEXT_DATA__ | /api 路由 SSR 端点 |
| Nuxt | __NUXT__ | /api 路由 |
| phpyun | /wap/index.php | tiny 模块/ajaxreg 枚举/验证码三连 |

## 限额撞墙处理（worker 纪律补充）
- 429/402 配额类报错 → 该 key 该时段作废：**立即 fact 记录并转下一步/换方向**，不重试不等待
- 轮换由平台自动做（worker 无需处理），worker 只需避免在同一堵墙上反复撞

## 差分面（响应差异即信号）
- 同接口不同权限/角色/租户/参数 → 对比 body 长度/md5/字段集
- 例：job1=036 → 108436B；job1=abc → 48346B（有效 vs 拒收的字节差=过滤规律）
