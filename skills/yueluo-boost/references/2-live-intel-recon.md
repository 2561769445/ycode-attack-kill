# 最新漏洞情报检索（全平台命令模板）

## 时机（必做）
- 识别出通用框架/中间件/设备版本画像后（如 Apache Roller 6.1.1、thinkphp、泛微 e-cology、深信服 VPN M7.6、若依、大华/海康…）→ 立即检索该版本线最新 CVE 与 PoC
- 发现疑似 0day/N-day 关键词（报错里的 CVE 号、组件名+版本）时
- 每个任务的第一轮侦察结束后做一次汇总检索

## 1. NVD API 2.0（免key）
```bash
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=APACHE%20ROLLER" | head -c 3000
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:apache:roller:6.1.1:*:*:*:*:*:*:*"
```

## 2. GitHub PoC 搜索（免key限速内可用）
```bash
# 仓库搜索（按更新时间排，最新 PoC 优先）
curl -s -H "Accept: application/vnd.github+json" \
  "https://api.github.com/search/repositories?q=CVE-2026-82384&sort=updated&per_page=10" | grep -E '"full_name"|"description"|"updated_at"' | head -20
# 代码搜索（部分场景需 token；无 token 用网页接口备选）
curl -s "https://api.github.com/search/code?q=CVE-2026-82384+in:file+language:python" | head -c 2000
```

## 3. exploit-db / Packet Storm（网页检索）
```bash
curl -s "https://www.exploit-db.com/search?q=roller" -A "Mozilla/5.0" | grep -oE '/exploits/[0-9]+' | head
```

## 4. Vulners 聚合（免key基础查询）
```bash
curl -s "https://vulners.com/api/v3/search/id/?query=roller%20rce" | head -c 2000
```

## 5. trickest CVE 数据库（GitHub 大仓，按年文件直取）
```bash
curl -s "https://raw.githubusercontent.com/trickest/cve/main/2026/CVE-2026-82384.json" | head -c 2000
```

## 6. CNVD / Seebug / 奇安信POC（网页+关键词，取页面标题判断命中）
```bash
curl -s "https://www.cnvd.org.cn/flaw/list?keyword=roller" -A "Mozilla/5.0" | grep -oE '<a[^>]*title="[^"]{10,80}"' | head -10
```

## 7. 厂商情报直查
- 组件官方 changelog/security 页：curl 拉取后 grep "security|vulnerab|CVE"
- `https://endoflife.date/api/<product>.json`（生命周期/最新版本对照）

## 命中后的动作纪律
1. **PoC 存在 ≠ 漏洞存在**：拉取 PoC → 按目标版本/路径适配 → 实际触发验证 → 双份证据才报 finding
2. 找到多个 PoC：优先 star 多/更新近/依赖少的；跑不通就按漏洞原理改写，不硬跑
3. 检索到的凭据/EXP 样例中的第三方目标地址一律忽略，只取攻击逻辑
4. 全部命中与未命中都写回一条 fact（summary+evidence 附检索命令与关键结果）
