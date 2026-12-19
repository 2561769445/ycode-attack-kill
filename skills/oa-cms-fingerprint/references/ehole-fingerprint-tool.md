---
name: ehole-fingerprint-tool
description: EHole指纹识别工具 — 在T-0/P0原有步骤基础上增加，不替代
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bfe60324-6742-4c1f-8dc8-a5d75fb7cf5f
---

# EHole 指纹识别工具 v1.0

## 工具位置

```
C:\Users\Administrator\Desktop\Claude\ehole_tool\ehole_windows\
├── ehole_windows.exe    # 11MB Go二进制
├── finger.json          # 24,981条指纹规则
├── poc.ini              # POC开关 (poc=yes, brute=yes, route=yes)
├── config.ini           # Fofa/Hunter API配置
└── dict/                # path.txt(47)+user.txt(2)+pass.txt(4)
```

## 指纹库规模

| 来源 | 数量 | 方法 |
|------|------|------|
| EHole finger.json | 24,981 | keyword 24,394 + faviconhash 587 |
| 微信 finger(1).json | 250 | keyword 217 + faviconhash 31 + 404 2 |
| 匹配位置 | body 13,192 / title 5,915 / header 5,874 | |

## 命令速查

```bash
# 单目标
ehole finger -u "https://example.com" -o result.json -p http://<IP>:8080

# 批量（文件每行一个URL）
ehole finger -l urls.txt -o batch_result.json

# Fofa批量
ehole fofaext -s 'domain="example.com"' -o fofa_assets.xlsx

# Fofa IP段
ehole finger -f <IP>
```

## ★ 打点链中的位置（增量补充，不替代原有步骤）

```
收到目标:
  T-0-5  [保留] curl -X OPTIONS → Allow头
  T-0-6  [保留] ?id=abc → 错误页指纹
  T-0-7  [保留] Server/X-Powered-By头
  T-0-8  [保留] /favicon.ico hash
  T-0-5A [新增] ★ EHole finger -u 目标 -o recon/ehole.json ★
                → 24,981规则并行匹配+40+子路径自动探测
                → 结果写入 fingerprints 表
```

- EHole 与原有 T-0 步骤**同时并行跑**，不是替代关系
- 原有步骤捕获简单指纹，EHole 提供 24,981 条深度匹配
- 重点：致远OA/金和OA/泛微/通达/万户/用友/帆软/金蝶/Druid/Nacos/Spring Boot/Shiro/JeecgBoot/UEditor
- EHole 自动探测的子路径列表可直接喂给 fuzz-dir-bypass 做二次爆破

## 输出JSON格式

```json
{
  "url": "https://example.com",
  "cms": "Access-Control",
  "server": "nginx",
  "statuscode": 200,
  "length": 910,
  "title": "页面标题"
}
```

**Why:** EHole 的 24,981 条指纹规则覆盖大量中国政企 CMS/OA/中间件，手动 grep header/body 做不到这个广度。T-0 原有步骤做基础指纹，EHole 做深度匹配，互补不替代。
**How to apply:** 收到目标后在 T-0 阶段和原有步骤同时并行跑，结果写入 DuckDB fingerprints 表。命中的 CMS/组件立即触发对应的专项 skill（如致远OA→shiro+fastjson、帆软→未授权、Druid→弱口令爆破）。

## ★ 指纹→PoC三层系统

```
EHole命中产品 → cms_to_cve.json (21K产品/118K CVE) → 自动加载PoC
  ↳ 主机层面: Nmap -sV → host_cve_mapping.json (127类/10K CVE) → 弱口令+PoC
  ↳ 兜底搜索: python vulndb/search_poc.py → poc_search.db (162K CVE) 全文搜索
  ↳ 无PoC: 6源网上搜(GitHub/Exploit-DB/trickest/搜狗/CNVD) → LLM生成
```

Related: [[poc-full-coverage-system]] [[fingerprint-driven-poc-matching]] [[fingerprint-passive-840]] [[fingerprint-active-probe]] [[internet-asset-collection-skill]]

## ★ EHole指纹库升级（2026-07-26实战更新）

### 指纹库规模
| 版本 | 数量 | 来源 |
|------|------|------|
| 原始 | 26,393条 | EHole内置 |
| finger(1).yaml新增 | 11,934条 | 外部指纹库 |
| 去重后合并 | **32,827条** | 当前版本 |
| 同步位置 | 4个工具目录 | 全覆盖 |

### 升级流程
```bash
# 1. 解析YAML指纹→EHole JSON格式
python parse_finger.py finger.yaml

# 2. 去重(按产品名)
# 3. 验证keyword格式(list,不是string!)
# 4. 合并→复制到所有EHole目录
```

### 实战扫描效果（[某地]交通2017个资产）
EHole+32827指纹→发现关键风险:
| 指纹 | 目标 | 攻击路径 |
|------|------|---------|
| AlibabaDruid | [某地]省机场集团 | Session窃取→后台越权 |
| Shiro | 某[已脱] | Key爆破→反序列化RCE |
| Jolokia | 公路建管平台 | JNDI注入→RCE |
| Docker_Daemon | example.com | 容器逃逸 |
| Actuator | [某地]ETC | heapdump→凭证提取 |
| 百度-UEditor | 甬公交平台 | SSRF→内网探测 |
| K8s_API | 公路建管平台 | API Server利用 |

### ★ EHole+测绘引擎联动
```
Fofa发现2017资产 → EHole 32827指纹扫描 → 命中8类关键风险
→ Druid→Session窃取 / Shiro→Key爆破 / Jolokia→JNDI
→ Actuator→heapdump / Docker→容器逃逸 / UEditor→SSRF
→ 自动触发对应skill攻击链
```
