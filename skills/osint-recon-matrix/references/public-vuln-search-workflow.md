---
name: public-vuln-search-workflow
description: 公开漏洞/PoC搜索流程——分层递进6层搜索，渗透必做不可跳过
metadata: 
  node_type: memory
  type: feedback
  project: true
  originSessionId: aa730ff8-c5c0-48a7-ba21-b216400583be
---

# 公开漏洞/PoC搜索流程

渗透每个新目标时，手工渗透和漏洞搜索必须**并行进行**，不可互相等待。

## 搜索分层（至少6层）

1. **L1 平台名精确搜索** — `<平台名> 漏洞 CVE poc exploit`
2. **L2 特征路径/参数搜索** — 用Burp抓到的URL路径和参数名搜
3. **L3 组件+版本号搜索** — 从响应头提取Server/版本号搜CVE
4. **L4 中国漏洞库搜索** — wooyun/CNVD/CNNVD + Yakit query_cve
5. **L5 同类产品漏洞借鉴** — 平台无公开→搜同类(用友/金蝶/泛微)
6. **L6 间接组件漏洞** — 前端JS库版本逐个搜

## 铁律

- 搜不到≠不存在漏洞，只是没人公开过，自己挖
- 搜不到不丢人（细分政务平台可能确实无公开PoC），但不能跳过搜索
- 万一L3搜到nginx有RCE，不搜就错过

**Why:** 久其DNA平台渗透时，Layer 6全搜一遍无结果，因该平台为细分政务低代码平台（全国几百套），无人公开挖过。但搜索流程必须走完。
**How to apply:** 每次渗透收到目标后，信息收集阶段同步启动WebSearch分层搜索，与Chrome/Burp/Yakit并行。

## ★ 测绘引擎搜索层（2026-07-26新增）

补充到公开漏洞搜索工作流第0层(资产发现层):
0.5 测绘引擎资产全量: Fofa+Hunter+Quake+Bing四引擎搜索目标行业全部暴露资产
    → Fofa(主力): domain+title组合,逐条IP/域名搜索
    → Hunter: IP反查,中文GBK编码
    → Quake: domain补充
    → Bing: 公交/交投等非gov域名发现
    → 输出: 按地市分列资产清单→入池后续CVE匹配
详见 [[internet-asset-collection-skill]]
