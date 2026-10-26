---
name: poc-full-coverage-system
description: PoC全覆盖系统v1.0 — Web指纹+主机指纹+全文搜索三层触发，163K PoC 100%可用
metadata: 
  node_type: memory
  type: project
  category: fingerprint
  priority: P0
  originSessionId: ed2b371a-3751-4bc7-883b-58072c52d132
---

# PoC全覆盖系统 v1.0

## 三层触发机制

```
162,671 本地PoC
│
├─ Layer 1: Web指纹 → cms_to_cve.json
│   118,691 (73.0%) 自动触发
│   EHole识别产品 → 查cms_to_cve → 加载PoC
│
├─ Layer 2: 主机指纹 → host_cve_mapping.json
│   10,659 (6.6%) 自动触发
│   Nmap -sV识别服务/OS → 查host_cve_mapping → 加载PoC
│   覆盖: linux_kernel, ubuntu, android, windows, docker, cisco,
│         vmware, mysql, postgresql, gitlab, nginx, apache...
│
└─ Layer 3: 全文搜索 → poc_search.db (SQLite FTS5, 357MB)
    162,575 全部可搜索
    渗透时搜任意产品/服务名 → 立即返回相关PoC
    用法: python vulndb/search_poc.py "openssh privilege escalation"
```

## 核心文件

| 文件 | 大小 | 用途 |
|------|------|------|
| `vulndb/cms_to_cve/cms_to_cve.json` | 596MB | Web指纹→CVE映射，21,186产品 |
| `vulndb/host_cve_mapping.json` | 640KB | 主机指纹→CVE映射，127产品类别 |
| `vulndb/poc_search.db` | 357MB | 全文搜索索引，162,575 CVE |
| `vulndb/search_poc.py` | - | 搜索工具 |
| `ehole_tool/ehole_windows/finger.json` | 4.6MB | EHole指纹库，26,243规则 |

## 构建脚本

| 脚本 | 作用 |
|------|------|
| `vulndb/cleanup_cpe_garbage.py` | 清理EHole中80条CPE垃圾规则 |
| `vulndb/cleanup_cms_cve.py` | 清理cms_to_cve.json，移除24条垃圾+357条截断 |
| `vulndb/plan_b_local_extract.py` | 从PoC MD文件提取Product&message=，43737新映射 |
| `vulndb/plan_a_v3_multisource.py` | trickest+CIRCL+OSV多源查询，192新映射 |
| `vulndb/build_host_mapping_v2.py` | 主机指纹映射，136产品类别，10659新映射 |
| `vulndb/build_search_index.py` | 全文搜索索引构建 |
| `vulndb/enrich_nvd_cpe_v2.py` | CPE→EHole v2（质量过滤版，待用） |

## 搜索用法

```bash
# 渗透中发现目标运行OpenSSH 8.9
python vulndb/search_poc.py "openssh 8.9"

# 发现Apache Struts
python vulndb/search_poc.py "struts2 rce"

# 搜索Linux提权
python vulndb/search_poc.py "linux privilege escalation kernel"

# 搜索特定CVE
python vulndb/search_poc.py "CVE-2024-6387"
```
