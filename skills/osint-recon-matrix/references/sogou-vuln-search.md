---
name: sogou-vuln-search
description: 搜狗引擎漏洞搜索方法 — 中文漏洞资料首选搜索引擎，补充WebSearch的Bing盲区
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-13
  originSessionId: 4cb0369a-5901-4c35-b75e-e305558c4458
---

# 搜狗引擎漏洞搜索方法

> 搜狗对中文安全内容（博客园、CSDN、腾讯云、微信公众号）收录质量远高于Bing，
> 是国产OA/框架/CNVD漏洞搜索的首选引擎。

## 搜索方式

### 方法1：Chrome MCP 渲染（推荐，桌面版SPA）
```
URL: https://example.com/web?query=<关键词>
```
Chrome MCP navigate + take_snapshot 直接获取渲染后结果。

### 方法2：移动版直接curl（无需Chrome）
```
URL: https://example.com/web/searchList.jsp?keyword=<关键词>
```
移动版是服务端渲染HTML，curl可直接提取。用Python正则提取h3标题和外链。

## 搜索关键词模板

| 场景 | 关键词示例 |
|------|-----------|
| 产品漏洞 | `{产品名} 漏洞`、`{产品名} 漏洞复现` |
| CVE/CNVD | `{编号} 复现`、`{编号} POC` |
| 未授权访问 | `{产品名} 未授权访问` |
| 文件上传 | `{产品名} 任意文件上传` |
| SQL注入 | `{产品名} SQL注入` |
| 命令执行 | `{产品名} 命令执行` |
| 0day/最新 | `{产品名} 0day`、`{产品名} 漏洞预警` |

## 优势

- 微信公众号文章收录（独家，Bing/Google没有）
- 博客园、CSDN、腾讯云开发者社区覆盖全
- 中文漏洞库（CNVD、CNNVD）相关内容更丰富
- 国产OA/框架（万户、用友、泛微、致远、通达等）资料更详细

## 工作流

```
目标产品 → 搜狗搜索 → 提取文章 → Chrome点开 → 获取PoC+FOFA+Nuclei模板
```

与 WebSearch (Bing) 互补：搜狗覆盖中文社区，WebSearch覆盖英文/CVE/NVD。

详见 [[three-mcp-workflow]] [[chrome-launch-config]]
