---
skill: fuzz-dir-bypass
name: fuzz-dir-bypass-skill
description: 增强型目录爆破 v2.2 — dicc_core.txt(10k精选,2分钟) + 403 Bypass(41路径+17Header) + 目录深度递归(3级) + 全量fuzz_enhanced_final.txt(489k深度备选)
metadata: 
  node_type: memory
  type: reference
  originSessionId: ab983f60-a376-4e77-a71c-9bae936c7051
---

# fuzz-dir-bypass v2.2 — 增强型目录爆破 + 403绕过 + 深度递归

## 字典体系

```
路径fuzz:     dict/dicc_core.txt (10,034条, 默认, 2分钟)
              dict/fuzz_enhanced_final.txt (489,171条, 深度, 必须先问)

子域名爆破:   dict/subdomains_5k.txt (5,000条, 快速, SecLists)
              dict/subdomains_all.txt (110,000条, 深度, SecLists合并)

账号密码:     dict/usernames_top.txt (40条) + dict/passwords_merged.txt (9,238条)
              + wujing_passgen.py → ~500条域名定制
```

## 三阶段扫描 + 两项自动触发

### 阶段1: 核心字典快扫 (30-90秒)
```
ffuf -u URL/FUZZ -w dicc_core.txt -ac -mc 200,301,302,403,405 -t 30
或: python fuzz_spa.py URL dicc_core.txt
```

### 阶段1.5: 403 Bypass 自动触发 ⚠️ MingDong逆向
**触发条件**: 任何路径返回403 → 立即自动执行:

```bash
# 路径绕过 (8种最有效先测):
/bypass_path/%2e/  /bypass_path/..;/  /bypass_path/;/  
/bypass_path/;.css  /bypass_path/?error  /bypass_path/%09

# 全41种路径模式:
%2e/  %09  %20  %26  #/../  ..%00/  ..%0d/  ..%5c/
./    .;/   /.    /*    /./   /..;   /..;/    
;/    ;/..; ;.css ;.js  ?error
/api/..;/  /asset/..;/  /assets/..;/  /home/..;/
/images/..;/  /js/..;/  /resources/..;/  /static/..;/
.css  .html  .js  .json

# Header注入 (17种, 全部127.0.0.1):
X-Forwarded-For  X-Real-IP  X-Originating-IP  X-Remote-IP
X-Remote-Addr    X-Client-IP  X-Forwarded  Forwarded-For
Forwarded  Client-IP  True-Client-IP  X-Cluster-Client-IP
CF-Connecting-IP  Cdn-Real-Ip  Cdn-Src-Ip  
Fastly-Client-Ip  Ali-CDN-Real-IP

# 方法切换: GET→POST→PUT→PATCH→HEAD
# 协议降级: HTTP/1.0
```

### 阶段1.6: 目录深度递归 ⚠️ MingDong RouteScanner模式
**触发条件**: 发现API前缀或目录 → 自动对该前缀做3级深度递归:

```
Level 1: /PREFIX/v1/ /PREFIX/v2/ /PREFIX/admin/ /PREFIX/auth/ 
         /PREFIX/user/ /PREFIX/config/ /PREFIX/swagger-ui.html
         /PREFIX/druid/ /PREFIX/actuator/ /PREFIX/upload/

Level 2: /PREFIX/v1/users  /PREFIX/v1/auth/login  /PREFIX/v1/config
         /PREFIX/v1/upload  /PREFIX/v1/download  /PREFIX/v1/dict

Level 3: /PREFIX/v1/users/{id}  /PREFIX/v1/auth/register  
         /PREFIX/v1/config/db  /PREFIX/v1/upload/image
```

**规则**: 禁止猜端点名 → 只从JS源码提取。深度扫描用dicc_core.txt中匹配前缀的子集。

### 阶段2: 全量深度扫荡 (必须先问用户)
```
python fuzz_spa.py URL fuzz_enhanced_final.txt
```

## 关键检测
- SPA 200陷阱: curl对比manifest hash (不同=独立应用!)
- 403: 自动触发41路径+17Header+方法切换+协议降级
- 405: 自动换HTTP方法 (OPTIONS先探路)
- 500: 分析响应体泄露 (路径存在但后端报错)
- 发现独立应用: 立即下载全部JS chunk → 提取专属API

## 目录扫描深度规则
1. 初始扫描 (root level): `/`
2. 发现 API前缀: 深度扫描该前缀下2级
3. 发现 后台: 全量下载webpack chunk → 从JS提取所有端点
4. 发现 文件扩展名黑名单: 跳过 `3g2|3gp|7z|avi|bmp|css|csv|doc|docx|eot|gif|gz|ico|jar|jpeg|jpg|mp3|mp4|otf|pdf|png|ppt|rar|svg|swf|tar|ttf|txt|wav|webm|webp|woff|woff2|xls|xlsx|zip`

Found admin panel? → Download ALL JS bundles → extract backend API → test unauthenticated access.
Hit 403? → Auto-bypass with 41 paths + 17 headers.
Found API prefix? → Auto depth-recurse 3 levels.

Related: [[red-team-persona]] [[admin-panel-missed-lesson]] [[bjwhy-after-action-review]]
