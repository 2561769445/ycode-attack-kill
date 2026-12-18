# 供应链侦察自动化工序（G GitHub → 组织 → 人员 → 包 → CI）

> 获得一个公司/目标代号后的供应链情报收集流程。只收集公开信息，不越权。

## 1. 组织与人员
```bash
# GitHub org 全仓库（含归档/敏感命名）
curl -s "https://api.github.com/orgs/<org>/repos?per_page=100&type=all" | grep -E '"full_name"|"language"|"archived"' | head -40
# org 成员与个人仓库（人员个人页常放公司项目）
curl -s "https://api.github.com/orgs/<org>/members" | grep '"login"'
# commit 邮箱 → 内部命名规范/企业邮箱域（clone 后 git log --format='%ae' | sort -u）
```

## 2. 泄露面搜索
```bash
# 代码搜索（GitHub 代码搜索需登录；未登录用 grep.app / sourcegraph.com 公共实例）
https://grep.app/search?q=<org名>&filter[lang][0]=Go
https://sourcegraph.com/search?q=context:global+"<org域名>"+password&patternType=literal
# commit 历史里的密钥（trufflehog 扫全 org clone）
trufflehog github --org=<org> --only-verified
# gitleaks 扫单仓库
gitleaks detect --source=<repo> --report-path leaks.json
```

## 3. 包管理器（依赖混淆/投毒面）
```bash
# 内部包名提取（build 脚本/go.mod/package.json/pom.xml）
grep -E '"dependencies"|<artifactId>|require \(' -r <repo> | sort -u
# 公共注册表探测依赖混淆（npm/pypi 公网注册同名包名可用=混淆面成立）
curl -s https://registry.npmjs.org/<内部包名> | head -c 100     # 404 = 可抢注
curl -s https://pypi.org/pypi/<内部包名>/json | head -c 100
# Go 私有模块：GOFLAGS/GOPRIVATE 泄露、GOPROXY 指向
```

## 4. CI/CD 面收集
- GitHub Actions：`.github/workflows/*.yml` 里的 secrets 引用名（`secrets.X`）→ 推断内部密钥名
- self-hosted runner 中的第三方动作（tj-actions 类投毒面）
- JFrog/Nexus 制品库地址（从 yml/docker login 记录）→ 弱口令/匿名枚举

## 5. 前端供应链
- JS 里第三方 SDK 清单（统计、客服、上传组件）→ 各 SDK 的已知 XSS/配置错误
- CDN 域名 → 子域接管面（参考 3-cloud-storage 的接管判定）

## 6. 汇报
- 全部公开信息汇总为一条 fact（org 仓库数/人员/包名/CI 面/依赖混淆面）
- 依赖混淆成立 = high finding（公网可注册同名包 + 目标 build 系统拉取）
- 人员邮箱域 + 命名规范 = 后续钓鱼/密码喷洒的前提（仅授权时使用）
