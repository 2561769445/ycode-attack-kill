---
skill: cicd-secrets-firebase-k8s
name: cicd-secrets-firebase-k8s
description: ★CI/CD+Firebase+K8s密钥泄露+云IAM提权 v1.0★ 2024-2025实战案例
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# CI/CD + Firebase + K8s 密钥泄露 + 云IAM提权 v1.0

## CI/CD 密钥泄露 — 2024-2025重大事件

| 事件 | 时间 | 影响 |
|------|------|------|
| tj-actions CVE-2025-30066 | 2025.3 | 2.3万仓库, 内存dump泄露AWS/GitHub/Docker密钥 |
| GhostAction | 2025.9 | 3325密钥从817仓库被窃 |
| CodeQLEAKED CVE-2025-24362 | 2025.1 | CodeQL token 1秒窗口, 竞态利用 |
| Ultralytics PyPI投毒 | 2024.12 | GitHub Actions注入→恶意PyPI包 |
| SpotBugs→reviewdog→tj-actions链 | 2024.12 | PAT泄露→多级供应链攻击 |

### 检测&防御
```yaml
# 1. Pin Actions到commit SHA
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

# 2. GITHUB_TOKEN只读
permissions:
  contents: read

# 3. OIDC替代长期密钥 (AWS/Azure/GCP)
- uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::...
    role-session-name: github-actions

# 4. 扫描工具
trufflehog git https://github.com/target/repo --only-verified
gitleaks detect --source . -v --no-git
```

## 密钥扫描工具对比(2024-2025)

| 工具 | 检测方式 | 验证 | 速度 | 适用场景 |
|------|---------|------|------|---------|
| **TruffleHog** | 700+detector+熵+在线验证 | ✅ | 慢 | 全历史深度扫 |
| **Gitleaks** | 150+正则 | ❌ | 极快 | pre-commit+CI阻断 |
| **detect-secrets** | 正则+熵+baseline | ❌ | 中 | 存量代码渐进治理 |
| **NoseyParker** | 188高信噪比正则 | ❌ | 快 | APK/代码仓扫描 |

### 推荐组合
```
commit → gitleaks pre-commit (快阻断) → push → CI gitleaks (SARIF报告)
       → 周度 TruffleHog 全历史 (验证存活密钥)
```

## Firebase 凭证泄露 — 移动端

### APK提取链
```
APK → jadx → res/values/strings.xml → google_api_key/project_id
APK → 解包 → google-services.json → database_url/storage_bucket/project_id
→ 匿名Auth: POST identitytoolkit/v1/accounts:signUp → 拿JWT
→ 测试: GET example.com/.json → 200=公开读写
```

### 工具
```bash
# Firebase_Checker (Python, APK+Web双模式)
firebase_checker --apk target.apk

# flintbase (Rust, 全端点扫描)
flintbase scan --api-key AIza... --project-id target-xxx

# OpenFirebase (多服务综合)
# 测试: RealtimeDB / Firestore / Storage / Remote Config / Auth
```

### 2025真实案例
```
150+ Firebase端点无认证暴露 → 用户明文密码/聊天记录/政府ID照片/AWS root token
根因: test mode过期后继续使用 或 安全规则从未配置
```

## K8s 容器凭证提取 (2024-2025)

```
技术1: eBPF kubelet token截获 (ctrsploit)
  条件: CAP_SYS_ADMIN → eBPF程序hook sys_exit
  → 拦截kubelet读取的SA token → 横向移动

技术2: CVE-2025-68476 KEDA路径穿越 (CVSS 8.2)
  向量: TriggerAuthentication资源→路径遍历读取节点文件系统
  → 窃取SA token/密钥/影子文件

技术3: CVE-2025-7445 日志泄露 (CVSS 6.5)
  secrets-store-sync-controller → SA token明文输出到日志

容器内SA token位置: /var/run/secrets/example.com/serviceaccount/token
```

## 云IAM提权速查 (AWS/Azure/GCP)

| 云 | 关键提权权限 | 利用链 |
|----|------------|--------|
| **AWS** | iam:PassRole | LambdaCreateFunction+PassRole→以角色权限执行 |
| **AWS** | sts:AssumeRole | 信任策略宽松→跨账户Assume |
| **AWS** | iam:CreateAccessKey | 给其他用户创建AK→以高权用户操作 |
| **Azure** | App Admin→SP凭证 | 添加Service Principal密钥→认证为高权SP |
| **Azure** | RBAC roleAssignments/write | 给受控身份分配Owner角色 |
| **GCP** | serviceAccountTokenCreator | 创建token→ impersonate高权SA |
| **GCP** | iam.serviceAccounts.setIamPolicy | 修改SA策略→给自己授权 |

### 工具
```
CloudPEASS: github.com/peass-ng/CloudPEASS (三云统一)
Pacu: AWS exploitation framework
MicroBurst: Azure PowerShell安全工具包
gcpwn: GCP exploitation (DEF CON 32, NetSPI)
```

Related: [[cloud-aksk-credential-leak]] [[cloud-bucket-takeover]] [[cloud-metadata-ssrf-exploit]]
