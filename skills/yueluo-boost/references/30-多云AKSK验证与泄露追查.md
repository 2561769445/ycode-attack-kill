# 30 - 多云 AK/SK 验证与泄露追查（技战法）

## 各家 AK 前缀速查（硬编码密钥指纹）

| 云厂商 | AK 特征 | 验证端点 |
|--------|---------|----------|
| 阿里云 | LTAI 开头 | sts.{region}.aliyuncs.com GetCallerIdentity（RPC v1） |
| 腾讯云 | AKID 开头 | sts.tencentcloudapi.com GetCallerIdentity（TC3-HMAC-SHA256） |
| AWS | AKIA（长期）/ ASIA（临时） | sts.{region}.amazonaws.com GetCallerIdentity（SigV4） |
| 华为云 | 无固定前缀 | iam.myhuaweicloud.com /v3.0/OS-CREDENTIAL/credentials（SDK-HMAC-SHA256） |
| 火山引擎 | AKLT 开头（SK PS 开头） | open.volcengineapi.com IAM ListUsers（HMAC-SHA256） |
| Azure | client_id GUID + secret | login.microsoftonline.com/{tenant}/oauth2/v2.0/token |
| GCP | service_account JSON | JWT RS256 -> oauth2.googleapis.com/token |

## 常见泄露位置（按命中率排序）

1. 前端 JS bundle：小程序源码、map 文件、backup.js
2. GitHub/Gitee：LTAI / AKID / AKIA + 公司名（gitleaks/trufflehog 全历史扫描）
3. APK 反编译：strings.xml / assets/*.json / native so
4. 网盘/文库：内部培训 PPT、运维手册截图
5. 错误响应/调试页：phpinfo / actuator / swagger 示例
6. 对象存储公开桶：.env / config.json / deployment.yaml

## 判定规则

- SecretIdNotFound / InvalidClientTokenId -> AK 不存在（泄露判定保留）
- SignatureDoesNotMatch -> AK 存在但 SK 错
- AccessDenied -> 凭据有效但权限不足（仍是有效泄露）

## 命中后升链

1. 枚举资源：ECS/CVM -> OSS/COS/S3 -> RDS -> 函数计算环境变量
2. 桶接管：公开读桶 -> 前端资源引用 -> 子域接管判定
3. 横向：实例元数据 169.254.169.254 -> 临时凭证
4. 留证：只读操作，记录身份 ARN 与资源名

工具：内置 multicloud_ak_check（六家）与 aliyun_ak_check（阿里云）。
