---
skill: aksk-key-exploit
name: cloud-aksk-credential-leak
description: ★云AKSK密钥泄露全矩阵 v1.0★ 泄漏源+提取法+工具链+利用链。15篇专业文章精华
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# 云AKSK密钥泄露全矩阵 v1.0

## AKSK泄漏源全景

| 泄漏源 | 提取方法 | 常见模式 |
|--------|---------|---------|
| **GitHub源码** | TruffleHog/Gitleaks全历史扫描 | `LTAI`(阿里) `AKIA`(AWS) `AIza`(GCP) |
| **前端JS** | FindSomething浏览器插件/Anastasis | `accessKeyId`/`secretAccessKey`/`oss`配置 |
| **APK逆向** | jadx+apktool+正则grep | `google-services.json`/`strings.xml` |
| **Spring Boot heapdump** | JDumpSpider/heapdump_tool | `/actuator/heapdump`→OQL查询password/key |
| **小程序逆向** | wxapkg解包+JS分析 | 云存储AK/支付密钥/地图AK |
| **CI/CD日志** | 构建日志搜索 | 内存dump泄露(如tj-actions CVE-2025-30066) |
| **错误页面** | 报错信息+debug模式 | ThinkPHP/Django/Spring报错暴露配置 |
| **配置文件** | /.env /config.yml /web.config | 备份文件+源码泄露 |

## 阿里云 AKSK 特征

```
AccessKey ID: LTAI[A-Za-z0-9]{12,20}
ECS Metadata: http://<IP>/latest/meta-data/
RAM STS: http://<IP>/latest/meta-data/ram/security-credentials/<role>
```

## 主要工具链

```bash
# 1. GitHub扫描
trufflehog github --repo=https://github.com/target/repo --only-verified
gitleaks detect --source . -v

# 2. APK提取
jadx -d output/ app.apk
grep -rE "LTAI[A-Za-z0-9]{16}|AKIA[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}" output/

# 3. JS/前端检测
# Chrome扩展: FindSomething
# npm: anastasis → 15被动源+AST解析+sourcemap重建

# 4. 云利用 (拿到AKSK后)
# 阿里云: aliyun oss ls / aliyun ecs DescribeInstances
# AWS: aws s3 ls / aws ec2 describe-instances
# CF工具: cf alibaba / cf aws (多云统一利用)
```

## 实战利用链

```
JS泄露AKSK → OSS bucket公开 → 列对象 → 下载敏感文件
APK泄露Firebase → 匿名认证 → Firestore读写 → 数据泄露
heapdump泄露 → 阿里云AK → CF工具 → ECS命令执行 → 全云接管
```

## 关键工具速查

| 工具 | 用途 | 地址 |
|------|------|------|
| TruffleHog | 密钥扫描+在线验证(700+detector) | github.com/trufflesecurity/trufflehog |
| Gitleaks | 快扫(150+规则,无网) | github.com/gitleaks/gitleaks |
| DigDeep | 一键挖AKSK/密码/手机号 | github.com/shine798/DigDeep |
| CF | 多云AK利用框架 | github.com/teamssix/cf |
| aksk_tool | 阿里+腾讯AK利用 | github.com/teamssix/aksk_tool |
| FindSomething | Chrome被动密钥检测 | Chrome扩展 |
| firebase_checker | Firebase端点检测 | github.com/Suryesh/Firebase_Checker |
| flintbase | Firebase全端点扫描(Rust) | github.com/nicholasaleks/flintbase |

Related: [[cloud-storage-missed-lesson]] [[external-resource-checklist]]
