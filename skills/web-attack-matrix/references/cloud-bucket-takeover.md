---
skill: cloud-bucket-takeover
name: cloud-bucket-takeover
description: ★云存储Bucket枚举+接管+利用全技法 v1.0★ S3/OSS/OBS/COS 2024-2025最新
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# 云存储Bucket枚举+接管+利用 v1.0

## 各厂商Bucket识别

| 云厂商 | 域名格式 | 不存在响应 |
|--------|---------|-----------|
| **阿里云OSS** | `<bucket>.oss-cn-<region>.example.com` | `NoSuchBucket` |
| **AWS S3** | `<bucket>.s3.<region>.example.com` | `NoSuchBucket` |
| **华为云OBS** | `<bucket>.obs.<region>.example.com` | `NoSuchBucket` |
| **腾讯云COS** | `<bucket>-<appid>.cos.<region>.example.com` | `InvalidRequest` |
| **移动云EOS** | `eos-<region>.example.com/<bucket>/` | XML错误 |
| **七牛Kodo** | `<bucket>.s3-cn-<region>.example.com` | - |
| **MinIO** | 自建, 端口9000/9001 | - |

## Bucket枚举法

```bash
# 1. 基于关键词fuzz
for name in target-dev target-prod target-static target-media target-upload; do
  curl -s "https://$example.com/" | head -1
done

# 2. 基于JS提取
grep -rE "oss-cn-|s3.amazonaws|myqcloud|myhuaweicloud|cmecloud" *.js

# 3. FOFA/ZoomEye搜索
# FOFA: "NoSuchBucket" && country="CN"
# Shodan: org:"Amazon" product:"S3"

# 4. CNAME反向查
dig CNAME example.com → 指向oss端点 → bucket名暴露
```

## Bucket接管 (Bucket Takeover)

```
条件: CNAME记录→已删除的bucket → 域名仍解析
攻击: 用相同名称创建bucket → 接管域名流量
检查: curl返回 NoSuchBucket + DNS仍有CNAME = 可接管

# 阿里云可接管, 腾讯云不可(appid随机)
```

## 公开Bucket利用

```bash
# 列目录
curl "https://example.com/?delimiter=/"
curl "https://example.com/?delimiter=/"

# 读ACL
curl "https://example.com/?acl"
aws s3api get-bucket-acl --bucket target --no-sign-request

# 写测试
aws s3 cp test.txt s3://target/test.txt --no-sign-request

# AWS S3枚举工具
s3enum --wordlist common.txt --bucket target
cloud_enum -k target -m buckets
```

## 实战案例

```
- ShinyHunters: 扫描AWS CIDR → .env/git泄露 → MultiGrabber盗AK → S3全量窃取
- Black Hat 2024 Aqua: 6个AWS服务自动创建bucket名可预测 → 跨账户"抢注"
- Varonis 2025: VPC Endpoint拒绝事件泄露S3所属Account ID → 已修复
- bjwhy 2026: /upload/getOssInfo POST无认证返回完整AK/SK/Token
```

## 防御检查

- S3 Block Public Access → 账户级开启
- 随机bucket名, 不含accountId
- 删除bucket前先删DNS CNAME
- 定期扫CNAME悬挂记录
- OSS防盗链+Referer白名单

Related: [[cloud-aksk-credential-leak]] [[cloud-storage-missed-lesson]]
