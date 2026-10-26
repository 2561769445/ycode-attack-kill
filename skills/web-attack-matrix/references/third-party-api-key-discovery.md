---
skill: third-party-api-key-discovery
name: third-party-api-key-discovery
description: ★第三方API密钥发现 v1.0★ 微信/支付/地图/短信/推送SDK KEY提取+利用
metadata: 
  node_type: memory
  type: reference
  updated: 2026-06-14
  originSessionId: bdac0d2f-c6d6-4ba4-9bc9-5522548c5f5b
---

# 第三方API密钥发现 v1.0

## 常见第三方服务密钥模式

| 服务 | 密钥模式 | 常见位置 |
|------|---------|---------|
| **微信AppID** | `wx[a-f0-9]{16}` | JS/APK/配置文件 |
| **微信AppSecret** | 32位hex | 后端配置 |
| **阿里云AK** | `LTAI[A-Za-z0-9]{12,20}` | JS/APK/GitHub/heapdump |
| **AWS AK** | `AKIA[A-Z0-9]{16}` | JS/APK/GitHub/heapdump |
| **GCP/Firebase** | `AIza[0-9A-Za-z_-]{35}` | APK google-services.json / JS config |
| **百度地图AK** | `[a-zA-Z0-9]{32}` | JS `<script src="//example.com/api?v=2.0&ak=XXX">` |
| **高德地图Key** | `[a-f0-9]{32}` | JS/APK AndroidManifest.xml |
| **腾讯地图Key** | `[A-Z0-9]{24,32}` | JS/APK |
| **七牛AK/SK** | `[a-zA-Z0-9_-]{30,50}` | JS/APK |
| **又拍云** | `[a-zA-Z0-9]{20,32}` | JS/APK |
| **GitHub PAT** | `ghp_[a-zA-Z0-9]{36}` | GitHub Actions/日志 |
| **OpenAI API Key** | `sk-proj-[a-zA-Z0-9_-]{32,}` | 前端JS/配置文件 |
| **Stripe** | `sk_live_[a-zA-Z0-9]{24,}` | 后端/CI配置 |
| **SendGrid** | `SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{22,}` | 后端/CI配置 |
| **Twilio** | `SK[a-f0-9]{32}` | 后端/移动端 |
| **极光推送** | `[a-f0-9]{24}` | APK AndroidManifest.xml |
| **个推** | `[a-zA-Z0-9]{24,32}` | APK AndroidManifest.xml |
| **支付宝AppID** | `[0-9]{16,20}` | APK/JS |

## 发现方法

### JS/前端
```bash
# 从HTML提取
curl -s https://example.com | grep -oE 'wx[a-f0-9]{16}|AIza[0-9A-Za-z_-]{35}|LTAI[A-Za-z0-9]{16}'

# 从JS bundle提取
grep -roE '(apiKey|appId|appSecret|accessKey|secretKey|token)\s*[:=]\s*["\x27][^"\x27]{10,}["\x27]' *.js

# Chrome FindSomething扩展: 被动检测100+密钥模式
```

### APK逆向
```bash
jadx -d output/ app.apk
# 搜字符串
grep -rE "wx[a-f0-9]{16}" output/
# 搜google-services.json
find output/ -name "google-services.json"
# 搜AndroidManifest中的meta-data
grep -A2 "meta-data" output/AndroidManifest.xml | grep "android:value"
```

### GitHub
```bash
# Gitleaks
gitleaks detect --source . -v --report-format json

# GitHub dork
"company" "apiKey" filename:config
"company" "appSecret" filename:strings.xml
```

## 密钥利用

```bash
# 微信: appId+appSecret → access_token → 用户信息/模板消息/JS-SDK签名
# 地图: AK → 配额消耗/API滥用 → 产生费用
# 云AK: → OSS/S3/ECS/数据库操作
# Firebase: API key+projectId → Firestore写/Storage上传/Auth伪造
# 短信/推送: → 短信轰炸/推送劫持
# OpenAI: → API余额消耗
```

## 实战目标排序

1. 云AK/SK (LTAI*/AKIA*) → 最高价值
2. Firebase project_id+api_key → 数据泄露
3. 微信appId+appSecret → OAuth劫持
4. 支付密钥 → 交易篡改
5. 地图AK → 配额滥用(次要)

Related: [[cloud-aksk-credential-leak]] [[cicd-secrets-firebase-k8s]]
