---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# 小程序+APK逆向渗透增强 v2.0

## 六阶段全链路攻击模型

```
反编译 → 源码提取 → 加密逆向 → API收割 → 漏洞利用 → 云资源接管
```

---

## 阶段1：反编译 — 获取源码

### 微信小程序
```bash
# PC微信 4.0+ 路径
%APPDATA%\Tencent\xwechat\radium\Applet\<appid>\

# 工具链
wxapkg v1.5.0  (扫描/解密/解包一体)
wedecode       (Node.js反编译 .wxapkg → JS源码)
KillWxapkg     (Hook+重打包，支持新版微信)
unveilr        (开源自动解密，线程池加速)
e0e1-wx        (自动化反编译+Hook+敏感信息+SessionKey解密)
```

### APK反编译
```bash
jadx-gui       (APK → Java源码，GUI搜索)
apktool d      (APK → Smali + 资源文件)
FART / FDex2   (脱壳工具，针对DEX加固)
```

### UniApp/Taro 框架小程序
- **UniApp**: `./assets/apps/{包名}/www/app-service.js`
- **动态更新**: 启动后下载新版JS到 `/data/data/` 临时目录
- **Taro**: 反编译后代码可读性差 → 搜索 `require(` / `import ` 定位依赖

### Flutter/React Native APP
- **Flutter**: `libflutter.so` + `libapp.so` → Blutter反汇编 → Frida Hook Dart函数
- **React Native**: `assets/index.android.bundle` → 可直接阅读JS Bundle

---

## 阶段2：源码分析 — 定位关键信息

### 必搜关键词（优先级排序）
```bash
# T-0 密钥类
secretKey|secretId|SecretKey|accessKey|AKID|LTAI|wx.*appid|appSecret|apiKey
# P0 域名类
https?://[a-zA-Z0-9.-]+\.(cn|com|net|org)|baseURL|BASE_URL|apiHost
# P1 路径类  
/api/|/admin/|/manage/|/internal/|/debug/|/test/|/uat/
# P2 加密类
encrypt|decrypt|sign|AES|DES|RSA|SM2|SM4|hmac|md5|sha
# P3 认证类
token|jwt|session|authorization|bearer|cookie|csrf
```

### 工具
- **DigDeep**: 近百条正则规则覆盖AK/SK/password/JWT 一键扫描
- **FindSomething**: 浏览器插件被动扫描
- **HaE**: Burp插件高亮敏感信息

---

## 阶段3：加密逆向 — 突破签名墙

### 小程序加密特征识别
| 加密类型 | 搜素关键词 | Hook点 |
|---------|-----------|--------|
| HMAC-SHA256 | `HmacSHA256` / `sign` | `CryptoJS.HmacSHA256` |
| AES-CBC/ECB | `AES.encrypt` / `mode` | `CryptoJS.AES.encrypt` |
| RSA | `setPublicKey` / `encrypt` | `JSEncrypt.prototype.encrypt` |
| SM4国密 | `sm4.encrypt` / `SM4` | `sm4.encrypt` |
| MD5签名 | `MD5(` / `hex_md5` | `CryptoJS.MD5` |

### 常见签名规则
```javascript
// 最常见: 参数排序拼接 + 时间戳 + salt + MD5/SHA256
sign = md5(sortParams.join('&') + '&key=' + secretKey + '&timestamp=' + ts)

// 双重签名: HMAC-SHA256
sign = HmacSHA256(body, secretKey)

// 国密混合: SM2加密SM4密钥 + SM4加密payload + SM3签名
encryptedKey = SM2.encrypt(sm4Key, serverPubKey)
encryptedBody = SM4.encrypt(data, sm4Key)
signature = SM3.sign(encryptedBody)
```

### 工具链
- **Burpy**: Burp插件自动加解密 (python热加载)
- **autoDecoder**: Burp加解密联动
- **mitmproxy**: Python脚本自动签名

---

## 阶段4：API收割 — 接口全量提取

### 提取方法
1. **反编译源码正则**: `wx.request\(` / `uni.request\(` / `axios\.(get|post)`
2. **抓包批量**: Burp → Target → Site map → 导出URL列表
3. **递归分析**: 从入口JS → 所有引用模块 → 收集所有网络请求
4. **OpenAPI/Swagger**: 搜索 `swagger` / `api-docs` / `openapi`

### 小程序专属端点
```
/sns/jscode2session       (微信登录，返回openid+session_key)
/sns/oauth2/access_token  (公众号网页授权)
/wxa/business/getwxacode  (小程序码)
/cgi-bin/token            (公众号access_token)
```

---

## 阶段5：漏洞利用 — 从接口到攻击

### 5.1 未授权API访问
```
发现API前缀 → 枚举命名空间 → GET+POST+PUT+DELETE全部方法 → code:1+data=未授权
```
- **批量测试**: 每个端点不带Cookie测试 → 返回200+有data → 未授权漏洞

### 5.2 IDOR/越权
```
userid=123 → userid=124 → 水平越权遍历
roleId=2 → roleId=1 → 垂直越权提权
```
- **参数**: `userId`/`memberId`/`openId`/`orderId`/`studentId`/`personId`
- **批量**: 数字自增/Base64编码/UUID遍历

### 5.3 支付逻辑漏洞
```
price=0.01 → 金额篡改
并发发N个请求 → 优惠券复用/超额
优惠券ID枚举 → 使用他人优惠券
orderId替换 → 订单越权
```

### 5.4 Token劫持/伪造
```
session_key + iv + encryptedData → 解密用户手机号
success:false → success:true → 绕过登录验证
JWT alg:none → 伪造任意用户
小程序token → 复用访问Web后台接口
```

### 5.5 云开发NoSQL注入
```
{"_id":{"$ne":""}}  →  全表查询绕过
{"price":{"$gt":0}}  →  价格条件注入
```
- **复旦大学NDSS 2026**: 22,695个小程序中2,815个存在严重云漏洞

---

## 阶段6：云资源接管 — 从密钥到集群

### AK/SK泄露利用链
```
反编译 → 提取SecretId/SecretKey → CF工具 → 云资源枚举
→ OSS/S3/COS数据提取 → ECS/CVM命令执行 → 横向移动
```
- **工具**: CF (云环境利用框架) / OSS-Browser / COSBrowser

### 测试环境发现
```
反编译发现隐藏域名 → dev/test/staging/uat → 更弱的鉴权
开发服务器 → 内网入口 → 跳板到生产环境
```

---

## 完整渗透工作流

```
[Chrome打开小程序/APP]
  ↓
[抓包: Proxifier+Burp / Frida+Objection]
  ↓ (SSL Pinning → Frida方案: JustTrustMe/Objection/frida-analykit)
[反编译: wxapkg+wedecode / jadx+apktool]
  ↓
[源码分析: DigDeep一键扫描 → 提取AK/SK/域名/API/加密函数]
  ↓
[加密逆向: FakeCryptoJS→Burpy联动 → 签名还原→mitmproxy自动签名]
  ↓
[API收割: 全量接口提取 → 未授权测试 → IDOR遍历 → 支付逻辑测试]
  ↓
[漏洞利用: NoSQL注入/越权/Token劫持/任意用户登录]
  ↓
[云资源接管: AK/SK→CF工具→云资源枚举→ECS命令执行]
  ↓
[报告: 漏洞+数据包+AK/SK掩码+影响范围]
```

---

## 自动触发信号

| 发现信号 | 自动执行 |
|---------|---------|
| 微信小程序/公众号 | 反编译 → DigDeep扫描 → API提取 → 未授权测试 |
| APK/IPA文件 | jadx反编译 → strings.xml/.properties → 硬编码密钥搜索 |
| wx.request/uni.request | API端点全量提取 → 未授权+IDOR批量测试 |
| secretKey/SecretId/AKID | 模式识别 → 无害验证 → CF云资源枚举(只读) |
| sign/signature参数 | Hook → 签名算法还原 → mitmproxy自动签名 → Burp重放 |
| encryptedData参数 | session_key提取 → 手机号解密 → 横向越权 |
| wx.cloud/云开发 | NoSQL注入测试($ne/$gt/$lt) → 安全规则检查 |
| 隐藏域名(dev/test/uat) | 新目标识别 → 递归完整渗透流程 |

## 工具速查

| 工具 | 用途 | 来源 |
|------|------|------|
| wxapkg v1.5.0 | 微信小程序反编译 | github |
| wedecode | Node.js反编译 | npm |
| KillWxapkg | Hook+重打包 | github |
| e0e1-wx | 自动化反编译+Hook+扫码 | github.com/eeeeeeeeee-code |
| AutoDecompileApplet | Web界面+2秒扫描联动 | github |
| jadx-gui | APK反编译 | github |
| Frida/Objection | 动态Hook+SSL pinning绕过 | frida.re |
| frida-analykit | TLS密钥导出+Wireshark解密 | github |
| JustTrustMe | Xposed SSL pinning绕过模块 | github |
| DigDeep | 近百规则敏感信息一键扫描 | github.com/shine798 |
| CF | 云环境利用框架(AKSK→云资源) | github |
| Burpy | Burp自动加解密插件 | Burp Extender |
| FakeCryptoJS | 前端加密密钥自动提取 | example.com |
| mitmproxy | Python自动签名中转 | example.com |

**Why:** 基于120篇2024-2026文章提炼，覆盖从反编译→源码分析→加密逆向→API收割→漏洞利用→云资源接管的六阶段全链路。原小程序相关skill仅覆盖基础检测，本增强扩展至跨平台(UniApp/Taro/Flutter/RN)+云开发+AKSK接管。

**How to apply:** 发现小程序/APP→查本文"自动触发信号"表→执行六阶段链路→每个发现写DB。配合[[js-reverse-engineering-enhanced]]覆盖加密逆向，配合[[cloud-aksk-credential-leak]]覆盖云资源接管。
