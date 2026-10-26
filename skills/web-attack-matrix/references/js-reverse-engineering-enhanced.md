---
name: js-reverse-engineering-enhanced
description: JS前端逆向+加密密钥提取增强 v2.0 — 基于120篇2024-2026文章提炼。AST反混淆/Hook注入/Webpack模块提取/签名逆向/滑块验证码/FakeCryptoJS自动化/国密SM2-SM4全系列。20类技法工具链全覆盖。
related: [[crypto-hook-key-extraction-skill]], [[miniapp-reverse-engineering-enhanced]], [[spa-frontend-conquest-skill]]
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# JS前端逆向+加密密钥提取增强 v2.0

## 核心工具链速查

| 阶段 | 工具 | 用途 | 来源 |
|------|------|------|------|
| **反混淆** | decode_action / anti-js-ob / AST Explorer | AST还原/控制流平坦化/字符串解密 | github |
| **Hook注入** | FakeCryptoJS / AntiDebug_Breaker | 自动提取AES/DES/RSA/SM4密钥+IV | example.com / Greasy Fork |
| **Webpack** | 条件断点+模块自吐+jsdom补环境 | `__webpack_require__`定位+模块提取 | 手工 |
| **签名逆向** | 调用栈回溯+Fiddler/Charles+Burp | MD5/SHA/HMAC参数拼接规则还原 | 手工 |
| **RPC桥接** | JsRpc / Sekiro | WebSocket连接浏览器远程调用加密函数 | github |
| **浏览器自动化** | Playwright / Puppeteer / Selenium | 无头浏览器反检测+加密调用 | npm |
| **AST操作** | Babel / recast / jscodeshift | 代码转换/静态求值/变量重命名 | npm |
| **加解密联动** | Burpy / autoDecoder | Burp插件自动加解密 | Burp Extender |
| **国密** | FakeCryptoJS 3.0 / sm-crypto | SM2/SM3/SM4 Hook | example.com |

## 20类核心技法矩阵

### 1. AST反混淆
```
定位混淆类型 → Babel插件还原 → 控制流平坦化解构 → 死代码消除 → 变量重命名
```
- **关键词定位**: `_0x` 前缀 / StringArray / RotateFunction / 超大switch-case
- **常用插件**: `@babel/plugin-transform-*` / `path.evaluate()`静态求值

### 2. 无限debugger绕过
```
条件断点 → Overrides替换 → Hook Function构造器 → CDP协议驱动
```
- **工具**: AntiDebug_Breaker (github.com/0xsdeo)
- **CDP驱动**: `cdpx` 自动化绕过debugger

### 3. Webpack模块提取
```
定位加载器 → 条件断点遍历模块 → 缺啥补啥 → jsdom补环境 → Python execjs
```
- **定位**: 搜索 `__webpack_require__` / `webpackJsonp`
- **自吐**: 在加载器入口加条件断点 → 遍历所有被调用模块

### 4. CryptoJS AES/DES Hook
```javascript
// FakeCryptoJS 油猴脚本核心
const orig_encrypt = CryptoJS.AES.encrypt;
CryptoJS.AES.encrypt = function(plaintext, key, cfg) {
  console.log('[AES]', {plaintext, key: key.toString(), iv: cfg.iv.toString(), mode: cfg.mode});
  return orig_encrypt.apply(this, arguments);
};
```
- **FakeCryptoJS**: Chrome插件v3.0支持内网，覆盖AES/DES/3DES/Rabbit/RC4

### 5. JSEncrypt RSA Hook
```javascript
// Hook setPublicKey
const orig = JSEncrypt.prototype.setPublicKey;
JSEncrypt.prototype.setPublicKey = function(key) {
  console.log('[RSA PublicKey]', key);
  return orig.call(this, key);
};
```
- **特征**: `setPublicKey(` / `encrypt(` / `RSAKeyPair`

### 6. SM-crypto国密系列Hook
```javascript
// SM4: sm4.encrypt(inArray, key, mode, iv)
const orig = sm4.encrypt;
sm4.encrypt = function(data, key, mode, iv) {
  console.log('[SM4]', {key: ab2str(key), iv: ab2str(iv), mode});
  return orig.apply(this, arguments);
};
```
- **SM3常量定位**: `0x7380166f` / `0x4914b2b9` / `0x172442d7`
- **SM2特征**: `doEncrypt` / `doDecrypt` / 椭圆曲线参数

### 7. Web Crypto API Hook
```javascript
// Hook subtle.encrypt + subtle.importKey
const origImport = SubtleCrypto.prototype.importKey;
SubtleCrypto.prototype.importKey = function(format, keyData, algo, extractable, usages) {
  console.log('[WebCrypto]', {format, algo: algo.name, extractable, usages});
  return origImport.apply(this, arguments);
};
const origEncrypt = SubtleCrypto.prototype.encrypt;
SubtleCrypto.prototype.encrypt = function(algo, key, data) {
  console.log('[WebCrypto encrypt]', {algo: algo.name, dataLen: data.byteLength});
  return origEncrypt.apply(this, arguments);
};
```

### 8. Sign签名算法逆向
```
定位sign参数 → XHR断点追踪 → 调用栈回溯 → 找到拼接规则 → Python复现
```
- **搜索关键词**: `sign` / `signature` / `mac` / `digest` / `token`
- **常见模式**: `sort().join("&") + salt → MD5/SHA256/HMAC`
- **Hook**: `String.prototype.split` 或 `Array.prototype.sort`

### 9. 滑块验证码逆向
```
AES+RSA双层加密 → 轨迹参数定位 → ease-out缓动算法 → ddddocr缺口识别
```
- **轨迹参数**: `track` / `passtime` / `userresponse` / `bg` / `challenge`
- **缺口识别**: ddddocr (github.com/sml2h3/ddddocr)
- **对抗**: 易盾/顶象/极验/网易易盾 各有特征

### 10. 浏览器指纹伪造
```
Canvas/WebGL Hook → Chromium源码编译 → JA3/JA4 TLS指纹 → 200+维度风控
```
- **Hook点**: `canvas.toDataURL()` / `navigator.webdriver` / `WebGLRenderingContext`
- **工具**: BotBrowser / Playwright Stealth / Multilogin

### 11. Vue/React 加密定位
- **Vue**: `__vue__` → `$data` / `$options` / axios拦截器
- **React**: `__reactFiber$` / React DevTools组件树 / useState Hook追踪
- **Angular**: DI Token注入 / HttpInterceptor / Zone.js

### 12. Next.js/Nuxt SSR加密
- **SSR加密在服务端执行** → 客户端可能保留解密逻辑
- **`__NEXT_DATA__`**: JSON预渲染数据提取
- **`getServerSideProps`**: 中的加密参数定位

### 13. JSVMP/WASM逆向
- **JSVMP**: 30+层嵌套 → 虚拟化保护
- **WASM**: wasm2c → wabt工具链 → C伪代码分析
- **特征**: `WebAssembly.instantiate` / Emscripten / asm.js

### 14. 混淆类型识别
| 混淆类型 | 特征 | 还原工具 |
|---------|------|---------|
| example.com | `_0x` 前缀/十六进制字符串 | decode_action |
| JJEncode | `$=~[]` 符号编码 | example.com |
| AAEncode | 颜文字编码 `ﾟωﾟﾉ` | example.com |
| JSFuck | 仅 `[]()!+` 六字符 | example.com |
| SoJSON | 多层EVAL+格式化检测 | example.com |

### 15. 移动端H5混合加密
- **JSBridge**: iOS异步注入 vs Android同步注入
- **IPA内**: HTML/JS/JSON 明文暴露 → 资源加密保护
- **DeepLink**: Schema → WebView → @JavascriptInterface窃取Token

### 16. RPC桥接调用
```
浏览器WebSocket → 本地脚本 → 远程调用加密函数 → 获取结果
```
- **工具**: JsRpc / Sekiro / autoDecoder
- **优势**: 无需逆向算法，直接调用浏览器里的加密函数

### 17. 自动化Fuzz加密参数
```
Fuzz_Crypto_Algorithms → 自动测试key/iv/mode/padding组合
```
- **工具**: github.com/0xsdeo/Fuzz_Crypto_Algorithms

### 18. 扣代码+补环境
```
提取加密函数 → Node.js jsdom补环境 → Python execjs/playwright调用
```
- **jsdom**: `window` / `document` / `navigator` 模拟
- **execjs**: Python调用Node.js执行JS并获取返回值

### 19. Burp联动加解密
```
Burpy → 识别加密参数 → 自动解密请求 → 明文测试 → 自动加密发送
```
- **autoDecoder**: Burp插件自动加解密热加载

### 20. AI辅助逆向
```
AI分析混淆代码 → 语义推理 → 变量还原 → 生成Python复现代码
```
- **工具**: ai-code-decompile (github.com/zhongguagua)
- **LLM**: Claude/GPT辅助阅读混淆代码+生成Hook脚本

## 渗透实战工作流

```
发现前端加密 → 
├─ 静态分析: 搜索 encrypt/decrypt/sign/key/iv/secret
├─ Hook注入: FakeCryptoJS自动提取→Burpy联动
├─ Webpack逆向: 加载器定位→模块自吐→扣代码
├─ 签名逆向: XHR断点→调用栈回溯→拼接规则还原
├─ RPC桥接: 浏览器执行加密→本地脚本获取结果
└─ 绕过方案: WAF绕过→参数构造→数据外带
```

## 自动触发信号

| 发现信号 | 自动执行 |
|---------|---------|
| CryptoJS引用 | FakeCryptoJS Hook → 提取key/iv/mode |
| JSEncrypt.setPublicKey() | Hook提取RSA公钥 → Python模拟加密 |
| SM-crypto引用 | SM2/SM3/SM4 Hook → 提取国密参数 |
| Web Crypto API | subtle.encrypt/importKey拦截 |
| sign参数 | XHR断点 → 调用栈回溯 → 签名算法还原 |
| webpackJsonp | Webpack模块定位 → 加载器提取 |
| _0x前缀变量 | AST反混淆 → 控制流还原 |
| wasm文件 | wasm2c反汇编 → 加密逻辑定位 |
| JsRpc/Sekiro | RPC桥接 → 浏览器函数调用 |
| Burp明文测试失败 | Burpy/autoDecoder联动 → 自动加解密 |

**Why:** 基于120篇2024-2026文章提炼，覆盖从AST反混淆到WASM逆向的完整前端加密对抗链。原crypto-hook-key-extraction-skill仅覆盖5种加密库Hook，本增强扩展至20类技法+完整工具链。

**How to apply:** 每次发现前端加密→查本文的"自动触发信号"表→执行对应Hook→提取密钥→Burp/Burpy联动→继续渗透测试。配合[[miniapp-reverse-engineering-enhanced]]覆盖小程序场景。
