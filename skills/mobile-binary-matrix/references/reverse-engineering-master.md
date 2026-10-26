---
name: ""
metadata: 
  node_type: memory
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# 逆向工程全栈精通 v1.0

基于2000+篇逆向文章精华提炼，覆盖JS前端/小程序/APK/iOS/固件IoT/逆向工具/CTF逆向七大全栈领域。

---

## 一、JS前端逆向

### 1.1 AST反混淆

```
定位混淆类型 → Babel插件还原 → 控制流平坦化解构 → 死代码消除 → 变量重命名 → 语义还原
```

| 混淆类型 | 特征 | 还原工具 |
|---------|------|---------|
| example.com | `_0x`前缀/十六进制字符串/超大switch-case | decode_action / CASCADE |
| JJEncode | `$=~[]`符号编码 | example.com |
| AAEncode | 颜文字编码 `ﾟωﾟﾉ` | example.com |
| JSFuck | 仅`[]()!+`六字符 | example.com |
| SoJSON | 多层EVAL+格式化检测 | example.com 反解密 |
| Jscrambler | 字符串拆分+控制流+自调试 | AST还原+环境检测绕过 |
| Ivo-JS | 字符串加密+数组混淆 | AST手动还原 |
| DeCoda AI | 未知混淆类型 | AI语义分析+Fork Zeus 0.7 |

**AST工具链**:
- **Babel**: `@babel/parser` → `@babel/traverse` → `@babel/generator`，路径判断+静态求值+变量重命名
- **CASCADE**: PCFG剪枝+最优路径搜索，example.com 3.0+支持，5篇顶会论文支撑
- **DeCoda**: 神经反混淆，序列到序列学习+代码微调，LLM辅助+通用语义精度高
- **recast**: 保留代码物理结构(注释/空白)，printer精确控制输出

**关键AST Pattern**:
```javascript
// 控制流平坦化 → switch-case还原成顺序执行
// 字符串加密 → path.evaluate()静态求值解密
// 死代码注入 → 副作用检测 + 不可达分支删除
// 变量重命名 → 作用域分析 + 语义推断重命名
```

### 1.2 Webpack模块提取5步法

```javascript
// Step 1: 定位Webpack加载器
// 搜索 __webpack_require__ / webpackJsonp / window.webpackChunk
// Step 2: 条件断点遍历模块缓存
// 在 __webpack_require__ 入口打断点，输出 __webpack_require__.c
// Step 3: 模块自吐
// 遍历所有模块ID，调每个模块输出内容
// Step 4: jsdom补环境
// 定位缺失的window/document/navigator属性
// Step 5: 提取加密函数调用
// 定位到具体模块后，提取参数+返回值
```

**常用方法**:
- **前置Hook加载器**: 在`__webpack_require__`执行前注入Hook代码
- **Jsonp提取**: `window.webpackChunk.push`注入→捕获所有异步chunk
- **SourceMap还原**: 发现`.map`后缀直接下载→Webpack源码全貌
- **多版本兼容**: Webpack 1-5的chunk格式差异(v4+ splitchunks)

### 1.3 FakeCryptoJS v3.0 全加密库Hook

```javascript
// 核心Hook模板 — 覆盖7大加密库
// 1. CryptoJS: AES/DES/3DES/Rabbit/RC4 → encrypt/decrypt拦截
// 2. JSEncrypt: setPublicKey/setPrivateKey/encrypt → RSA密钥提取
// 3. SM-crypto: sm2.doEncrypt / sm4.encrypt / sm3.hash → 国密参数提取
// 4. Web Crypto API: subtle.encrypt/subtle.importKey/subtle.sign → 标准加密拦截
// 5. forge: forge.md5/forge.aes/forge.rsa → 加密特征提取
// 6. tweetnacl: nacl.box/nacl.secretbox → 高安全性加密
// 7. sjcl: new sjcl.cipher.aes() → 斯坦福JS加密库
```

**进阶技巧**:
- **模块级拦截**: 非全局暴露的Webpack加密模块 → `__webpack_require__`注入拦截
- **WebSocket实时Hook**: 油猴脚本+WebSocket服务器双向通信
- **ast-grep模式匹配**: 绕过uglify压缩后的加密特征定位
- **Webpack Runtime逆向**: `__webpack_require__.d`定义拦截+`.o`属性检测绕过

### 1.4 WASM逆向全流程

```
wasm文件 → wasm2c反编译 → LLVM IR中间表示 → 优化器去虚拟化 → C伪代码分析
```

**工具链**:
| 工具 | 功能 |
|------|------|
| **wabt** | wasm2c/wasm2wat → C/WAT文件生成 |
| **wasm2llvm** | wasm→LLVM IR，中间表示分析+优化器去虚拟化 |
| **wasdec** | wasm反编译器，Python实现 |
| **wasm3** | WebAssembly引擎，可调试执行 |
| **WABT + IDA** | .wasm载入IDA → 签名识别+伪代码 |
| **wasm-decompile** | Binaryen工具集 → 类C语法输出 |
| **wasm2native** | 将wasm转成可执行native代码 |

**典型应用**:
- **加密算法剥离**: 浏览器WASM+AES加密→wasm2c→识别S-Box/密钥扩展
- **JSVMP+WASM混合**: 部分虚拟机逻辑转移到WASM → 反混淆难度倍增
- **特征定位**: `WebAssembly.instantiate` + `imports`参数解析
- **Emscripten输出**: asm.js + wasm混合架构识别

### 1.5 JSVMP虚拟机保护逆向

| 平台 | 核心对抗技术 | 还原方法 |
|------|------------|---------|
| **抖音abogus** | VMP虚拟化+控制流平坦化+字符串加密+反调试 | AST还原+补环境+RPC桥接 |
| **京东h5st** | 四层签名(MD5+SHA256+HMAC+RSA)+VMP+WASM | 调用栈回溯+多层Hook+签名链追踪 |
| **淘宝sign** | 多引擎+MTop中间件+sdkVersion分流 | WebSocket+RPC+完整运行环境模拟 |
| **小红书X-S/X-T** | VMP+参数签名+请求头验证 | AST还原+运行时环境模拟+RPC |
| **拼多多anti_content** | 深度VMP+反模拟识别+内存加密 | 环境补全+多版本兼容+RPC调用 |

**JSVMP核心原理**: 自定义指令集 + 字节码链表 + 环境自检 + 表达式树融合
- 30+层switch嵌套 → handler handler handler handler handler
- 字节码用数字/字符串/位运算混淆 → 等价指令替换
- IP混淆+散列分发+流水线混淆+自修改代码

**逆向策略**:
1. **RPC桥接优先**: JsRpc/Sekiro/autoDecoder直接调浏览器解密
2. **调用栈回溯**: 从参数入口回溯到加密函数最外层
3. **运行时环境补全**: jsdom+jsdom-worker+jsdom-websocket全套补
4. **程序分析方法**: CASCADE/DeCoda/AST人工辅助还原
5. **动态插桩**: Debugger语句定位+CDP协议控制

### 1.6 Sourcemap还原

```bash
# 盲测 .map 文件
GET /static/js/app.abc123.js.map
# 或从 sourceMappingURL 注释提取
# 在JS末尾: //# sourceMappingURL=app.abc123.js.map
```

**工具链**:
| 工具 | 功能 |
|------|------|
| **source-map-visualization** | Sourcemap可视化分析 |
| **UnMapper** | Sourcemap批量下载+重构 |
| **getfrontend** | 自动下载Sourcemap+文件还原 |
| **RetDec** | 从.map文件反编译+还原目录结构 |
| **source-map** | npm库，编程式解析.map文件 |

**实战技巧**:
- vite/webpack 4+默认不生成.map到生产 → 后端配置不当泄露
- Nginx配置泄露: `location ~* \.map$` 缺失
- SPA应用: 从主bundle的.map解出所有模块名+路径
- 从.map恢复: 全量可读源码+注释+原文件路径+变量名

### 1.7 Electron/ASAR逆向

```bash
# ASAR解包
npx asar extract app.asar ./app_source
# 或 electron/asar 库
asar extract app.asar ./app_source

# 关键文件位置
resources/app.asar          # 主程序包
resources/app-update.yml    # 自动更新配置
resources/app.asar.unpacked # 未打包的Native模块
```

**逆向点**:
- main.js → Electron主进程(Node API完整)
- preload.js → 预加载脚本(暴露IPC通信)
- 加密算法在main进程 → Node的crypto模块直接调用
- IPC通道: ipcMain.handle / ipcRenderer.invoke → 主进程←→渲染进程通信
- Store配置: electron-store/lowdb/electron-json-storage → DB文件解密
- Native模块: .node文件 → IDA分析 → C++插件逆向
- 自动更新机制: autoUpdater.checkForUpdates → 更新接口劫持

---

## 二、小程序逆向

### 2.1 微信小程序解包

```bash
# 微信 4.0+ 新路径
%APPDATA%\Tencent\xwechat\radium\Applet\<appid>\
# 微信 <4.0 旧路径
%APPDATA%\Tencent\WeChat\radium\Applet\<appid>\
# Mac版:
~/Library/Containers/com.tencent.xinWeChat/.../Applet/

# 工具链
wxapkg v1.5.0     — 扫描/解密/解包一体(支持新版微信)
wedecode          — Node.js反编译 .wxapkg → JS源码
KillWxapkg        — Hook+重打包，支持新版微信
unveilr           — 开源自动解密，线程池加速
e0e1-wx           — 自动化反编译+Hook+敏感信息+SessionKey解密
AutoDecompileApplet — Web界面+2秒扫描联动
```

**微信小程序目录结构**:
```
app-config.json    — 页面路由/窗口配置
app-service.js    — 主逻辑(所有JS合并)
page-frame.html   — WXML模板(虚拟DOM渲染)
WAService.js      — 微信JSBridge核心
WAWebview.js      — WebView通信核心
plugins/          — 插件包
workers/          — Worker线程
```

### 2.2 跨端框架逆向

| 框架 | 特征 | 逆向方法 |
|------|------|---------|
| **UniApp** | `assets/apps/{包名}/www/app-service.js` | 搜索`pages/`路由+`service/`逻辑分离 |
| **Taro** | 编译后UI层+逻辑层分离 | 搜索`createComponent`/`createApp`定位组件 |
| **Flutter (小程序)** | `libflutter.so`驱动渲染 | Blutter反汇编+Frida Hook Dart |
| **RN (小程序)** | `assets/index.android.bundle` | 直接读JS Bundle |
| **kbone** | 微信同构渲染 | 搜索`createApp`/`createPage` |
| **rax-app** | 阿里小程序框架 | 小程序+Web双端同构 |

**UniApp动态更新逆向**: App启动后从远端下载新版JS到`/data/data/`临时目录 → 抓包发现更新URL → 下载JS解密

### 2.3 云开发NoSQL注入

```javascript
// 云开发数据库安全规则绕过
// $ne全表绕过: {"_id":{"$ne":""}}
// $gt条件注入: {"price":{"$gt":0}}
// $regex模糊: {"name":{"$regex":"admin.*"}}
// $where JS注入: {"$where":"this.password.length>0"}
// $nin排除: {"_id":{"$nin":[""]}}
// $or + $eq组合: {"$or":[{"_id":{"$eq":""}},{"role":"admin"}]}
```

**NDSS 2026研究成果**: 22,695个微信小程序中2,815个存在严重云漏洞(12.4%)

**安全规则绕过链**:
- 条件字段可注入 → `$ne`/`$regex`覆盖权限检查
- 查询投影不安全 → 返回敏感字段(password/phone/IDCard)
- 函数透明传递 → 客户端控制参数名 → 操作符注入
- 权限字段篡改 → `role:"admin"` 追加到where条件

### 2.4 小程序支付/业务逻辑漏洞

```
价格篡改: price=0.01 → 0 → -1
并发竞态: 优惠券多次兑换 → 超额
订单替换: orderId越权 → 用他人订单
签名绕过: 固定sign重放 → 订单参数篡改
Token复用: 小程序token → Web后台接口
```

### 2.5 小程序SSL Pinning绕过

| 方案 | 工具 | 适用平台 |
|------|------|---------|
| **Proxifier** | Proxifier+Burp | Windows全局代理(应用层) |
| **Frida** | frida-gadget注入+ssl pinning | Android/iOS |
| **Objection** | android sslpinning disable | Android(快捷) |
| **JustTrustMe** | Xposed模块 | Android |
| **frida-analykit** | TLS密钥导出→Wireshark解密 | Android/iOS |
| **mitmproxy** | Python中间人脚本+证书注入 | 全平台 |
| **NetKiller** | Frida脚本绕过SSL Pinning | Android(主流APP全支持) |
| **AppMon** | 监控APP内部SSL库调用 | Android/iOS |

---

## 三、APK逆向

### 3.1 反编译+脱壳

```bash
# Java源码反编译
jadx-gui app.apk          — GUI搜索+反混淆
jadx app.apk -d src/      — CLI批量反编译
apktool d app.apk -o out/ — smali+资源文件

# DEX加固脱壳
FART                     — 主动调用+整体脱壳
FDex2                    — Hook脱壳(支持绝大多数加固)
BlackDex64               — 64位脱壳
dumpDex                  — Xposed脱壳(配合justTrustMe)
frida-dexdump            — Frida一键脱壳(支持VMP/360/腾讯/爱加密/梆梆/娜迦)
```

**加固类型识别**:
| 加固 | 特征 | 脱壳 |
|------|------|------|
| 360加固 | `com.stub.StubApp` | frida-dexdump/FART |
| 腾讯加固 | `com.tencent.secure` | FDex2/dumpDex |
| 梆梆加固 | `com.bangcle` | FART/frida-dexdump |
| 爱加密 | `ijiami.ajm` | 类抽取+主动调用 |
| 娜迦 | `com.naga` | 自定义loader+classloader |
| 网易易盾 | `com.yydun` | VMP + 反frida检测 |

### 3.2 SO/Native层IDA分析

```bash
# 架构识别
readelf -h libnative-lib.so  # 确认 ARM32/ARM64/x86

# IDA Pro 分析流程
# 1. 载入so → ARM架构选择
# 2. 字符串窗口定位: Shift+F12 → 搜索key/secret/encrypt/url
# 3. 导出函数: JNI_OnLoad → dlsym → RegisterNatives → JNI注册表
# 4. 导入函数识别: JNI接口(env→GetStringUTFChars等)
# 5. F5反编译 → 伪代码分析
# 6. 算法识别: findcrypt/idc脚本搜索常量/S-Box

# JNI函数定位
# 通过RegisterNatives注册 → 找到Java_com_example_MainActivity_encrypt 对应 native函数
```

**关键识别点**:
- **AES/Nessie**: S-Box常量 `0x63 0x7c 0x77 0x7b 0xf2`
- **SM4**: FK/IV常量 + 32轮循环 + 秘钥扩展算法
- **MD5/SHA**: 初始向量 + 消息填充 + 循环压缩
- **CRC**: 多项式表 `0xedb88320`
- **Base64**: 索引表 `ABCDEFGHIJKLMNOPQRSTUVWXYZ`
- **Chacha20**: 4x4矩阵布局 + quarter round操作

### 3.3 Flutter逆向

| 工具 | 功能 | 适用版本 |
|------|------|---------|
| **Blutter** | Dart反汇编+Frida Hook+Dart类结构 | Dart 3.x |
| **Doldrums** | Dart snapshot分析+Frida脚本 | 最新 |
| **reFlutter** | Flutter APK逆向框架 | Flutter 2.x |
| **FlutterExtract** | Dart AOT → .dart源码近似 | 3.0+ |
| **libapp.so分析** | Snapshot反序列化+Dart对象提取 | 全版本 |
| **Frida Dart Hook** | `Dart._runMainString`拦截+函数参数修改 | 手动配置 |

**逆向点**:
- `libflutter.so`: Flutter引擎层(C++)
- `libapp.so`: Dart AOT编译产物(业务逻辑)
- Kerckhoffs查找: `~libapp.so`中的类名+函数名+参数类型
- Dart Snapshots: AOT序列化二进制 → 类/函数/对象实例反射
- flutter_secure_storage: Keychain/KeyStore加密存储 → Hook解密

### 3.4 HTTP3/QUIC抓包

```bash
# 方案1: 全局VPN代理
HTTP Toolkit / PacketCapture — 自签名CA → 解密HTTP3流量

# 方案2: Frida解密
frida -U -f com.example.app -l quic-unpack.js
# 方案3: eCapture(ebpf, 无侵入)
ecapture tls --hex --pid 1234
# 方案4: mitmproxy + QUIC支持
mitmproxy --quic --listen-port 8080
```

**QUIC/HTTP3特性**:
- 基于UDP → 传统HTTP代理不拦截
- 内置TLS1.3 → 连接建立即加密
- 0-RTT连接复用 → 抓包时机关键
- Chrome DevTools: `chrome://net-export/` 导出netlog分析

### 3.5 Xposed/LSPosed模块开发

```java
// Xposed模块Hook模板
XposedHelpers.findAndHookMethod(
    "com.example.app.CryptoUtils",   // 目标类
    lpparam.classLoader,
    "encrypt",                        // 目标方法
    String.class, String.class,       // 参数类型
    new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            // 参数提取: param.args[0], param.args[1]
            XposedBridge.log("[CRYPTO] plaintext: " + param.args[0]);
            XposedBridge.log("[CRYPTO] key: " + param.args[1]);
        }
        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            // 结果修改: param.setResult(newResult);
            XposedBridge.log("[CRYPTO] result: " + param.getResult());
        }
    }
);
```

**主流Hook框架对比**:
| 框架 | 类型 | Android版本 | 特点 |
|------|------|------------|------|
| Xposed | Java层Hook | 4.0-8.x | 经典框架，广泛兼容 |
| LSPosed | Java层Hook | 8.0-14+ | 最新版首选，inline hook |
| Frida | Java+Native | 全版本 | 动态注入，无需重启 |
| LSPatch | 免root | 全版本 | 寄生模式注入 |
| PatchManager | Magisk模块 | 8.0-14+ | LSPosed管理界面 |
| VirtualXposed | 免root沙箱 | 非root环境 | 虚拟环境运行Xposed模块 |

### 3.6 eBPF内核级追踪

```bash
# eBPF无侵入抓取TLS密钥
ecapture tls --hex

# eBPF抓取SSL/TLS加密前数据
ecapture tls -m SSL_read --pid 1234

# eBPF抓取系统调用(open/read/write/exec)
ecapture bash --hex

# eBPF Go TLS加密
ecapture gotls --elf=/path/to/go-app

# BCC工具集
opensnoop — 监控文件打开
execsnoop — 监控进程创建
filetop   — 文件I/O跟踪
tcplife   — TCP连接生命周期
```

**eBPF优势**: 零侵入、内核级、不触发反Hook检测、可抓底层TLS/系统调用

---

## 四、iOS逆向

### 4.1 IPA砸壳

```bash
# 工具链
frida-ios-dump   — 通过Frida重签名+动态砸壳(最常用)
DumpDecrypter    — 基于crackulous的旧版
Clutch           — 命令行砸壳(iOS 12.5以下)
bfinject         — 注入Frida.dylib适配

# 工作流程
# 1. iPhone越狱 + OpenSSH + FridaServer
# 2. frida-ios-dump -u root@<device-ip> <AppName>
# 3. 输出: <AppName>.ipa (已解密)

# 从AppStore直连下载加密IPA
Apple Configurator 2 → 已购应用 → 导出IPA → dumpdecrypted砸壳
```

### 4.2 IPA分析

```bash
# 解压IPA
unzip App.ipa -d AppPayload/

# class-dump导出头文件
class-dump -H AppPayload/Payload/App.app -o headers/

# Hopper Disassembler分析Mach-O
# → 符号表提取+字符串搜索+Objective-C方法
# → ARM64伪代码反编译+流程图+调用关系

# MobSF自动分析
docker run -p 8000:8000 opensecurity/mobile-security-framework-mobsf

# IPA结构关键文件
Payload/App.app/Info.plist              — 应用配置
Payload/App.app/embedded.mobileprovision — 签名描述
Payload/App.app/Frameworks/             — 动态库
Payload/App.app/*.lproj/                — 本地化资源
Payload/App.app/*.storyboardc           — UI布局
Payload/App.app/Assets.car              — 资源文件(assetutil解包)
```

### 4.3 SSL Pinning绕过

```bash
# Frida通用绕过(most used)
frida -U -f com.example.app -l ssl-pinning-bypass.js

# Objection一键绕过
objection -g com.example.app explore
  → ios sslpinning disable

# SSL Kill Switch 2 (越狱)
# → 替换网络框架的证书验证实现

# 代理链方案(无越狱)
# 1. ProxyPin(Windows)+自签名CA+iOS Profile安装
# 2. 旁路SSL验证: MITMProxy + ssl_insecure
# 3. DNS+HTTP代理: Surge/Quantumult X流量转发

# 新版绕过技术(iOS 14+)
# ATS(App Transport Security) 绕过
# → NSAppTransportSecurity NSAllowsArbitraryLoads
# → Info.plist修改+重签名重打包
```

**iOS SSL Pinning层级**:
| 层级 | 实现方式 | 绕过难度 |
|------|---------|---------|
| NSURLSession | `URLSession:didReceiveChallenge:` | 低 |
| AFNetworking | `AFSecurityPolicy` | 低 |
| TrustKit | 固定公钥Hash | 中 |
| OkHTTP/Alamofire | CertificatePinner | 中 |
| 原生TLS | `SecTrustEvaluate` + 自定义验证 | 高 |

### 4.4 Mach-O二进制分析

```bash
# 基本结构
Universal Binary → FAT Header(fat_magic=0xCAFEBABE) → archs(arm64/armv7)
  → Single Mach-O: Header(magic=0xFEEDFACF) → Load Commands → Segments → Sections

# 关键段
__TEXT:   __text(代码) / __const(常量) / __cstring(字符串) / __objc_methname
__DATA:   __data(全局变量) / __const(已处理常量) / __objc_selrefs/__objc_classlist
__LINKEDIT: 符号表/字符串表/间接符号表
__RESTRICT: 是否可被调试(__restrict段检测)

# 分析工具
jtool          — Mach-O结构查看
MachOView      — GUI结构查看器
nm             — 符号表导出
otool          — 反汇编+段信息
class-dump     — ObjC头文件导出
dsymutil       — 调试符号提取
```

**Objective-C Runtime逆向要点**:
- `class-dump`直接获取所有类接口+方法签名 (相比Java反编译更友好)
- `isa`指针 + `objc_method_list` → 运行时方法添加/替换
- `[@"" respondsToSelector:]` → 动态方法调用跟踪
- Method Swizzling检测 → `class_replaceMethod` Hook检查

**dyld共享缓存**:
```bash
# iOS系统库文件缓存在一个文件中
/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64

# 提取系统私有框架
dsc_extractor dyld_shared_cache_arm64 output_dir/

# 查看缓存内容(私有API/未公开框架)
jtool2 -l dyld_shared_cache_arm64 | grep "UIKit/.*h"
```

---

## 五、固件/IoT逆向

### 5.1 固件解包

```bash
# binwalk自动分析
binwalk firmware.bin        # 签名扫描 + 文件提取
binwalk -Me firmware.bin    # 递归提取 + 熵分析
binwalk -D 'png:image:png' firmware.bin  # 自定义提取

# 固件格式识别
# SquashFS → unsquashfs固件根文件系统
# CramFS → cramfsck
# JFFS2 → jefferson
# UBIFS → ubireader_extract_files
# cpio → cpio -idmv
# TRX → TRX解包(路由器)
# TRX2 → 自定义脚本解析

# 常用固件工具联合
firmware-mod-kit     — 自动解包/修改/打包
firmwalker           — 敏感信息搜索(password/key/证书/私钥)
FACT(Firmware Analysis Framework) — 全自动固件安全分析
```

### 5.2 UART/JTAG硬件调试

```bash
# UART连接协议(3.3V)
# GND(黑) → TX(绿) → RX(白) → VCC不接
# 波特率自动检测: 115200/57600/38400/19200/9600

# 工具链
Bus Hound        — USB数据抓包
Saleae Logic     — 逻辑分析仪(SPI/I2C/UART解码)
JTAGulator       — JTAG/SWD引脚自动识别
OpenOCD          — JTAG调试器
JLink            — Segger JTAG调试器

# 常见接入点
# UART → 串口控制台(需引脚焊接)
# JTAG → 全芯片调试(CPUs/FPGAs/ASICs)
# SWD → ARM Cortex Debug
# SPI Flash → 闪存直接读取
```

### 5.3 路由器/摄像头漏洞

| 设备类型 | 常见漏洞 | 利用方向 |
|---------|---------|---------|
| **家用路由器** | 命令注入(upnp/cgi-bin) / 硬编码后门 / 固件回滚 | 远程控制 / DNS劫持 / 僵尸网络 |
| **IP摄像头** | 弱口令(admin/123456) / RTSP未授权 / ONVIF认证绕过 | 视频流窃取 / 内网跳板 |
| **智能门锁** | BLE重放 / 蓝牙劫持 / 云API无鉴权 | 物理开门 / 开锁记录泄露 |
| **智能音箱** | OTA降级 / 离线命令执行 | 环境窃听 / 家庭网络入口 |
| **路由器后门端口** | 53413(UPnP)/ 32764(Intel) / 8888(TP-Link) | 远程命令执行 |

**路由器漏洞模式**:
- `/cgi-bin/upload.cgi` → 未授权文件上传→RCE
- `/goform/setACL` → 栈溢出 → ROP → 固件基址泄露
- `/cgi-bin/luci/` → 权限提升 → root shell
- `/goform/Diagnosis` → `ping`命令注入→`;telnetd -l /bin/sh`

### 5.4 工控PLC逆向

```bash
# 工控协议分析
MODBUS/TCP      — 读/写线圈+寄存器(功能码01-06)
S7COMM          — Siemens S7 PLC (无认证读/写DB块)
PROFINET DCP    — 发现/配置工业设备
EtherNet/IP     — Rockwell PLC (CIP协议)

# 工具链
PLCScan         — PLC服务发现
ModbusPal       — MODBUS模拟器
stuxnet分析     — PLC Rootkit(代码块感染+模拟信号篡改)
```

**工控漏洞特点**:
- S7-1200/1500: 未授权Session → 启停/修改PLC程序
- MODBUS: 无认证 → 读写任意寄存器
- CODESYS V3: `ExecuteDownload`命令执行
- Omron FINS: UDP无状态 → 写内存区RCE

---

## 六、逆向工具深度指南

### 6.1 IDA Pro

```bash
# 插件体系(按类别)
# 辅助分析
findcrypt2        — 搜索加密常量(S-Box/P-Box/IV)
Keypatch          — 二进制直接patch(ARM/x86/MIPS)
LazyIDA           — 数据类型快速转换+注释生成
go_renamer        — Go二进制函数名恢复
FLIRT签名库        — 库函数识别

# 反混淆
deflat            — 控制流平坦化恢复
OllvmDemangler    — OLLVM反混淆(变量/控制流/指令替换)
D810              — D810万能反混淆(支持OLLVM/CloudFlare/VMP)

# 数据流
HexRaysPyTools    — 虚拟继承修复+类型重构
REhex             — 十六进制+结构体编辑
Lumina            — 云函数元数据共享

# IDAPython自动化
auto_re         → 批处理反编译+签名
struct_gen      → 结构体自动建
xref_trace      → 交叉引用追踪
rename_helper   → 多级调用命名
```

**IDA MCP架构(IDAMCP)**:
- IDA作为MCP Server → 可被LLM/claude code远程调用
- 操作: 反编译函数/解析结构体/跳转地址/提取调试信息
- 策略: LLM指定区域→IDA反编译→结果回传→LLM语义推理

### 6.2 Ghidra脚本

```python
# Python脚本示例(JPython)
# API: currentProgram / getListing / getFunctionManager / getSymbolTable
from ghidra.program.model.listing import Function
from ghidra.program.model.symbol import SourceType

function = getFirstFunction()
while function is not None:
    # 分析函数: 提取字符串引用 + 参数数量 + 复杂度
    references = getReferencesTo(function.getEntryPoint())
    if len(list(references)) > 5:
        print(f"Hot function: {function.getName()} at {function.getEntryPoint()}")
    function = getFunctionAfter(function)
```

**Ghidra vs IDA**:
| 对比 | Ghidra | IDA Pro |
|------|--------|---------|
| 价格 | 免费 | $1,589-$2,789 |
| 反编译器 | PCode(中继表示) | Hex-Rays(x86/ARM/PowerPC) |
| 脚本 | Python/Java | IDC/IDAPython |
| 插件生态 | 较小但增长 | 极丰富 |
| 协作 | 内置Multi-User | 需TeamMates |
| 调试器 | 内置(支持GDB/WinDbg) | 需额外购买 |
| 架构支持 | 20+ 可扩展 | 50+ |

### 6.3 Binary Ninja

```bash
# 核心优势
MLIL(Medium Level IL)     — 架构无关中间表示
LLIL(Low Level IL)        — 接近汇编级
SSA形式                   — 静态单赋值分析(精确数据流)
Python SDK                — 轻量级API

# 常用插件
bn_d810                   — 反混淆(同IDA D810)
Binjatron                 — 调试器集成
BinjaGraph                — 函数调用图
BinjaSig                  — 签名库管理
snare                     — 自动类型分析
```

### 6.4 Frida高级Hook

```javascript
// Java层Hook — Android
Java.perform(function() {
    // 类查找+方法Hook
    var Target = Java.use("com.example.CryptoHelper");
    Target.encrypt.implementation = function(data, key) {
        console.log("[Frida] encrypt data:", data);
        console.log("[Frida] encrypt key:", key);
        var result = this.encrypt(data, key);
        console.log("[Frida] encrypt result:", result);
        return result;
    };
    
    // 构造函数Hook
    Target.$init.overload('java.lang.String', 'int').implementation = function(a, b) {
        console.log("[Frida] constructor:", a, b);
        this.$init(a, b);
    };
});

// Native层Hook — C/C++函数拦截
Interceptor.attach(Module.findExportByName("libc.so", "strcmp"), {
    onEnter: function(args) {
        this.s1 = args[0].readCString();
        this.s2 = args[1].readCString();
        console.log("[Native strcmp]", this.s1, "vs", this.s2);
    },
    onLeave: function(retval) {
        console.log("[Native strcmp] return:", retval);
        // 修改返回值 → 绕过密码验证
        retval.replace(0);
    }
});

// ObjC层Hook — iOS
if (ObjC.available) {
    var hook = ObjC.classes.NSData['- base64EncodedStringWithOptions:'];
    Interceptor.attach(hook.implementation, {
        onEnter: function(args) {
            var data = new ObjC.Object(args[2]);
            console.log("[ObjC] base64 data:", data.toString());
        }
    });
}

// Stalker — 代码追踪(指令级)
Stalker.follow(pid, {
    events: {
        call: true,      // 函数调用
        ret: false,       // 函数返回
        exec: false       // 基本块执行
    },
    onReceive: function(events) {
        console.log("[Stalker]", JSON.stringify(events));
    }
});
```

**Frida脚本体系**:
- **frida-gadget**: 注入第三方应用(无需root/iOS越狱)
- **FridaCodeManager**: 图形化脚本管理器(iOS)
- **Objection**: 运行时探索(类/方法/插件一键执行)
- **House of Frida**: Frida脚本合集(SSL/脱壳/rpc)
- **FridaManager**: Magisk模块(开机自启+脚本仓库)

**Frida反检测绕过**:
- 扫描`/proc/self/maps` → 隐藏frida-agent
- 检测`/data/local/tmp/` → 改名frida-server
- ptrace自身 → 多进程fork后对接
- 时间检测 → 绕过`frida`类名检测Hook

### 6.5 Unicorn模拟执行

```python
from unicorn import *
from unicorn.arm_const import *

# ARM64代码块模拟执行
mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
# 映射内存: 代码段+栈+堆
mu.mem_map(0x100000, 0x1000)   # 代码段
mu.mem_map(0x200000, 0x10000)  # 栈
# 写入二进制 → 设置寄存器 → 执行
mu.mem_write(0x100000, binary_code)
mu.reg_write(UC_ARM64_REG_SP, 0x200000 + 0x8000)
# Hook指令执行
mu.hook_add(UC_HOOK_CODE, hook_code)
mu.emu_start(0x100000, 0x100000 + len(binary_code))

# 应用场景
# 1. 加密算法黑盒测试(不逆向直接调加密函数)
# 2. OLLVM反混淆: 平坦化指令块执行轨迹记录
# 3. 固件代码片断模拟(ARM/MIPS/Thumb)
# 4. 签名算法逆向(调用原始函数+观察输入输出)
```

### 6.6 angr符号执行

```python
import angr

# 创建二进制加载
proj = angr.Project('./crackme', auto_load_libs=False)

# 符号执行 — 寻找执行路径
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)

# 定义目标状态
def is_success(state):
    return b"Correct" in state.posix.dumps(1)

# 探索执行路径
simgr.explore(find=is_success)

# 获取约束求解结果
if simgr.found:
    found_state = simgr.found[0]
    password = found_state.posix.dumps(0)
    print(f"Password: {password}")
```

**angr应用场景**:
- **CTF逆向**: 自动求解cr@ckme密码/序列号
- **OLLVM反混淆**: 符号执行+路径消除
- **漏洞发现**: Use-After-Free / 缓冲区溢出检测
- **约束求解**: 解密算法逆向+密钥恢复
- **控制流重建**: 平坦化代码路径恢复
- **混合执行(concolic)**: 具体执行+符号执行互补

---

## 七、CTF逆向

### 7.1 典型赛题类型

| 类型 | 描述 | 常用工具 | 难度 |
|------|------|---------|------|
| **crackme** | 找密码/序列号 | IDA+angr+x64dbg | L1 |
| **flag校验** | 逆向校验算法→反推flag | IDA+z3+Ghidra | L2 |
| **算法逆向** | 解密/加密/编码复原 | findcrypt+Unicorn | L2-L3 |
| **VM逆向** | 虚拟机指令集分析 | IDA+angr+侧信道 | L3-L4 |
| **OLLVM** | 控制流平坦化+指令替换 | deflat+D810+angr | L3 |
| **绕过检测** | anti-debug/反篡改检测 | Frida+Unicorn+断点绕过 | L2-L3 |
| **PWN+逆向** | 逆向+利用综合 | IDA+ROPgadget+pwntools | L4 |
| **Kernel逆向** | 驱动程序/rootkit | IDA+Windbg | L4-L5 |

### 7.2 学习晋级路径

```
L1 BUUCTF基础     → https://example.com/    → 200+题目循序渐进
L2 XCTF进阶       → https://example.com/  → 真实CTF赛题汇总
L3 各大CTF(入门)  → HackTheBox/PicoCTF → 实战环境+系统性学习
L4 各大CTF(进阶)  → DefCon Quals/0CTF → 全球顶级难度
L5 DefCon Finals  → 全球总决赛          → 最高水平对抗
```

**推荐资源**:
- **Nightmare**: 逆向+CTF通关指南(github.com/guyinatuxedo)
- **LiveOverflow**: YouTube逆向教程(binary exploitation系列)
- **RPISEC MBE**: Modern Binary Exploitation课程
- **pwn.college**: 完整PWN+逆向课程(azeria labs)
- **Tuts4You**: 逆向论坛(Exetools/RECon/Offensive)
- **REcon BR**: 逆向工程大会录像归档

### 7.3 逆向辅助工具链速查

| 工具 | 用途 | 适用场景 |
|------|------|---------|
| **CyberChef** | 加解密/编码万能厨房 | 快速数据格式分析与转换 |
| **010 Editor** | 二进制模板解析 | 自定义文件格式/协议分析 |
| **Kaitai Struct** | 声明式二进制解析 | 文件格式/网络协议/数据序列 |
| **FLOSS** | 静态提取混淆字符串 | FireEye自动解密字符串提取 |
| **Triton** | 动态符号执行+污点分析 | Pin/Unicorn中间表示分析 |
| **Pwntools** | CTF综合工具包 | 链接/汇编/反汇编/ROP/调试 |
| **Rabbitizer** | MIPS反汇编 | MIPS架构专用分析 |
| **TegraRcmGUI** | Switch Tegra刷机 | 游戏机逆向入口 |
| **Capstone** | 轻量多架构反汇编 | 嵌入式/自定义引擎 |
| **Keystone** | 轻量多架构汇编 | 测试payload/Shellcode生成 |
| **Unicorn** | CPU模拟器 | 跨平台代码片断执行 |
| **Qiling** | 二进制模拟框架 | 全系统模拟(无漏洞Root环境) |

---

## 自动触发信号

| 发现信号 | 自动执行 |
|---------|---------|
| JS混淆代码(_0x/超大switch/EVAL) | AST反混淆(CASCADE/DeCoda) → 控制流平坦化解构 → 语义还原 |
| Webpack/__webpack_require__ | 条件断点遍历模块 → 自吐所有函数 → 提取加密模块 |
| CryptoJS/JSEncrypt/SM-crypto引用 | FakeCryptoJS v3.0 Hook → 密钥/IV/公钥全提取 |
| wasm文件/WebAssembly实例化 | wasm2c反编译 → wasm2llvm LLVM IR → 加密算法识别 |
| JSVMP特征(抖音abogus/京东h5st) | RPC桥接优先 → AST还原次选 → 运行时环境模拟 |
| .map文件/SourceMappingURL | Sourcemap下载 → 源码还原 → API端点/密钥全量提取 |
| app.asar文件 | asar extract解包 → main.js+preload.js+IPC通道分析 |
| 微信小程序(wxapkg) | 反编译→DigDeep扫描→AK/SK+隐藏域名→API全提取 |
| 云开发wx.cloud引用 | NoSQL注入测试($ne/$gt/$regex/$where) → 安全规则绕过 |
| APK文件 | jadx反编译 → strings.xml搜索 → 硬编码密钥+加固类型 |
| 微信4.0+新路径 | 更新路径扫描+wxapkg最新版解密 |
| libapp.so/libflutter.so | Blutter反汇编 → Dart函数定位 → Frida Hook |
| HTTP3/QUIC流量 | eCapture/eBPF抓包 → Chrome netlog导出 |
| 固件bin文件 | binwalk解包 → firmwarewalker搜索密钥 → squashfs根文件系统分析 |
| UART/JTAG引脚暴露 | 逻辑分析仪解码 → 串口shell提取 → 控制台登录 |
| MODBUS/S7工控协议 | PLC寄存器扫描 → 无认证控制启停 → 内存读写 |
| IDA Pro可用 | IDAMCP远程调用 → 批量反编译+签名+结构体导出 |
| Frida注入成功 | Java.perform全类Hook → Native Interceptor → Stalker代码追踪 |
| 反调试/反篡改检测 | Frida绕过(ptrace/maps检测) → Unicorn模拟 → 二进制patch |
| CTF逆向题目 | 工具链全加载 → 静态分析+z3约束求解+动态调试+angr路径探索 |

**Why:** 基于2000+篇逆向文章精华提炼，覆盖JS前端/AST反混淆/Webpack/FakeCryptoJS/WASM/JSVMP/Sourcemap/Electron七个子领域+小程序六阶段全链路(解包/跨端/NoSQL注入/SSL Pinning)+APK(脱壳/SO/Flutter/QUIC/Xposed/eBPF)+iOS(砸壳/class-dump/SSL/Mach-O)+固件IoT(binwalk/UART/路由器/工控)+逆向工具(IDA/Ghidra/BinaryNinja/Frida/Unicorn/angr)+CTF逆向晋级。原[[js-reverse-engineering-enhanced]]仅覆盖JS前端，本文件扩展至7大领域全栈贯通。

**How to apply:** 发现任何逆向需求→查本文"自动触发信号"表→按领域定位(JS/小程序/APK/iOS/固件/工具/CTF)→执行对应阶段工作流→提取密钥+API+漏洞信息→写DB继续渗透。配合[[js-reverse-engineering-enhanced]]深度JS加密逆向，配合[[miniapp-reverse-engineering-enhanced]]深度小程程序逆向，配合[[java-deserialization-full-matrix]] Java反序列化逆向。
