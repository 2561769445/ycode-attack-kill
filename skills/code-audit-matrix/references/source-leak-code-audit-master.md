---
name: source-leak-code-audit-master
description: 源码泄露10大类型+完整利用链 + 五语言代码审计实战 + 工具链矩阵 + 自动触发信号表。基于500+篇代码审计与源码泄露文章学习成果。
metadata: 
  node_type: memory
  type: master-skill
  version: v1.0
  author: redteam
  created: 2026-06-19
  related_skills: 
    - sensitive-file-leak-exploit
    - webpack-sourcemap-analysis
    - spa-frontend-conquest-skill
    - sast-lite
    - secret-scanner
    - java-deserialization-full-matrix
    - github-security-knowledge-base
    - code-audit-master
  tags: 
    - source-leak
    - code-audit
    - static-analysis
    - sast
    - git-leak
    - env-leak
    - sourcemap
    - java-audit
    - php-audit
    - python-audit
    - nodejs-audit
    - go-audit
  originSessionId: 74682b14-a20a-4700-8e68-13dde76342ed
---

# 源码泄露+代码审计大师 v1.0

> 为什么 (Why)：源码泄露是渗透测试中最致命的入口之一——一个 `.git` 文件夹、一个 `.env` 文件、一个 `.js.map` 就能泄露全套凭据与 API 结构。代码审计则是从根源上发现漏洞的最高效手段，但需要多语言多工具协同。本文件整合10大源码泄露类型 + 五语言代码审计实战 + 工具链矩阵 + 自动触发信号表，覆盖从信息收集到漏洞利用的全链路。

> 如何应用 (How to apply)：
> 1. **拿到目标后先扫源码泄露** — 跑 `/sensitive-file-leak-exploit` skill 检测 .git/.env/.DS_Store/sourcemap/备份文件
> 2. **发现源码后提取凭据** — 按下方第1节类型匹配对应工具链提取
> 3. **拿到源码后代码审计** — 按下方第2/3节选择语言+工具进行审计
> 4. **持续监控信号** — 按下方第4节信号表自动触发对应动作

---

## 1. 源码泄露10大类型 + 完整利用链

### 1.1 .git 泄露 (最致命)

```
发现: GET /.git/HEAD → 返回 "ref: refs/heads/main"
工具链: git-dumper / GitTools (gitdumper.sh + extractor.sh) / DVCS-Pillage
利用链:
  Step 1: git-dumper http://example.com/.git/ ./repo
  Step 2: cd repo && git log --all --oneline           # 查看所有历史提交
  Step 3: git show <commit_hash>                        # 逐条提取变更内容
  Step 4: git diff <commit1> <commit2>                  # 对比发现被删除的敏感信息
  Step 5: git reflog 或 git fsck --lost-found           # 恢复dangling objects
  Step 6: TruffleHog 扫描整个仓库 → AK/SK/密码/Token
实战数据 (EMERALDWHALE 2024): 扫描5亿IP → 发现6.7万+/.git/config端点 → 窃取1.5万+云凭据
赏金案例: Sharon Brizinov 利用Git历史恢复已删除文件获取$64,000赏金
```

### 1.2 .env 泄露 (凭据直出)

```
发现: GET /.env → 返回环境变量
典型内容: DB_HOST/DB_PASSWORD/AWS_ACCESS_KEY_ID/JWT_SECRET/STRIPE_API_KEY/MAIL_PASSWORD
利用链:
  Step 1: 提取所有 KEY=VALUE 对 → 分类（数据库/云/第三方API/加密密钥）
  Step 2: 数据库凭据 → mysql/pgsql/mongo 连接 → 数据提取
  Step 3: 云AKSK → CF/DigDeep/awscli 接管控制台
  Step 4: JWT_SECRET → 伪造任意用户Token
  Step 5: 第三方API Key → 调用对应服务/爆破额度
Docker Git元数据泄露: 19%容器含.git元数据, 10%含非公开仓库
```

### 1.3 .DS_Store 泄露 (目录结构全暴露)

```
发现: GET /.DS_Store
工具: ds_store_exp (Python) / forBy (图形化)
利用链:
  Step 1: ds_store_exp -u http://example.com/.DS_Store -d ./output
  Step 2: 分析导出的目录树 → 发现隐藏路径/备份文件/管理后台
  Step 3: 按目录结构逐层探测 → 发现被隐藏但未删除的敏感文件
影响: 暴露完整Web目录结构,包括开发者忘记删除的测试文件/备份/配置
```

### 1.4 .svn 泄露 (版本控制残留)

```
发现: GET /.svn/entries 或 /.svn/wc.db
工具: dvcs-ripper (rip-svn.pl) / svn-extractor
利用链:
  Step 1: rip-svn.pl -u http://example.com/.svn/
  Step 2: 查看 wc.db (SQLite) → 提取文件列表+checksum
  Step 3: 从 pristine 目录恢复完整文件 (通过checksum匹配)
  Step 4: 分析恢复的源码 → 发现配置/密码/业务逻辑
```

### 1.5 备份文件泄露 (被动发现爆破结合)

```
发现方式: 字典爆破 + 目录扫描 + 已知模式
常见模式:
  - *.bak, *.old, *.backup, *.swp, *.save
  - *.zip, *.tar.gz, *.rar, *.7z
  - /backup/, /wwwroot.zip, /web.rar
  - 文件名+时间戳: web_20240101.zip
  - IDE临时文件: .filename.swp (vim)
  - vim交换文件: /.index.php.swp → 恢复源码
利用链:
  Step 1: 使用 ffuf/gobuster/dirsearch 配合备份文件字典爆破
  Step 2: 重点路径: /backup/ /bak/ /temp/ /old/ /www/
  Step 3: 下载后提取文件 → 数据库SQL/配置文件/完整项目源码
```

### 1.6 Webpack Sourcemap 泄露 (前端源码恢复)

```
发现: GET /js/main.js.map 或 从JS文件末尾 sourceMappingURL 提取
工具链: reverse-sourcemap / shuji / SourceDetector (Chrome插件)
利用链:
  Step 1: reverse-sourcemap --output-dir ./sourceCode example.js.map
  Step 2: 恢复完整的 Vue/React 项目源码
  Step 3: 提取:
    - API端点列表 + 请求参数 → 未授权接口挖掘
    - 硬编码API Key / Token → 第三方服务接管
    - 加密算法与鉴权逻辑 → Token伪造
    - 开发者注释 → 隐藏路径/测试账号
    - 依赖版本 → 已知漏洞定位
  Step 4: Webpack Chunk Manifest 解析 → 发现更多隐藏模块
2025最新: 通杀漏洞(多站点复用同系统), CDN/历史版本残留(即使删除了map文件)
```

### 1.7 代码仓库泄露 (GitHub/GitLab/Bitbucket)

```
发现: Google Dorking / GitHub搜索 / 代码托管平台扫描
工具: TruffleHog / Gitleaks / GitGuardian
实战数据:
  - TruffleHog扫描560万GitLab仓库 → 发现17,430个有效凭据 (仅$770成本)
  - GitLab凭据密度比Bitbucket高35%
  - GitHub 2024年检测到2300万硬编码凭据 (同比+25%)
  - 62%大学生GitHub仓库含泄露凭据 (64.3%数据库凭据)
利用链:
  Step 1: TruffleHog / Gitleaks 扫描目标组织/仓库
  Step 2: CFOR (Cross-Fork Object Reference) 枚举已删除/私有fork的commit
  Step 3: 提取verified secrets → 直接利用API/云服务
  Step 4: 历史commit挖掘 → 找回被删除但未rebase的敏感文件
```

### 1.8 IDE配置文件泄露 (开发环境信息)

```
发现: 目录扫描 + 已知路径
常见文件:
  - .vscode/tasks.json, .vscode/settings.json → 任务/环境变量
  - .idea/DbConnCfg.json (IntelliJ) → 数据库连接配置
  - .idea/dataSources.xml → 数据源配置（含密码）
  - .idea/webResources.xml → Web资源路径
  - .sublime-workspace → 打开文件列表
  - *.code-workspace (VS Code)
利用链:
  Step 1: 提取数据库连接配置 → 直接连接数据库
  Step 2: 提取环境变量/启动配置 → 发现API Key/密码
  Step 3: 从文件列表推断项目结构和功能模块
```

### 1.9 日志文件泄露 (运行时信息大曝光)

```
发现: 目录扫描 + 常见模式
常见文件:
  - debug.log, error.log, access.log, app.log
  - /logs/, /log/, /runtime/logs/
  - laravel.log, storage/logs/
利用链:
  Step 1: 提取日志中SQL查询语句 → 数据库结构/数据内容
  Step 2: 提取认证日志 → 用户名/密码/Token/IP信息
  Step 3: 提取堆栈跟踪 → 绝对路径/代码结构/第三方组件版本
  Step 4: 提取调试信息 → Session/Request参数/配置覆盖
关键: debug.log 经常记录完整的SQL语句和请求参数
```

### 1.10 完整攻击链 (源码泄露→凭据提取→横向移动)

```
综合攻击链:
  ┌────────────────────────────────────────────────┐
  │ Phase 1: 发现泄露                              │
  │   .git + .env + .DS_Store + .svn + sourcemap   │
  │   + backup + 仓库 + IDE配置 + 日志              │
  ├────────────────────────────────────────────────┤
  │ Phase 2: 多源提取凭据                          │
  │   数据库凭据 → 云AKSK → JWT Secret →           │
  │   API Key → 私钥 → 管理员密码 → Session Token  │
  ├────────────────────────────────────────────────┤
  │ Phase 3: 凭据利用                              │
  │   数据库连接 → 云控制台接管 → Token伪造 →       │
  │   第三方API调用 → 横向渗透(SSH/内网/WiFi)      │
  ├────────────────────────────────────────────────┤
  │ Phase 4: 代码审计深化                          │
  │   从恢复源码中审计漏洞 → 发现0day →             │
  │   RCE/越权/注入综合利用                        │
  └────────────────────────────────────────────────┘
```

---

## 2. 代码审计五语言实战

### 2.1 Java 代码审计

**核心高危函数/类搜索:**
```java
// ===== 反序列化高危 =====
// Fastjson: parseObject(input) / JSON.parse(input) — 尤其params map
// Jackson: objectMapper.enableDefaultTyping() / @JsonTypeInfo
// Shiro: CookieRememberMeManager 硬编码密钥 (<= 1.2.4 Shiro550)
// SnakeYAML: Yaml.load(input) — 可触发JNDI注入

// ===== RCE高危 =====
Runtime.getRuntime().exec(input)      // 命令注入
ProcessBuilder(input.split(","))      // 命令注入
Method.invoke(obj, args)              // 反射RCE
Class.forName(input).newInstance()    // 反射实例化

// ===== SSRF高危 =====
RestTemplate.exchange(url, ...)       // Spring SSRF
URLConnection.openConnection()        // 原生SSRF
HttpClients.execute(request)          // HttpClient SSRF
OkHttpClient.newCall(request)         // OkHttp SSRF
DocumentBuilder.parse(input)          // XXE + SSRF

// ===== SQL注入高危 =====
"select * from user where id=" + id           // MyBatis $注入
session.createQuery("from User where id="+id)  // HQL注入
Criteria API 未预编译

// ===== 其他高危 =====
// Log4j2: example.com(input) — JNDI注入
// Spring EL: SpEL表达式注入
// OGNL: OGNL表达式注入 (Struts2)
// XStream: fromXML(input) — 反序列化RCE
// Thymeleaf: 模板注入
// XXE: DocumentBuilder/SAXParser 未禁用DTD
```

**框架版本速查表:**
| 组件 | 危险版本 | 利用类型 |
|------|---------|---------|
| Fastjson | ≤ 1.2.24 | TemplatesImpl RCE |
| Fastjson | ≤ 1.2.48 | AutoType不需要RCE |
| Fastjson | ≤ 1.2.59 | HikariConfig RCE(AutoType) |
| Fastjson | ≤ 1.2.68 | 多gadget RCE |
| Jackson | ≤ 2.9.2 | 多gadget反序列化 |
| Shiro | ≤ 1.2.4 | 硬编码密钥反序列化RCE |
| Shiro | ≤ 1.5.3 | 鉴权绕过 |
| Spring Boot | < 2.x旧版 | Actuator信息泄露 |
| Log4j2 | < 2.17.0 | JNDI注入RCE |
| SnakeYAML | < 2.0 | 反序列化RCE |

**审计流程:**
```
1. pom.xml 扫描依赖版本 → 确定攻击面
2. 搜索反序列化入口: parseObject/parse/Yaml.load/XStream.fromXML
3. 搜索RCE函数: exec/ProcessBuilder/Method.invoke
4. 搜索数据库操作: $ {} / + 拼接 → SQL注入
5. 搜索网络请求: URL/RestTemplate/HttpClient → SSRF
6. 验证: Fastjson AutoType设置 / Jackson DefaultTyping / Shiro密钥
```

### 2.2 PHP 代码审计

**核心高危函数/类搜索:**
```php
// ===== 反序列化高危 =====
unserialize($_GET['data'])           // 直接反序列化入口
file_get_contents('phar://...')      // PHAR反序列化 (无需unserialize!)
// POP链工具: PHPGGC (ThinkPHP/Laravel/Yii2/Symfony/WordPress等)

// ===== RCE/命令执行高危 =====
eval($input)                          // 代码执行
system($input) / exec($input)         // 命令执行
shell_exec($input) / passthru($input)
popen($input, 'r') / proc_open($input, ...)
call_user_func($input, ...)           // 回调执行
$func($args)                          // 变量函数调用
preg_replace($pattern, $replacement, $subject) // /e 修饰符

// ===== 文件包含高危 =====
include($input) / require($input)     // LFI/RFI
include_once / require_once
file_get_contents($input)             // 可搭配phar://

// ===== 文件操作高危 =====
fopen($input, 'w') / file_put_contents($input, $data)   // 任意文件写入
unlink($input) / rename($input, $new)                    // 任意文件操作
move_uploaded_file($_FILES['file']['tmp_name'], $input)  // 上传绕过

// ===== SQL注入高危 =====
"SELECT * FROM user WHERE id=$id"    // 直接拼接
->query($sql)                         // 未预处理
->prepare($sql) + 未绑定参数           // 假预编译
mysqli_query($conn, $sql)             // 原生SQL

// ===== 变量覆盖高危 =====
extract($_POST)                        // extract覆盖
parse_str($input)                      // parse_str覆盖
$$key = $value                         // 动态变量覆盖
import_request_variables($input)       // 已废弃但不一定禁用

// ===== 配置安全高危 =====
allow_url_fopen = On                  // RFI前提
allow_url_include = On                // RFI包含PHP
phar.readonly = Off                   // PHAR反序列化前提
display_errors = On                   // 信息泄露
```

**CVE-2021-3838 dompdf PHAR反序列化 (CVSS 9.8):**
- 条件: dompdf < 2.0.0 + 存在POP链框架
- Payload: 上传.png后缀的PHAR → `phar://` 触发 → RCE
- 修复: dompdf 2.0.0 及以上

**框架审计重点:**
| 框架 | 审计重点 | PHPGGC链 |
|------|---------|---------|
| ThinkPHP | 反序列化入口+RCE | RCE1-RCE4 |
| Laravel | 反序列化+调试模式 | RCE1/RCE2 |
| Yii2 | 反序列化入口 | RCE1 |
| WordPress | 插件hook+用户输入 | 多WP链 |
| CodeIgniter4 | 路由+REST | 有 |
| 原生CMS | 文件包含+SQL注入 | 视情况 |

**审计流程:**
```
1. 搜索 unserialize() → 检查输入是否可控
2. 搜索 file_get_contents/phar:// → PHAR反序列化
3. 搜索 eval/system/shell_exec/exec → RCE
4. 搜索 include/require → LFI
5. 搜索 extract/parse_str/$$ → 变量覆盖
6. 搜索 SQL拼接 → SQL注入
7. PHPGGC 生成POP链黑盒测试
8. 检查phpinfo/display_errors/allow_url_fopen
```

### 2.3 Python 代码审计

**核心高危函数/类搜索:**
```python
# ===== 反序列化高危 =====
pickle.loads(input)                   # pickle反序列化RCE
yaml.load(input)                      # PyYAML反序列化 (Yaml.safe_load安全)
jsonpickle.decode(input)              # jsonpickle反序列化
shelve.open(input)                    # shelve基于pickle

# ===== RCE/命令执行高危 =====
os.system(input)                      # 命令执行
os.popen(input)
subprocess.Popen(input, shell=True)   # shell=True高危
subprocess.call(input, shell=True)
eval(input) / exec(input)             # 任意代码执行
compile(input, '<string>', 'exec')    # 动态编译

# ===== SSTI模板注入 =====
render_template_string(input)         # Flask/Jinja2 SSTI
Template(input).render()              # Jinja2 SSTI
template.render(input)                # 模板参数注入
# Jinja2 SSTI Payload:
# {{config}} → 配置泄露
# {{''.__class__.__mro__[2].__subclasses__()}} → 子类RCE
# {{lipsum.__globals__['os'].popen('id').read()}}

# ===== SQLAlchemy/ORM注入 =====
session.execute(text(f"select * from user where id={id}"))  # 拼接查询
# 或: .filter(f"id={id}")  # 非text()方式也可能注入

# ===== Django审计重点 =====
settings.DEBUG = True                 # 调试信息泄露
ALLOWED_HOSTS = ['*']                 # Host头攻击
SECRET_KEY 硬编码                     # Session伪造
CSRF_COOKIE_SECURE = False            # CSRF
SESSION_COOKIE_HTTPONLY = False       # Session劫持

# ===== SSRF高危 =====
requests.get(input)                   # SSRF
urllib.request.urlopen(input)

# ===== 路径遍历高危 =====
open(input, 'r').read()               # 文件读取
send_file(input)                      # Flask静态文件

# ===== 配置安全 =====
# Flask SECRET_KEY硬编码 → Session伪造
# JWT密钥硬编码 → Token伪造
# Celery结果后端配置
```

**审计流程:**
```
1. 搜索 pickle.loads/yaml.load → 反序列化
2. 搜索 os.system/subprocess.Popen → 命令注入
3. 搜索 render_template_string → SSTI
4. 搜索 eval/exec → 代码注入
5. 搜索 requests.get/urllib → SSRF
6. 搜索 open→读取, send_file → 路径遍历
7. 检查 Flask SECRET_KEY / Django SECRET_KEY
8. 检查 DEBUG=True / ALLOWED_HOSTS
```

### 2.4 Node.js 代码审计

**核心高危函数/类搜索:**
```javascript
// ===== 原型污染高危 =====
Object.assign(target, input)           // 原型污染
_.merge(target, input)                 // Lodash原型污染
_.set(target, '__proto__', ...)        // Lodash路径设置
{ ...input }                          // 展开运算符污染
// 检测Payload: JSON.parse('{"__proto__":{"polluted":true}}')
// 确认: 检查 Object.prototype.polluted === true
// 利用链: 原型污染 → child_process.exec → RCE
// CVE-2024-57075: eazy-logger原型污染(CVSS 7.5)

// ===== 沙箱逃逸 (VM2/VM) =====
const vm = require('vm');
vm.runInNewContext(code, sandbox);     // 沙箱逃逸常见
// VM2沙箱: 已知35+条逃逸链
// 逃逸公式: Sandbox Object → Host Constructor(Function) → eval("return process")
// → process.mainModule.require("child_process") → execSync(cmd)

// ===== RCE/命令注入高危 =====
child_process.exec(input)             // 命令执行 (shell=True)
child_process.execSync(input)
child_process.spawn(input, {shell: true})
child_process.spawnSync(input, {shell: true})
// 无shell: child_process.execFile/spawn(非shell模式) 相对安全

// ===== SSRF高危 =====
axios.get(input)                      // SSRF
fetch(input)
request(input) / needle.get(input) / got(input)

// ===== eval高危 =====
eval(input)                           // 任意代码执行
new Function(input)                   // 动态函数
setTimeout(input)                     // 字符串形式→eval
setInterval(input)

// ===== 其他高危 =====
RegExp(input)                         // ReDoS
path.join(input, ...)                 // 路径遍历
fs.readFile(input)                    // 任意文件读取
res.sendFile(input)                   // 任意文件响应
jwt.verify(token, input)              // JWT算法混淆
```

**沙箱逃逸速查表 (VM2):**
| 层级 | 攻击类型 | 说明 |
|------|---------|------|
| 基础 | Constructor Chain | `this.constructor.constructor('return process')()` |
| 基础 | Error Object | `try{throw 1}catch(e){return e.constructor.constructor('return process')()}` |
| 中级 | Proxy Trap | 劫持handler.get → 泄露host引用 |
| 中级 | Promise Species | 覆盖 Symbol.species → 捕获异常 |
| 中级 | WebAssembly JSTag | wasm try_table/catch 捕获host异常 |
| 高级 | Bridge Receiver | `Object.create(hostObj).x=v` → host写入 |
| 高级 | Async Generator | yield* 未消毒值 → V8 internals |
| 高级 | Symbol提取 | `Symbol.for('nodejs.util.promisify.custom')` → 跨域Symbol |

**审计流程:**
```
1. 搜索原型污染入口: Object.assign/_.merge/_.set/展开运算符
2. 搜索 child_process.exec/spawn → 命令注入
3. 搜索 eval/new Function → 代码注入
4. 搜索 vm2/vm → 沙箱逃逸
5. 搜索 axios/fetch/request → SSRF
6. 搜索 path.join/fs.readFile → 路径遍历
7. 搜索 RegExp 用户输入 → ReDoS
8. 检查 JWT密钥/Session密钥硬编码
```

### 2.5 Go 代码审计

**核心高危函数/类搜索:**
```go
// ===== 命令注入高危 =====
exec.Command("bash", "-c", input)     // 命令执行
// 危险: exec.Command("sh", "-c", input) / exec.Command("cmd", "/C", input)
// 注意: exec.Command(name, args...) 如果name来自用户输入也危险
// 安全: exec.Command("ls", "-l") // 固定参数安全

// ===== SQL注入高危 =====
db.Query(fmt.Sprintf("SELECT * FROM users WHERE id='%s'", input))  // 直接拼接
db.Exec(fmt.Sprintf("DELETE FROM users WHERE id=%s", input))       // 直接拼接
// 安全: db.Query("SELECT * FROM users WHERE id=?", input) // 预编译

// ===== SSRF高危 =====
http.Get(input)                       // SSRF
http.Post(input, ...)
http.DefaultClient.Do(req)            // 自定义请求
// 注意: net/http 包默认跟随重定向

// ===== 路径遍历高危 =====
// Go路径处理特性: "rune→byte"截断 (Ghost Bits)
// 示例: path.Clean("../../etc/passwd") → 可绕过某些检查
// 利用: Unicode字符截断 + Go的UTF-8处理特性
os.Open(input)                        // 任意文件读取
ioutil.ReadFile(input)                // 任意文件读取
http.FileServer(http.Dir(input))      // 路径配置错误

// ===== 模板注入高危 (html/template) =====
tmpl.Execute(w, input)                // 如果input包含用户控制数据
// Go模板为类型安全,但以下情况危险:
// - 使用 text/template 替代 html/template
// - 在模板执行后手动拼接字符串
// - 使用 template.FuncMap 注入危险函数

// ===== 其他高危 =====
pprof 端点暴露                        // 性能+信息泄露
// http://localhost:6060/debug/pprof/
pprof.Do(ctx, label, fn)             // 生产环境启用pprof
// 默认 import _ "net/http/pprof" 就自动注册handler

// Cookie配置错误
// http.Cookie{HttpOnly: false, Secure: false, SameSite: 0}

// 硬编码凭据
// password := "admin123" // 直接硬编码
```

**Ghost Bits (rune→byte截断) 详解:**
```
Go语言中 string 是 byte 序列,但 range 按 rune 迭代。
当 string 包含多字节UTF-8字符时:
  - len("abc😀") = 7 (byte长度)
  - len([]rune("abc😀")) = 4 (rune长度)
安全绕过:
  - 过滤器检查 rune 长度,但实际 slice 用 byte 索引
  - 示例: "a" + string([]byte{0xFF, 0xFE, 0x00}) 可截断路径检查
```

**审计流程:**
```
1. 搜索 exec.Command → 命令注入
2. 搜索 fmt.Sprintf + db.Query → SQL注入
3. 搜索 http.Get/DefaultClient.Do → SSRF
4. 搜索 os.Open/ioutil.ReadFile → 路径遍历
5. 搜索 text/template (非html/template) → XSS
6. 搜索 pprof import → 生产环境信息泄露
7. 检查 Cookie 配置 → Session劫持
8. 检查硬编码凭据
```

---

## 3. 代码审计工具链

### 3.1 工具性能对比

| 工具 | F1分数 | 性能 | 适用场景 | 学习曲线 |
|------|--------|------|---------|---------|
| **CodeQL** | **87.8%** | 深度语义分析 | 0day狩猎/复杂漏洞链确认 | 高(QL语言) |
| **Semgrep** | **70.3%** | 最快扫描 | CI/CD实时反馈/自定义规则 | 低(YAML规则) |
| **SonarQube** | **49.8%** | 全量质量+安全 | 综合管理平台 | 中 |
| Fortify | — | 企业级 | 商业合规审计 | 高 |
| Bandit | — | Python专用 | Python安全扫描 | 低 |
| Psalm | — | PHP专用 | PHP静态分析(含安全检查) | 中 |
| Tencent Xcheck | — | 10-20K行/秒 | 多语言扫描/FPR<10% | 中 |

### 3.2 最佳实践: 三工具联动

```
Layer 1: Semgrep (快速模式匹配)
  - 硬编码凭据 / 危险函数调用 / 注入入口
  - 秒级出结果 → 覆盖广度

Layer 2: CodeQL (深度语义分析)
  - 数据流追踪: 从用户输入到危险函数 (taint tracking)
  - 确认漏洞可被利用 → 减少误报
  - 示例: Class.forName() + 用户输入 → Method.invoke() 全路径追踪

Layer 3: SonarQube (质量+优先级)
  - 技术债务评分 / 漏洞严重性定级
  - 修复建议 / Quality Gate 阻断
```

### 3.3 语言+工具适配矩阵

| 语言 | Semgrep规则 | CodeQL查询 | 专用工具 |
|------|------------|-----------|---------|
| Java | java.* | java/ql/src | FindSecBugs, Fortify |
| PHP | php.* | php/ql/src | PHPStan, Psalm |
| Python | python.* | python/ql/src | Bandit, Safety |
| Node.js | javascript.* | javascript/ql/src | ESLint-plugin-security |
| Go | go.* | go/ql/src | gosec, govulncheck |

### 3.4 关键CodeQL技巧

```ql
// 1. 反序列化入口检测
import java
from Call call
where call.getCallee().hasName("parseObject") or call.getCallee().hasName("loads")
select call

// 2. SSRF数据流追踪
import java
from MethodAccess ma, RemoteFlowSource src
where ma.getMethod().hasName("exec") and src.flowsTo(ma.getArgument(0))
select ma, src

// 3. SQL注入检测
import java
from Expr e
where e.toString().contains("+") and 
  e.getParent() instanceof MethodAccess and
  e.getParent().(MethodAccess).getMethod().hasName("query")
select e
```

### 3.5 Semgrep关键规则

```yaml
# 1. 检测pickle反序列化 (Python)
rules:
  - id: python-pickle-deserialization
    pattern: pickle.loads(...)
    languages: [python]
    severity: WARNING
    
# 2. 检测命令执行 (Node.js)
  - id: node-command-injection
    patterns:
      - pattern: child_process.exec($INPUT)
      - pattern: child_process.execSync($INPUT)
    languages: [javascript]
    severity: ERROR

# 3. 检测Fastjson高危版本 (Java)
  - id: java-fastjson-old
    pattern-regex: fastjson.version.*1\.2\.(2[4-9]|[3-9]\d)
    languages: [xml]
    severity: WARNING
```

---

## 4. 自动触发信号表 (20+信号→动作)

### 4.1 源码泄露信号表

| # | 信号 | 检测方式 | 自动动作 |
|---|------|---------|---------|
| SIG-SL-01 | GET /.git/HEAD → 200 | 目录扫描/Burp | 启动 git-dumper → git log --all + git show → TruffleHog扫描 |
| SIG-SL-02 | GET /.env → 200 | 目录扫描/ffuf | 提取全部KEY=VALUE → 数据库/云/API分类 → 逐类利用 |
| SIG-SL-03 | GET /.DS_Store → 200 | 目录扫描 | ds_store_exp解析 → 分析目录树 → 逐级深入探测 |
| SIG-SL-04 | GET /.svn/wc.db → 200 | 目录扫描 | dvcs-ripper下载 → SQLite解析wc.db → pristine提取 |
| SIG-SL-05 | *.bak/*.zip 响应→200 | ffuf/字典爆破 | 下载 → unzip/tar解压 → 扫描敏感文件+配置 |
| SIG-SL-06 | *.js.map 响应→200 | Chrome/目录扫描 | reverse-sourcemap还原 → 提取API/密钥/加密逻辑 |
| SIG-SL-07 | GitHub匹配到目标关键词 | Google Dorking/TruffleHog | TruffleHog扫描仓库 → Gitleaks深度扫描 → CFOR枚举删除commit |
| SIG-SL-08 | .vscode/.idea 文件→200 | 目录扫描 | 提取DbConnCfg/dataSources → 数据库连接 |
| SIG-SL-09 | debug.log/error.log→200 | 目录扫描 | 逐行分析 → 提取SQL/路径/凭据/版本 |
| SIG-SL-10 | WayBackMachine命中 | Chrome/curl | 下载历史→扫描.git/env泄露+历史版本对比 |

### 4.2 代码审计信号表

| # | 信号 | 检测方式 | 自动动作 |
|---|------|---------|---------|
| SIG-CA-01 | 恢复的Java项目源码 | 源码泄露获取 | pom.xml扫版本 → 搜索高危函数 → CodeQL跑全套 |
| SIG-CA-02 | 恢复的PHP项目源码 | 源码泄露获取 | 搜索unserialize/eval/system → PHPGGC测POP链 |
| SIG-CA-03 | 恢复的Python项目源码 | 源码泄露获取 | 搜索pickle/eval → Bandit扫描 → Django/Flask配置 |
| SIG-CA-04 | 恢复的Node.js项目源码 | 源码泄露获取 | 搜索原型污染 → Semgrep扫描 → VM2检查 |
| SIG-CA-05 | 恢复的Go项目源码 | 源码泄露获取 | 搜索exec.Command → gosec扫描 → Ghost Bits检测 |
| SIG-CA-06 | pom.xml含Fastjson/Shiro | 源码分析 | 查版本→对应gadget→构造反序列化Payload |
| SIG-CA-07 | 发现Druid连接池 | HTTP响应/Body | Druid监控页→Session/URI/SQL监控→数据提取 |
| SIG-CA-08 | 发现Swagger UI | HTTP响应/目录扫描 | Swagger泄露→全API枚举→未授权测试 |
| SIG-CA-09 | 发现Actuator端点 | 目录扫描 | /actuator/health→/env→/heapdump→/logfile→/info |
| SIG-CA-10 | WebConsole/终端 | 目录扫描 | 命令执行终端→直接RCE |
| SIG-CA-11 | PHPInfo暴露 | 目录扫描/curl | phpinfo→路径/禁用的函数/扩展/配置 |
| SIG-CA-12 | JWT硬编码密钥 | 源码/example.com | 检查常见Secret→伪造Token→越权 |
| SIG-CA-13 | 硬编码云AKSK | 源码/Semgrep | 提取→CF/AliCloud/awscli→云控制台接管 |
| SIG-CA-14 | SSRF入口函数 | CodeQL/Semgrep | 确认是否用户可控→内网端口扫描→云元数据 |
| SIG-CA-15 | 任意文件上传 | 审计发现 | 结合路径遍历→Webshell上传→RCE |

### 4.3 信号→Skill映射速查

| 信号ID | 调用的Skill | 优先级 |
|--------|------------|--------|
| SIG-SL-01~04 | sensitive-file-leak-exploit | P0 |
| SIG-SL-05 | fuzz-dir-bypass + sensitive-file-leak-exploit | P1 |
| SIG-SL-06 | webpack-sourcemap-analysis | P0 |
| SIG-SL-07 | secret-scanner / github-security-knowledge-base | P1 |
| SIG-CA-01 | java-deserialization-full-matrix | P0 |
| SIG-CA-02 | deserialization-insecure / expression-language-injection | P0 |
| SIG-CA-03 | ssti-server-side-template-injection | P0 |
| SIG-CA-04 | prototype-pollution / prototype-pollution-advanced | P0 |
| SIG-CA-06 | shiro-attack-enhanced | P0 |
| SIG-CA-07~08 | hunt-api-misconfig | P0 |
| SIG-CA-09 | springboot-actuator-attack | P0 |
| SIG-CA-10 | unauthorized-access-common-services | P0 |
| SIG-CA-12 | jwt-attack-fullchain / jwt-oauth-token-attacks | P1 |
| SIG-CA-13 | aksk-key-exploit / cloud-aksk-credential-leak | P0 |
| SIG-CA-14 | ssrf-server-side-request-forgery | P0 |
| SIG-CA-15 | file-upload-exploitation | P0 |

### 4.4 执行优先级规则

```
P0 (立即执行): 发现源码泄露 + 凭据泄露 + 反序列化入口
  → .git/.env/.DS_Store/sourcemap → 30秒内启动提取
  → CloudAKSK/数据库密码 → 5分钟内验证利用
  → Fastjson/Shiro反序列化 → 马上构造Payload

P1 (并行执行): 备份文件 + 仓库泄露 + 代码审计
  → 下载备份 → 解压 → 扫描敏感信息
  → TruffleHog/Gitleaks 后台全量扫描
  → CodeQL/Semgrep 双工具并行

P2 (持续监控): 日志文件 + IDE配置 + 间接信息
  → 日志提取放入队列
  → IDE配置加入后续利用计划
```

---

## 5. 实战应用铁律

### 5.1 源码泄露7条铁律

1. **发现根目录泄露先别声张** — 先全线提取再利用，避免目标发现后下线
2. **git log --all 是第一步** — 永远查看所有分支和标签
3. **git reflog 救命的** — 被 reset 的commit从reflog恢复
4. **不要只看最新commit** — 关键凭据往往在早期或已删除的commit中
5. **sourcemap通杀先搜API** — 多站点复用同系统=一套API打多个
6. **env文件靠字典** — 环境变量名也是字典爆破结果
7. **CDN/历史版本残留更持久** — 目标修复后仍可能从CDN/WayBackMachine获取

### 5.2 代码审计5条铁律

1. **先看依赖版本再看代码** — lib版本漏洞比代码逻辑漏洞更容易利用
2. **反序列化优先于RCE** — 找到反序列化入口等于找到RCE
3. **数据流追踪代替人工审** — CodeQL/Semgrep能在分钟级完成人工数小时的工作
4. **三工具联动0误报** — Semgrep发现→CodeQL确认→SonarQube定级
5. **源码恢复后先搜key** — hardcoded凭据是最快的胜利路径

### 5.3 持续学习资源

- JoyChou93/java-sec-code — Java安全漏洞+修复对照
- threedr3am/learnjavabug — Fastjson/Jackson/Shiro/Dubbo PoC集合
- PHPGGC (ambionics/phpggc) — PHP POP链生成器
- TruffleHog — Git历史凭证扫描 (800+检测器)
- CodeQL — GitHub深度语义分析
- Vulhub — 漏洞环境快速搭建

---

> 关联文件: [[sensitive-file-leak-exploit-skill]], [[webpack-sourcemap-analysis]], [[java-deserialization-full-matrix]], [[prototype-pollution-to-rce-chain]], [[ssti-full-exploitation-skill]], [[ssrf-to-rce-fullchain]], [[springboot-actuator-attack]], [[file-upload-exploitation-skill]], [[jwt-oauth-attack-fullchain]], [[sqli-to-os-shell-chain]]

## ★ 测绘引擎辅助源码泄露发现（2026-07-26新增）

测绘引擎可辅助发现源码泄露:
- Fofa: body="web.config" && domain="example.com" 搜索全网泄露配置文件
- Fofa: body="DB_PASSWORD" && domain="example.com" 搜索环境变量泄露
- Hunter: IP反查→发现非标端口Web服务→潜在的备份/配置泄露入口
- Bing: site:example.com filetype:sql 搜索SQL备份泄露

★与资产收集联动: 测绘发现的新域名→自动追加.git/.env/备份文件探测
详见 [[internet-asset-collection-skill]]
