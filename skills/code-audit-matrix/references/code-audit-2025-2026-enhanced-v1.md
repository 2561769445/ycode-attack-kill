---
name: code-audit-2025-2026-enhanced-v1
description: 代码审计全矩阵 2025-2026 — Java/PHP/Python/Node.js/Go/.NET六大语言 + 静态分析工具链(CodeQL/Semgrep/grep) + 审计工作流
metadata: 
  node_type: memory
  type: reference
  originSessionId: ed2b371a-3751-4bc7-883b-58072c52d132
---

# 代码审计全矩阵 2025-2026 (Code Audit Complete Matrix)

> 覆盖 Java / PHP / Python / Node.js / Go / .NET 六大语言 + 静态分析工具链 + 审计工作流
> 包含: grep/regex 模式 | CodeQL 查询 | Semgrep 规则 | 审计检查清单 | 2025-2026 最新 CVE

---

## 目录

- [1. Java 代码审计](#1-java-代码审计)
  - [1.1 Spring Boot / Spring Cloud 审计](#11-spring-boot--spring-cloud-审计)
  - [1.2 MyBatis / JPA SQL 注入审计](#12-mybatis--jpa-sql-注入审计)
  - [1.3 Fastjson / Jackson 反序列化审计](#13-fastjson--jackson-反序列化审计)
  - [1.4 Shiro 权限绕过审计](#14-shiro-权限绕过审计)
  - [1.5 Java 其他漏洞审计](#15-java-其他漏洞审计)
- [2. PHP 代码审计](#2-php-代码审计)
- [3. Python 代码审计](#3-python-代码审计)
- [4. Node.js 代码审计](#4-nodejs-代码审计)
- [5. Go 代码审计](#5-go-代码审计)
- [6. .NET / C# 代码审计](#6-net--c-代码审计)
- [7. 静态分析工具链](#7-静态分析工具链)
- [8. 代码审计工作流](#8-代码审计工作流)

---

## 1. Java 代码审计

### 1.1 Spring Boot / Spring Cloud 审计

#### 审计入口 — 项目结构与全局配置

| 审计项 | 检查文件 | 检测方法 |
|--------|----------|----------|
| 框架识别 | `pom.xml` / `build.gradle` | 搜索 spring-boot-starter-* |
| 安全配置 | `application.yml` / `application.properties` | 检查 CORS / CSRF / Security |
| 配置泄露 | `application-*.yml` 中 key/password/jwt-secret | 硬编码搜索 |
| Actuator 暴露 | `management.endpoints.web.exposure.include=*` | 检查是否暴露敏感端点 |

**grep 模式:**

```bash
# 识别 Spring Boot 项目
grep -r "spring-boot-starter" pom.xml build.gradle 2>/dev/null

# 检查 Actuator 配置
grep -r "management.endpoints" application*.yml application*.properties

# 检查 CORS 配置
grep -rn "CrossOrigin\|corsConfiguration\|allowedOrigins\|allowedMethods" --include="*.java"

# 搜索硬编码密钥
grep -rn "jwt.*secret\|JWT_SECRET\|jwtSecret\s*=" --include="*.java" --include="*.yml"

# 搜索 Swagger/API 文档未禁用
grep -rn "@EnableSwagger2\|@EnableKnife4j\|springfox\|springdoc" --include="*.java"

# 搜索 DEBUG 模式
grep -rn "debug:\s*true\|logging.level.root\s*:\s*DEBUG" application*.yml
```

#### Spring Security 权限校验审计

**审计重点:**

- `@PreAuthorize` / `@PostAuthorize` / `@Secured` / `@RolesAllowed` 注解缺失
- `SecurityFilterChain` / `WebSecurityConfigurerAdapter` 配置错误
- `.permitAll()` 是否过度开放
- `.antMatchers()` 路径覆盖是否完整

**grep 模式:**

```bash
# 查找未受保护的端点
grep -rn "permitAll()" --include="*.java"

# 查找权限注解使用
grep -rn "@PreAuthorize\|@PostAuthorize\|@Secured\|@RolesAllowed" --include="*.java"

# 查找所有 RequestMapping — 对照权限注解覆盖率
grep -rn "@RequestMapping\|@GetMapping\|@PostMapping\|@PutMapping\|@DeleteMapping" --include="*.java"

# 查找 Security 配置
grep -rn "extends WebSecurityConfigurerAdapter\|SecurityFilterChain\|HttpSecurity" --include="*.java"

# 查找 CSRF 禁用
grep -rn "csrf()\.disable()\|csrf\.disable()" --include="*.java"
```

**审计检查清单:**

- [ ] 所有 API 端点是否有权限注解覆盖
- [ ] `.permitAll()` 是否仅用于公开资源
- [ ] `.antMatchers()` 模式是否精确（避免 `/**` 过度匹配）
- [ ] CSRF 是否仅在非浏览器客户端时禁用
- [ ] JWT 是否校验签名（非仅解码）
- [ ] JWT 是否校验 `exp` / `iss` / `aud` 声明
- [ ] CORS `allowedOrigins` 是否配置正确（避免 `*`）

---

### 1.2 MyBatis / JPA SQL 注入审计

#### MyBatis ${} vs #{} 审计

核心原则: `${}` 是字符串替换（不安全），`#{}` 是预编译参数（安全）。

**grep 模式:**

```bash
# ===== 黄金命令: 定位所有 ${} 使用 =====
grep -rn '\$\{' --include="*.xml" | grep -v 'target/' | grep -v '.m2/'

# 按危险程度分类
# 高危: WHERE/LIKE/IN 中的 ${}
grep -rn '\$\{' --include="*.xml" | grep -iE '(WHERE|LIKE|IN|HAVING)\s'

# 高危: ORDER BY / GROUP BY 中的 ${}
grep -rn '\$\{' --include="*.xml" | grep -iE '(ORDER BY|GROUP BY|SORT|ORDER)'

# 高危: 动态表名/字段名
grep -rn '\$\{' --include="*.xml" | grep -iE '(TABLE|COLUMN|FIELD|FROM)\s'

# 查找 @Select 注解中的 ${}
grep -rn '@Select\|@Update\|@Delete\|@Insert' --include="*.java" | grep '\$\{'

# 查找 Provider 类中的拼接
grep -rn 'implements.*Provider\|extends.*Provider' --include="*.java"
```

**2025-2026 审计新增关注点:**

- **`ORDER BY` 注入**: 攻击者控制排序字段 `id ASC, (SELECT password FROM user LIMIT 1)`
- **二次注入**: 数据先入库时过滤，后续导出/统计时拼入 SQL
- **Header 注入**: `request.getHeader("X-Forwarded-For")` 拼进日志查询 SQL
- **嵌套查询**: 在 `<choose>` / `<when>` / `<foreach>` 中的 `${}`

**审计流程:**

```
Controller (@RequestParam/@PathVariable/@RequestBody)
  → Service (@Service)
    → Mapper Interface (@Mapper)
      → XML Mapper (${param})  ← 关键检查点
        → 数据库
```

#### JPA / Hibernate 审计

```bash
# 查找原生 SQL 查询
grep -rn "createNativeQuery\|@Query.*nativeQuery\s*=\s*true" --include="*.java"

# 查找 JPQL 字符串拼接
grep -rn "@Query.*+.*:" --include="*.java"

# 查找 entityManager 原生查询
grep -rn "entityManager.*createNativeQuery\|em.*createNativeQuery" --include="*.java"
```

#### CodeQL SQL 注入查询 (Java)

```ql
/**
 * @id java/custom/sql-injection
 * @name SQL Injection via string concatenation
 * @kind path-problem
 */
import java
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.dataflow.TaintTracking
import DataFlow::PathGraph

class SqlInjectionConfig extends TaintTracking::Configuration {
  SqlInjectionConfig() { this = "SqlInjectionConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(MethodAccess ma |
      (ma.getMethod().getName() = "query" or ma.getMethod().getName() = "execute") and
      sink = ma.getArgument(0)
    )
    or
    exists(MethodAccess ma |
      ma.getMethod().getName() = "select" and
      ma.getMethod().getDeclaringType().getName() = "SqlSession" and
      sink = ma.getArgument(1)
    )
  }

  // 减少误报: 数字类型参数不是注入
  override predicate isSanitizer(DataFlow::Node node) {
    node.getType() instanceof PrimitiveType or
    node.getType() instanceof BoxedType or
    exists(ParameterizedType pt |
      node.getType() = pt and
      pt.getTypeArgument(0) instanceof NumberType
    )
  }

  // 修复漏报: Optional<String>.get() 打破数据流
  override predicate isAdditionalTaintStep(DataFlow::Node node1, DataFlow::Node node2) {
    exists(MethodAccess ma |
      ma.getMethod().hasName("get") and
      ma.getMethod().getDeclaringType().toString() = "Optional<String>" and
      node1.asExpr() = ma.getQualifier() and
      node2.asExpr() = ma
    )
  }
}

from SqlInjectionConfig config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "SQL 注入: $@ 传至 $@",
  source, source.toString(), sink, sink.toString()
```

#### Semgrep Java SQL 注入规则

```yaml
# semgrep-java-sqli.yaml
rules:
  - id: java-mybatis-dollar-sqli
    patterns:
      - pattern-regex: \$\{.*\}
      - pattern-inside: |
          <...>
          ...
          </...>
    message: "MyBatis ${} 字符串替换存在 SQL 注入风险"
    languages: [xml]
    severity: ERROR

  - id: java-jpa-native-query-concat
    patterns:
      - pattern: "@Query(value = \"...\" + $PARAM + \"...\", nativeQuery = true)"
    message: "JPA 原生 SQL 字符串拼接可能导致 SQL 注入"
    languages: [java]
    severity: ERROR

  - id: java-sql-string-concat
    patterns:
      - pattern-inside: |
          $TYPE $FUNC(...){
            ...
            $SQL = "..."
          }
      - pattern: "$SQL + $INPUT"
      - metavariable-regex:
          metavariable: $INPUT
          regex: (request\.getParameter|c\.Query|@RequestParam|@PathVariable|@RequestBody)
    message: "SQL 字符串拼接检测到用户输入"
    languages: [java]
    severity: WARNING
```

---

### 1.3 Fastjson / Jackson 反序列化审计

#### Fastjson 审计

**版本风险概览:**

| 版本 | 风险 | 关键 CVE |
|------|------|----------|
| < 1.2.25 | autoType 完全开放 | CVE-2017-18349 |
| 1.2.25-1.2.42 | Lclassname; 或 LLclassname;; 绕过 | 多重绕过 |
| 1.2.43 | [classname 数组绕过 | 黑名单绕过 |
| 1.2.47 | java.lang.Class 缓存绕过 | 无需 autoTypeSupport |
| 1.2.48-1.2.83 | 黑名单逐步加固 | 白名单模式安全 |
| **已停止维护** | 官方建议迁移 | CVE-2025-70974 (CVSS 10.0) |

**grep 模式:**

```bash
# 搜索 Fastjson 使用
grep -rn "com.alibaba.fastjson\|FastJsonConfig\|@JSONField\|JSON.parseObject\|JSON.parse" --include="*.java"

# 检查 autoType 开启
grep -rn "setAutoTypeSupport\|autoTypeSupport\|AutoType" --include="*.java"

# 搜索 @type 字段引用
grep -rn '"@type"\|@type' --include="*.java" --include="*.json"

# 检查版本
grep -rn "fastjson" pom.xml build.gradle

# 搜索 parseObject 无类型参数（自动反序列化）
grep -rn "JSON.parseObject\s*(" --include="*.java" | grep -v "\.class\|TypeReference"

# 搜索 SupportNonPublicField
grep -rn "SupportNonPublicField\|NonPublicField" --include="*.java"
```

#### Jackson 审计

**grep 模式:**

```bash
# 搜索 ObjectMapper 使用
grep -rn "ObjectMapper\|@JsonTypeInfo\|@JsonSubTypes" --include="*.java"

# 检查 enableDefaultTyping
grep -rn "enableDefaultTyping\|DefaultTyping" --include="*.java"

# 搜索 @class 多态引用
grep -rn '"@class"\|@JsonTypeInfo' --include="*.java"

# 检查版本 < 2.13.0 (CVE-2025-49128)
grep -rn "jackson-core\|jackson-databind" pom.xml build.gradle
```

**审计检查清单:**

- [ ] Fastjson `autoTypeSupport` 是否为 `false`
- [ ] Jackson `enableDefaultTyping()` 是否启用
- [ ] Fastjson 版本是否 >= 1.2.83（但官方已停止维护，建议迁移）
- [ ] Jackson-databind 是否 >= 2.13.0
- [ ] JVM 参数是否设置 `-Dcom.sun.jndi.rmi.object.trustURLCodebase=false`
- [ ] `@type` / `@class` 字段是否来自外部输入
- [ ] 是否存在 `JSON.parseObject(input)` 无类型约束使用

---

### 1.4 Shiro 权限绕过审计

#### CVE 演进时间线

| CVE | Shiro 版本 | 绕过方法 |
|-----|-----------|----------|
| CVE-2016-6802 | < 1.3.2 | `../` 路径遍历 |
| CVE-2020-1957 | < 1.5.2 | `;` 分号截断 或 尾部 `/` |
| CVE-2020-11989 | < 1.5.3 | 双重 URL 编码 `%2f` → `%25%32%66` |
| CVE-2020-13933 | < 1.6.0 | 分号 + URL 编码组合 |
| CVE-2020-17510 | < 1.7.0 | `.` 标准化处理差异 (Spring Boot ≥ 2.3.0) |
| CVE-2020-17523 | < 1.7.1 | `%20` 尾部空格绕过 |
| CVE-2021-41303 | < 1.8.0 | 尾部 `/` 匹配绕过 |
| CVE-2022-32532 | < 1.9.1 | RegEx 中 `.` 不匹配 `\n`/`\r` |
| CVE-2023-34478 | < 1.12.0 | 身份认证绕过 |

**grep 模式:**

```bash
# 查找 Shiro 配置
grep -rn "ShiroFilterFactoryBean\|ShiroFilterChainDefinition" --include="*.java"

# 检查过滤器链顺序 (/** 必须在最后)
grep -rn "filterChainDefinitions\|filterChainDefinitionMap" --include="*.java" -A20

# 查找 anon 配置 (匿名访问)
grep -rn '"anon"\|"authc"\|"perms["' --include="*.java"

# 检查版本
grep -rn "shiro" pom.xml build.gradle

# 查找 @RequiresPermissions / @RequiresRoles 注解
grep -rn "@RequiresPermissions\|@RequiresRoles\|@RequiresAuthentication" --include="*.java"

# 查找自定义权限校验
grep -rn "SecurityUtils\.getSubject\|Subject\.currentUser\|subject\.hasRole\|subject\.isPermitted" --include="*.java"
```

**审计检查清单:**

- [ ] Shiro 版本 >= 1.12.0 (修复 CVE-2023-34478)
- [ ] 过滤器链配置中 `/**` 是否在最后
- [ ] 是否使用 `getRequestURI()` 做路径校验（应用 `getServletPath()` 替代）
- [ ] 是否有 `;` / `%20` / `%2f` 绕过路径
- [ ] Controller 层是否遗留 `@RequestMapping` 未受 Shiro 保护
- [ ] 是否使用了 `ShiroFilterChainDefinition` 接口 (Shiro 1.8.0+ 推荐)

---

### 1.5 Java 其他漏洞审计

#### SSRF 审计

```bash
# 搜索 SSRF 入口
grep -rn "URL\s*(" --include="*.java" | grep -v "\.class\|this\.\|static"
grep -rn "HttpURLConnection\|openConnection\|RestTemplate\|WebClient\|OkHttpClient" --include="*.java"
grep -rn "\.openStream\|\.getInputStream\|curl\|HttpClient" --include="*.java"
grep -rn "@RequestParam\|@PathVariable\|@RequestBody" -A2 --include="*.java" | grep -E "(URL|url|http://|https://)"
```

#### XXE 审计

```bash
# 搜索 XML 解析器
grep -rn "DocumentBuilder\|SAXParser\|XMLReader\|SAXReader\|XMLInputFactory\|SAXBuilder" --include="*.java"
grep -rn "DocumentBuilderFactory\|SAXParserFactory\|XMLInputFactory" --include="*.java"

# 检查 XXE 防护是否开启
grep -rn "setFeature.*http://apache.org/xml/features/disallow-doctype-decl\|setFeature.*http://example.com/sax/features/external-general-entities" --include="*.java"
```

#### 命令注入

```bash
# 搜索命令执行
grep -rn "Runtime\.exec\|Runtime\.getRuntime\(\)\.exec\|ProcessBuilder\|ProcessBuilder(" --include="*.java"
grep -rn "\.exec\s*(" --include="*.java" | grep -v "test\|mock\|\.class"
```

#### 文件操作审计

```bash
# 搜索文件读写
grep -rn "new File\|FileInputStream\|FileOutputStream\|Paths\.get\|Files\.readAllBytes\|Files\.write" --include="*.java"
grep -rn "transferTo\|MultipartFile" --include="*.java"
grep -rn "uploadFile\|upload\|download" --include="*.java"
```

#### SpEL / OGNL / MVEL 表达式注入

```bash
# 搜索表达式解析
grep -rn "SpelExpressionParser\|ExpressionParser\|parseExpression" --include="*.java"
grep -rn "ognl\|Ognl" --include="*.java"
grep -rn "MVEL\|Mvel" --include="*.java"
```

---

## 2. PHP 代码审计

### 2.1 框架识别与审计策略

```bash
# 框架识别
grep -rn "thinkphp\|ThinkPHP\|think[_-]" composer.json
grep -rn "laravel\|Laravel" composer.json
grep -rn "yii\|Yii" composer.json
grep -rn "symfony\|Symfony" composer.json
```

**审计策略:** 找"开发绕过框架安全机制的地方"

### 2.2 反序列化审计

#### unserialize() 审计

```bash
# 搜索 unserialize 调用
grep -rn "unserialize(" --include="*.php" | grep -v "test\|vendor\|\.git"

# 搜索 phar:// 协议
grep -rn "phar://" --include="*.php" | grep -v "vendor\|\.git"
grep -rn "phar://" --include="*.php" --include="*.html"

# 搜索 __wakeup / __destruct / __toString / __call 魔术方法
grep -rn "function __wakeup\|function __destruct\|function __toString\|function __call" --include="*.php"

# 搜索 Serializable 接口
grep -rn "implements.*Serializable\|function serialize\|function unserialize" --include="*.php"
```

**PHP 原生类反序列化利用表:**

| 原生类 | 触发方法 | 攻击用途 |
|--------|----------|----------|
| `Error` / `Exception` | `__toString()` | XSS, 哈希比较绕过 (`md5($a) === md5($b)`) |
| `SoapClient` | `__call()` | SSRF, CRLF 注入, 任意 HTTP 请求 |
| `DirectoryIterator` | `__construct()` + `glob://` | 绕过 open_basedir 列目录 |
| `SimpleXMLElement` | `__construct()` + `LIBXML_NOENT` | XXE 外部实体注入 |
| `SplFileObject` | `__construct()` + 伪协议 | 读文件, SSRF, Phar 触发 |

#### 2026 最新漏洞案例

- **CVE-2026-45034** (CVSS 9.2): PHPSpreadsheet phar:// 三斜杠绕过 → RCE
- **CVE-2026-33942** (CVSS 8.1): Saloon PHP `unserialize()` + `allowed_classes => true` → RCE

### 2.3 SQL 注入审计

```bash
# 原生 SQL 拼接
grep -rn "query(\|execute(\|select(\|fetchAll(" --include="*.php"
grep -rn '$sql\s*.=\|\.\$sql\|\.\$where\|\.\$order' --include="*.php"
grep -rn "->query(\s*\$" --include="*.php"
grep -rn "DB::select(\|DB::statement(\|DB::raw(" --include="*.php"

# Laravel raw() 方法
grep -rn "->raw(\|DB::raw(\|whereRaw(\|orderByRaw(\|havingRaw(" --include="*.php"

# ThinkPHP 原生查询
grep -rn "->query(\|->execute(" --include="*.php"

# 数组参数注入（ThinkPHP 特性）
grep -rn "where\s*(\s*\[\s*'" --include="*.php"
```

### 2.4 文件包含审计

```bash
# 搜索 include/require 参数可控
grep -rn "include\s*(\s*\$_\|require\s*(\s*\$_\|include_once\s*(\s*\$_\|require_once\s*(\s*\$_" --include="*.php"
grep -rn "include\s*\$_\|require\s*\$_\|include_once\s*\$_\|require_once\s*\$_" --include="*.php"
grep -rn "include\|require" --include="*.php" | grep -E '(\$_(GET|POST|REQUEST|COOKIE|SERVER)|\\$)'
```

### 2.5 文件上传审计

```bash
grep -rn "move_uploaded_file\|UploadedFile\|upload" --include="*.php"
grep -rn "\$_FILES" --include="*.php"
grep -rn "->move(\|->storeAs(\|->store(" --include="*.php"
grep -rn 'pathinfo\|strtolower.*ext\|strrchr.*\.' --include="*.php"
```

### 2.6 SSRF 审计

```bash
grep -rn "file_get_contents(\s*\$_\|curl_exec(\s*\$_\|curl_exec\s*(\s*\$" --include="*.php"
grep -rn "fsockopen(\|pfsockopen(" --include="*.php"
grep -rn "Http::get(\|Http::post(\|Http::send(" --include="*.php"
```

### 2.7 命令注入审计

```bash
grep -rn "system(\|exec(\|shell_exec(\|passthru(\|proc_open(\|popen(" --include="*.php"
grep -rn "\`.*\$\|eval(\$_" --include="*.php"
grep -rn "call_user_func(\$_\|call_user_func_array(\$_\|array_map(\$_\|array_filter(\$_\|array_walk(\$_" --include="*.php"
```

### 2.8 XXE 审计

```bash
grep -rn "simplexml_load\|DOMDocument\|libxml_disable_entity_loader" --include="*.php"
```

### 2.9 变量覆盖审计

```bash
grep -rn "extract(\$_" --include="*.php"
grep -rn "parse_str(\$_\|import_request_variables" --include="*.php"
grep -rn '\$\$\$_\|\$\$_\$' --include="*.php"
```

### 2.10 弱类型比较审计

```bash
# == 与 === 对比
grep -rn "==\s*\$_\|strcmp(\|md5(\$_\|sha1(\$_\|in_array(\$_\|array_search(\$_" --include="*.php"
```

---

## 3. Python 代码审计

### 3.1 框架审计要点

```bash
# 框架识别
grep -rn "django\|Django\|DJANGO" requirements.txt setup.py
grep -rn "flask\|Flask\|FLASK" requirements.txt setup.py
grep -rn "fastapi\|FastAPI\|starlette" requirements.txt setup.py
```

### 3.2 SSTI 模板注入审计

```bash
# 搜索危险的模板渲染
grep -rn "render_template_string\|Template(" --include="*.py"
grep -rn "jinja2\.Environment\|from_string\|template\.render" --include="*.py"

# Flask/Jinja2 特定
grep -rn "render_template_string\|render_template" --include="*.py"
grep -rn "from_flask\|Flask\s*(" --include="*.py"

# Django 模板
grep -rn "Template(request\|template = request\|engines\['django'\]" --include="*.py"
```

**SSTI 审计流程:**

```
用户输入 (request.args.get/get_query_params)
  → 传入模板引擎
    → render_template_string(user_input)     ← 直接注入
    → Template(user_input).render()           ← 直接注入
    → render_template(template_path, data)     ← 参数可控时危险
```

### 3.3 Pickle 反序列化审计

```bash
# 搜索 pickle 反序列化
grep -rn "pickle\.loads\|pickle\.load" --include="*.py"
grep -rn "dill\.loads\|dill\.load\|cloudpickle\|joblib\.load" --include="*.py"
grep -rn "torch\.load\|shelve\.open\|shelve" --include="*.py"
grep -rn "marshal\.loads\|marshal\.load" --include="*.py"
grep -rn "cpickle\|_pickle\|pickle\.Unpickler" --include="*.py"

# ML 相关的高风险场景
grep -rn "model\.load\|load_model\|torch\.load\|joblib\.load" --include="*.py"
```

### 3.4 PyYAML 审计

```bash
grep -rn "yaml\.load(" --include="*.py" | grep -v "yaml\.safe_load\|yaml\.SafeLoader"
grep -rn "yaml\.load(.*Loader\|yaml\.load_as" --include="*.py" | grep -v "SafeLoader\|FullLoader"
grep -rn "ruamel\.yaml" --include="*.py"
```

### 3.5 命令注入审计

```bash
grep -rn "os\.system\|os\.popen\|subprocess\.call\|subprocess\.Popen\|subprocess\.run\|subprocess\.check_output" --include="*.py"
# 检查 shell=True
grep -rn "shell=True" --include="*.py"
```

### 3.6 SQL 注入审计

```bash
# Django ORM 绕过
grep -rn "\.raw(\|\.extra(\|connection\.cursor\|cursor\.execute" --include="*.py"

# SQL 字符串拼接
grep -rn 'f".*SELECT\|f".*INSERT\|f".*UPDATE\|f".*DELETE\|%s.*SELECT\|format(.*SELECT' --include="*.py"

# SQLAlchemy 原生 SQL
grep -rn "text(\|from_statement\|session\.execute\|engine\.execute" --include="*.py"
```

### 3.7 SSRF 审计

```bash
grep -rn "requests\.get(\|requests\.post(\|requests\.put(\|requests\.request(" --include="*.py"
grep -rn "urllib\.request\.urlopen\|urllib\.open\|httpx\." --include="*.py"
```

### 3.8 路径穿越审计

```bash
grep -rn "open(\|os\.path\.join\|Path(" --include="*.py" | grep -E '(request\|args\|form\|files\|params|input)'
grep -rn "send_file(\|send_from_directory(" --include="*.py"
grep -rn "SecureFilename\|secure_filename\|werkzeug" --include="*.py"
```

### 3.9 eval/exec/compile 注入审计

```bash
grep -rn "eval(\|exec(\|compile(" --include="*.py" | grep -v "test\|mock\|\.pyc"
grep -rn "exec(compile\|ast\.literal_eval" --include="*.py"
```

### Semgrep Python 安全规则

```yaml
rules:
  - id: python-pickle-deserialization
    patterns:
      - pattern: pickle.loads(...)
    message: "Pickle 反序列化可导致任意代码执行"
    languages: [python]
    severity: ERROR

  - id: python-ssti-flask
    patterns:
      - pattern: render_template_string($INPUT)
      - metavariable-regex:
          metavariable: $INPUT
          regex: .*(request|args|form|json|data).*
    message: "Flask SSTI 模板注入"
    languages: [python]
    severity: WARNING

  - id: python-subprocess-shell-true
    patterns:
      - pattern: |
          subprocess.Popen(..., shell=True, ...)
    message: "shell=True 允许 shell 注入"
    languages: [python]
    severity: ERROR

  - id: python-yaml-unsafe-load
    patterns:
      - pattern: yaml.load(...)
      - pattern-not: yaml.safe_load(...)
      - pattern-not: yaml.load(..., Loader=yaml.SafeLoader)
    message: "不安全的 yaml.load() 可导致任意代码执行"
    languages: [python]
    severity: ERROR
```

---

## 4. Node.js 代码审计

### 4.1 框架识别

```bash
grep -rn '"express"\|"koa"\|"nest"\|"fastify"' package.json
```

### 4.2 原型污染 (Prototype Pollution) 审计

**核心风险模式:**

```javascript
// 高危模式 1: 递归合并用户输入
function merge(target, source) {
  for (let key in source) {
    if (isObject(target[key]) && isObject(source[key])) {
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];  // 污染点
    }
  }
}

// 高危模式 2: 路径赋值
function setByPath(obj, path, value) {
  const keys = path.split('.');
  keys.forEach((key, i) => {
    if (i === keys.length - 1) {
      obj[key] = value;  // 污染点
    } else {
      obj = obj[key];
    }
  });
}
```

**grep 模式:**

```bash
# 搜索 merge/extend/assign 操作
grep -rn "\.merge(\|\.extend(\|\.assign(\|\.defaultsDeep(\|\.mergeWith(\|mergeObjects\|deepMerge\|deepCopy" --include="*.js" --include="*.ts"

# 搜索 __proto__ / constructor / prototype 处理
grep -rn '__proto__\|constructor\|prototype' --include="*.js" --include="*.ts" | grep -v "node_modules\|\.test\."

# 搜索 for...in 循环 + 赋值
grep -rn "for.*in.*)\s*{" -A5 --include="*.js" --include="*.ts" | grep "=\s*\["

# 搜索 lodash merge
grep -rn "_.merge\|_.extend\|_.assign\|_.defaults\|_.zipObjectDeep" --include="*.js" --include="*.ts"

# 搜索 EJS 模板引擎（常见 gadget）
grep -rn "ejs\|EJS" package.json --include="*.js"
```

**2025-2026 审计关注:**

- **CVE-2026-48714** (CVSS 9.1): i18next-http-middleware 原型污染 — 点号分隔变体 `__proto__.polluted` 绕过 `__proto__` 过滤
- **Bullseye (NDSS 2026)**: 290 个 NPM 包零日原型污染, 149 个 CVE 已分配, 25 个 Critical

**Semgrep 原型污染规则:**

```yaml
rules:
  - id: node-pp-assignment
    patterns:
      - pattern: |
          $OBJ[$KEY] = $VALUE
      - pattern-not: |
          $OBJ["..."] = $VALUE
    message: "可能原型污染: 用户控制的键赋值到对象"
    languages: [javascript, typescript]
    severity: WARNING

  - id: node-pp-merge
    patterns:
      - pattern-inside: |
          function $FUNC($A, $B) {
            ...
            for (var $KEY in $B) {
              ...
              $A[$KEY] = ...
            }
          }
    message: "递归合并函数可能存在原型污染"
    languages: [javascript, typescript]
    severity: WARNING

  - id: node-pp-lodash-merge
    patterns:
      - pattern: |
          _.merge($TARGET, $SOURCE)
    message: "Lodash merge 可能导致原型污染 (CVE-2019-10744, CVE-2020-8203)"
    languages: [javascript, typescript]
    severity: WARNING
```

**原型污染检测脚本:**

```javascript
// 审计时运行的运行时检测
function checkPrototypePollution() {
  const probes = ['polluted', 'outputFunctionName', 'variable', 'isAdmin'];
  const fresh = {};
  for (const prop of probes) {
    if (fresh[prop] !== undefined) {
      throw new Error(`原型已污染: 新对象具有 .${prop}`);
    }
  }
}

// 手动探测
// curl -X POST https://example.com/api/settings -H 'Content-Type: application/json' -d '{"__proto__":{"polluted":true}}'
// 然后检查: curl https://example.com/api/settings | grep polluted
```

### 4.3 命令注入审计

```bash
grep -rn "exec(\|execFile(\|spawn(\|fork(" --include="*.js" --include="*.ts" | grep -v "node_modules"
grep -rn "child_process\.exec\|child_process\.spawn\|child_process\.execFile\|child_process\.fork" --include="*.js" --include="*.ts"
grep -rn "eval(\|new Function(" --include="*.js" --include="*.ts" | grep -v "node_modules"
```

### 4.4 NoSQL 注入审计 (MongoDB)

```bash
grep -rn '\$where\|\$regex\|\$gt\|\$ne\|\$nin\|\$or' --include="*.js" --include="*.ts"
grep -rn "\.find(\s*\{\s*\$" --include="*.js" --include="*.ts"
grep -rn "\.find(\s*req\.\|\.find(\s*ctx\.\|\.find(\s*body\." --include="*.js" --include="*.ts"
```

### 4.5 路径遍历审计

```bash
grep -rn "sendFile(\|sendfile(\|res\.download\|res\.sendFile\|createReadStream" --include="*.js" --include="*.ts"
grep -rn "path\.join(\s*__dirname\s*,\s*req\|path\.join(\s*__dirname\s*,\s*params\|resolve(\s*__dirname\s*,\s*req" --include="*.js" --include="*.ts"
```

### 4.6 SSRF 审计

```bash
grep -rn "http\.get(\|http\.request(\|https\.get(\|https\.request(\|axios\.get(\|axios\.post(\|fetch(" --include="*.js" --include="*.ts"
grep -rn "request(\|requestAsync\|needle\|superagent" --include="*.js" --include="*.ts"
```

---

## 5. Go 代码审计

### 5.1 框架识别

```bash
grep -rn '"github.com/gin-gonic/gin"\|"github.com/labstack/echo"\|"github.com/gofiber/fiber"\|"gorilla/mux"' go.mod
```

### 5.2 SQL 注入审计

```bash
# 搜索字符串拼接的 SQL
grep -rn 'db\.Query.*fmt\.Sprintf\|db\.Query.*+ \|db\.QueryRow.*fmt\.Sprintf\|db\.Exec.*fmt\.Sprintf' --include="*.go"
grep -rn 'db\.Query\|db\.QueryRow\|db\.Exec\|db\.Prepare\|sqlx\.' --include="*.go"
grep -rn 'fmt\.Sprintf.*SELECT\|fmt\.Sprintf.*INSERT\|fmt\.Sprintf.*UPDATE\|fmt\.Sprintf.*DELETE' --include="*.go"

# GORM 特殊检查
grep -rn '\.Select(\|\.Order(\|\.Where(".*\+' --include="*.go"
grep -rn 'Raw(\|Exec(\|\.Scan(' --include="*.go"

# 用户输入来源
grep -rn 'c\.Query\|c\.Param\|c\.PostForm\|c\.Bind\|ctx\.Query\|ctx\.Param\|r\.FormValue' --include="*.go"
```

**Go Ghost Bits 漏洞 (2025):** Go `rune (32-bit) → byte (8-bit)` 截断, Unicode 字符绕过 WAF:

| 攻击字符 | ASCII | Ghost Bits 候选 (低 8 位匹配) |
|----------|-------|-------------------------------|
| `'` (单引号) | 0x27 | `ħ` (U+0127), `ȧ` (U+0227) |
| `;` (分号) | 0x3B | `Ļ` (U+013B), `ż` (U+017B) |
| `/` (斜杠) | 0x2F | `į` (U+012F), `ȏ` (U+022F) |

### 5.3 模板注入 (SSTI) 审计

```bash
grep -rn 'template\.New\|template\.Must\|template\.Parse\|template\.ParseFiles\|template\.ParseGlob' --include="*.go"
grep -rn 'template\.HTML\|template\.JS\|template\.URL\|template\.CSS' --include="*.go"
grep -rn 'c\.Writer\.WriteString\|ctx\.WriteString\|Write\s*\[\[\|Write\s*\{\{' --include="*.go"
```

**Go `html/template` 绕过场景:**

| 上下文 | 是否 JS 转义 | 攻击方式 |
|--------|-------------|----------|
| `<script>var x={{.Raw}};</script>` | ❌ | 非 JS 上下文 |
| `style="background:url({{.U}})"` | ❌ | CSS URL 协议注入 |
| `onclick="f('{{.Payload}}')"` | ❌ | 仅 HTML 实体, 非 JS 字符串 |

### 5.4 SSRF 审计

```bash
grep -rn 'http\.Get\|http\.Post\|http\.Do\|http\.Client\|http\.Transport' --include="*.go"
grep -rn 'url\.Parse\|net\.Dial\|net\.DialTimeout' --include="*.go"
```

### 5.5 命令注入审计

```bash
grep -rn 'os/exec\|exec\.Command\|exec\.CommandContext' --include="*.go"
grep -rn 'exec\.Command.*c\.Query\|exec\.Command.*r\.FormValue\|exec\.Command.*ctx\.Query' --include="*.go"
```

### CodeQL Go 查询 (SQL 注入)

```ql
/**
 * @id go/custom/sql-injection
 * @kind path-problem
 */
import go
import semmle.go.dataflow.FlowSources

class SqlInjectionConfig extends TaintTracking::Configuration {
  SqlInjectionConfig() { this = "SqlInjectionConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(Function fn |
      fn.hasQualifiedName("database/sql", "DB.Query") or
      fn.hasQualifiedName("database/sql", "DB.QueryRow") or
      fn.hasQualifiedName("database/sql", "DB.Exec") or
      fn.hasQualifiedName("github.com/jmoiron/sqlx", "DB.Queryx") or
      fn.hasQualifiedName("github.com/jmoiron/sqlx", "DB.QueryRowx") or
      fn.hasQualifiedName("github.com/jmoiron/sqlx", "DB.Execx")
    |
      sink.asExpr() = fn.getCall().getArgument(0)
    )
  }
}
```

---

## 6. .NET / C# 代码审计

### 6.1 ViewState 反序列化审计

**审计要点:**

ViewState 是 example.com Web Forms 的核心攻击面。攻击流程: 获取 MachineKey → 伪造 ViewState → RCE。

```bash
# 搜索 MachineKey 配置
grep -rn "machineKey\|validationKey\|decryptionKey" Web.config web.config appsettings.json

# 搜索 ViewState 相关
grep -rn "enableViewStateMac\|viewStateEncryptionMode\|ViewStateEncryptionMode" --include="*.config" --include="*.aspx" --include="*.cs"

# 搜索反序列化
grep -rn "BinaryFormatter\|LosFormatter\|SoapFormatter\|NetDataContractSerializer\|JavaScriptSerializer" --include="*.cs"

# 搜索 ObjectDataSource / TypeNameHandling
grep -rn "ObjectDataSource\|TypeNameHandling\|TypeName" --include="*.cs"
```

**2025-2026 重大 CVE:**

| CVE | 影响 | CVSS |
|-----|------|------|
| CVE-2025-53770/53771 | SharePoint "ToolShell" MachineKey 泄露 → RCE | 9.8 |
| CVE-2025-53690 | Sitecore 示例 MachineKey 硬编码 → RCE | 9.8 |
| CVE-2026-26333/26335 | Calero VeraSMART MachineKey 硬编码 → RCE | 9.8 |
| CVE-2026-5426 | KnowledgeDeliver 静态 MachineKey → RCE | 9.1 |

**审计检查清单:**

- [ ] `enableViewStateMac="true"` 是否启用
- [ ] `machineKey` 是否是唯一生成的非公开密钥
- [ ] `viewStateEncryptionMode` 是否设置为 `Always`
- [ ] Web.config 是否具有严格文件权限
- [ ] 是否使用 `HMACSHA256` 等强哈希算法（而非 SHA1）
- [ ] 是否存在 `.config.bak` 等残留备份文件
- [ ] MachineKey 是否明文存储在 Web.config 中

### 6.2 反序列化审计

```bash
# 搜索 BinaryFormatter
grep -rn "BinaryFormatter\|new BinaryFormatter\|new LosFormatter\|new SoapFormatter" --include="*.cs"

# 搜索 example.com TypeNameHandling
grep -rn "TypeNameHandling\|TypeNameAssemblyFormat" --include="*.cs" --include="*.config"

# 搜索 DataContractJsonSerializer / NetDataContractSerializer
grep -rn "NetDataContractSerializer\|DataContractSerializer\|DataContractJsonSerializer" --include="*.cs"

# 搜索危险反序列化方法
grep -rn "\.Deserialize\|\.ReadObject\|XmlSerializer" --include="*.cs"
```

### 6.3 SQL 注入审计

```bash
# 搜索字符串拼接
grep -rn 'SqlCommand.*\+ \|"SELECT.*\+ \|"INSERT.*\+ \|"UPDATE.*\+ \|"DELETE.*\+ ' --include="*.cs"
grep -rn "ExecuteQuery\|ExecuteCommand\|FromSql\|FromSqlRaw\|ExecuteSqlRaw" --include="*.cs"
grep -rn "SqlConnection\|SqlCommand\|SqlDataAdapter" --include="*.cs"
grep -rn "EntityFramework\|EF\.ExecuteSqlCommand\|context\.Database" --include="*.cs"
```

---

## 7. 静态分析工具链

### 7.1 工具对比总表 (2025-2026)

| 工具 | 类型 | 语言支持 | 核心优势 | 不足之处 |
|------|------|----------|----------|----------|
| **CodeQL** | 深度语义分析 | Java, Python, JS/TS, Go, C#, C/C++, Ruby, Swift | 自定查询, 数据流追踪, 社区规则丰富 | 学习曲线陡, 扫描慢 |
| **Semgrep** | 模式匹配 | 30+ 语言 | 规则易写, 10秒级扫描, CI 友好 | 非深度语义分析 |
| **SonarQube** | 代码质量+安全 | 35+ 语言 | UI 优秀, 量化技术债务 | 深度不足, 社区版无污点分析 |
| **Horusec** | 开源 SAST | 多语言 | 快速, 与 CodeQL 并列最佳检出率 | 社区较小 |
| **Fortify** | 企业级 SAST | 33+ 语言 | 深度分析, 误报率 <15%, 合规 | 贵, UI 难用, 扫描慢 |
| **Checkmarx** | 企业级 SAST | 35+ 语言 | CxQL 自定义规则, 代码流程图 | 对编译型语言支持弱 |
| **Bandit** | Python SAST | Python | 轻量, 集成容易 | 仅 Python |
| **gosec** | Go SAST | Go | Go 专精 | 仅 Go |
| **njsscan** | Node.js SAST | JS/TS | Node.js 专精 | 仅 Node.js |

### 7.2 CodeQL 查询编写实践

**标准查询模板:**

```ql
/**
 * @kind path-problem
 * @id <your-query-id>
 * @name <Query Name>
 * @description <Description>
 * @problem.severity warning
 */
import <language>
import semmle.code.<language>.dataflow.FlowSources
import semmle.code.<language>.dataflow.TaintTracking
import DataFlow::PathGraph

class YourConfig extends TaintTracking::Configuration {
  YourConfig() { this = "YourConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof RemoteFlowSource
  }

  override predicate isSink(DataFlow::Node sink) {
    // 定义危险函数的位置
  }

  // 可选: 减少误报
  override predicate isSanitizer(DataFlow::Node node) { ... }

  // 可选: 修复漏报
  override predicate isAdditionalTaintStep(DataFlow::Node n1, DataFlow::Node n2) { ... }
}

from YourConfig config, DataFlow::PathNode source, DataFlow::PathNode sink
where config.hasFlowPath(source, sink)
select sink.getNode(), source, sink, "Vulnerability from $@ to $@",
  source, source.toString(), sink, sink.toString()
```

**内置安全查询运行:**

```bash
# Java 安全扫描
codeql database analyze ./codeql-db \
  --format=sarif-latest \
  --output=results/java-security.sarif \
  codeql-repo/java/ql/src/codeql-suites/java-security-and-quality.qls

# 特定漏洞扫描
codeql database analyze ./codeql-db \
  --format=sarif-latest \
  --output=results/sqli.sarif \
  codeql-repo/java/ql/src/Security/CWE/CWE-089/SqlInjection.ql

# Python 安全扫描
codeql database analyze ./codeql-db-python \
  --format=sarif-latest \
  --output=results/python-security.sarif \
  codeql-repo/python/ql/src/codeql-suites/python-security-and-quality.qls

# JavaScript/TypeScript 安全扫描
codeql database analyze ./codeql-db-js \
  --format=sarif-latest \
  --output=results/js-security.sarif \
  codeql-repo/javascript/ql/src/codeql-suites/javascript-security-and-quality.qls

# Go 安全扫描
codeql database analyze ./codeql-db-go \
  --format=sarif-latest \
  --output=results/go-security.sarif \
  codeql-repo/go/ql/src/codeql-suites/go-security-and-quality.qls
```

### 7.3 Semgrep 规则编写

**规则结构:**

```yaml
rules:
  - id: rule-id
    severity: ERROR | WARNING | INFO
    languages: [java, python, javascript, ...]
    message: "描述信息"
    # 模式匹配方式
    patterns:
      - pattern: "特定代码模式"
      - pattern-inside: "..."
      - pattern-regex: "..."
    # 或简单模式
    pattern: "..."
    # 排除
    pattern-not: "..."
```

**多语言注入规则示例:**

```yaml
rules:
  - id: sql-injection-universal
    severity: ERROR
    message: "SQL 注入: 用户输入直接拼接 SQL 查询"
    languages:
      - java
      - python
      - javascript
      - go
    patterns:
      - pattern-either:
          - pattern-inside: |
              $SQL = "..."
              ...
              $DB.query($SQL + $INPUT)
          - pattern-inside: |
              $SQL = "..."
              ...
              $DB.execute($SQL + $INPUT)
          - pattern-inside: |
              $SQL = "..."
              ...
              $DB.Query($SQL + $INPUT)
      - metavariable-regex:
          metavariable: $INPUT
          regex: .*(request|req\.|params|body|input|arg|args|query|form|files|c\.Query|c\.Param).*
```

### 7.4 工具选型建议

| 团队类型 | 推荐组合 | 年费预估 |
|---------|---------|---------|
| 初创/小团队 | SonarQube 社区版 + Horusec + Bandit/gosec | 免费 |
| 中型团队 | Semgrep + SonarQube 商业版 + CodeQL | ~$5K-20K |
| 大型企业/合规 | Fortify/Checkmarx + Semgrep + CodeQL | ~$50K-200K+ |
| GitHub 生态 | CodeQL + SonarQube | 公开库免费 |
| DevSecOps 左移 | Snyk Code + Semgrep IDE | ~$10K-50K |

---

## 8. 代码审计工作流

### 8.1 三种审计方法论对比

| 维度 | 白盒 (White-Box) | 灰盒 (Grey-Box) | 黑盒 (Black-Box) |
|------|-----------------|-----------------|-----------------|
| 信息访问 | 完全源码+文档 | 部分代码 + 运行时 | 无源码, 仅外部交互 |
| 核心方法 | SAST + 人工审查 | DAST + 部分代码分析 | DAST + 渗透测试 |
| 发现能力 | 最深 (逻辑漏洞) | 平衡深度与效率 | 外部可见的高危漏洞 |
| 典型工具 | CodeQL, Semgrep | DongTai IAST, Burp | Burp, ZAP |
| 成本 | 高 | 中 | 低-中 |
| 一句话 | 治本 | 平衡 | 验真 |

### 8.2 标准化七步审计流程

```
┌─────────────────────────────────────────────────────┐
│ 1. 需求与范围确认                                    │
│    ├── 明确审计目标 (合规/漏洞/质量)                   │
│    └── 收集设计文档 + 第三方组件清单                   │
├─────────────────────────────────────────────────────┤
│ 2. 技术栈识别与入口枚举                              │
│    ├── pom.xml / package.json / composer.json / go.mod│
│    ├── 路由枚举 (Controller/路由文件)                 │
│    └── 建立 Source/Sink 候选点清单                    │
├─────────────────────────────────────────────────────┤
│ 3. 自动化工具扫描 (多层覆盖)                          │
│    ├── SAST: CodeQL / Semgrep / SonarQube            │
│    ├── SCA: OWASP Dependency-Check / pip-audit       │
│    └── DAST: Burp / ZAP (灰盒时)                     │
├─────────────────────────────────────────────────────┤
│ 4. 人工深度分析 ★★★ (不可跳过)                      │
│    ├── 数据流追踪: Source → Sink 证据链              │
│    ├── 业务逻辑审查: 权限绕过/支付篡改                 │
│    ├── 威胁建模 (STRIDE 模型)                        │
│    └── 置信度分级                                    │
├─────────────────────────────────────────────────────┤
│ 5. 漏洞验证与 PoC 生成                               │
│    ├── 构建 HTTP/本地 PoC 证明可利用性                 │
│    ├── 区分可利用性与理论风险                          │
│    └── 记录触发条件与影响边界                          │
├─────────────────────────────────────────────────────┤
│ 6. 报告输出与修复推进                                │
│    ├── 按严重程度排序                                 │
│    └── 每个漏洞: 类型/路径/行号/数据流/PoC/修复建议     │
├─────────────────────────────────────────────────────┤
│ 7. 修复跟踪与回归验证                                │
│    ├── 开发修复后回归测试                             │
│    └── 沉淀为团队检查清单 + 知识库                     │
└─────────────────────────────────────────────────────┘
```

### 8.3 Source → Sink 数据流追踪清单

**通用 Source 点:**

```
Java:  @RequestParam, @PathVariable, @RequestBody, HttpServletRequest.getParameter()
       c.Query(), c.Param(), c.PostForm() [Gin]
PHP:   $_GET, $_POST, $_REQUEST, $_COOKIE, $_SERVER['HTTP_*'], $_FILES
Python: request.args.get(), request.form.get(), request.json, request.files
        request.GET.get(), request.POST.get() [Django]
Node:  req.query, req.params, req.body, req.headers, req.cookies
Go:    c.Query(), c.Param(), c.PostForm(), r.FormValue()
```

**通用 Sink 点:**

```
SQL:   db.Query(), db.execute(), cursor.execute(), $db->query()
CMD:   Runtime.exec(), system(), subprocess.Popen(), child_process.exec()
FILE:  new File(), open(), FileOutputStream.write(), fs.writeFile()
RCE:   eval(), JSON.parseObject(), unserialize(), pickle.loads()
SSRF:  URL.openConnection(), file_get_contents(), requests.get(), fetch()
XXE:   DocumentBuilder.parse(), SimpleXMLElement(), SAXParser.parse()
```

### 8.4 优先级矩阵 (按利用价值)

| 优先级 | 漏洞类型 | 审计难度 | PoC 复杂度 | 影响 |
|--------|---------|---------|-----------|------|
| **P0** | 命令执行 / RCE | 中 | 低 | 服务器完全受控 |
| **P0** | 反序列化 RCE | 高 | 中 | 服务器完全受控 |
| **P0** | SQL 注入 (带文件写权限) | 低 | 低 | Getshell |
| **P1** | 未授权访问 | 中 | 低 | 数据泄露 |
| **P1** | 文件上传 | 低 | 低 | Getshell |
| **P1** | SSTI | 中 | 中 | RCE |
| **P1** | SSRF (结合云元数据) | 低 | 低 | 云凭据泄露 |
| **P2** | XXE | 低 | 中 | 文件读取/SSRF |
| **P2** | SQL 注入 (正常) | 低 | 低 | 数据泄露 |
| **P2** | 水平/垂直越权 | 中 | 中 | 数据泄露 |
| **P3** | XSS | 低 | 低 | 会话劫持 |
| **P3** | SSRF (仅内网探测) | 低 | 中 | 信息泄露 |

### 8.5 2025-2026 审计趋势与关注点

1. **AI 辅助审计成为标配**: LLM 提升 SAST 检测能力 (Tencent/PKU LMPL 2025 论文)
2. **微服务架构审计**: 服务间未授权访问 + 配置中心漏洞 + 注册欺骗
3. **云原生安全延伸**: Docker/K8s 容器化场景 (镜像层漏洞, etcd 未授权)
4. **供应链攻击审计**: `npm audit` / `composer audit` / `pip-audit` 每日必跑
5. **Ghost Bits (Go语言级新攻击面)**: `rune→byte` 截断绕过 WAF
6. **原型污染持续高发**: NPM 生态 290 个零日包 (NDSS 2026 Bullseye)
7. **.NET ViewState 成为焦点**: 2025-2026 连续出现 CVSS 9.8 CVE
8. **Fastjson 停止维护**: CVE-2025-70974 (CVSS 10.0) 标志性漏洞
9. **证据链驱动型审计**: 从"搜危险函数"升级为 Route→Auth→Trace→Sink→PoC 完整链路

---

## 附录: 速查命令总表

| 审计目标 | 语言 | 核心命令 |
|---------|------|---------|
| MyBatis `${}` | Java | `grep -rn '\$\{' --include="*.xml"` |
| Fastjson 反序列化 | Java | `grep -rn "JSON.parseObject\|@type" --include="*.java"` |
| Shiro 配置 | Java | `grep -rn "ShiroFilterFactoryBean\|anon" --include="*.java"` |
| Spring Actuator | Java | `grep -rn "management.endpoints" application*.yml` |
| PHP 反序列化 | PHP | `grep -rn "unserialize\|phar://" --include="*.php"` |
| PHP 命令执行 | PHP | `grep -rn "system(\|exec(\|shell_exec(" --include="*.php"` |
| Pickle 反序列化 | Python | `grep -rn "pickle\.loads\|torch\.load" --include="*.py"` |
| Flask SSTI | Python | `grep -rn "render_template_string" --include="*.py"` |
| 原型污染 | Node.js | `grep -rn "\.merge(\|__proto__" --include="*.js" --include="*.ts"` |
| Go SQL 注入 | Go | `grep -rn 'db\.Query.*fmt\.Sprintf' --include="*.go"` |
| .NET MachineKey | C# | `grep -rn "machineKey\|validationKey" Web.config` |
| .NET BinaryFormatter | C# | `grep -rn "BinaryFormatter\|LosFormatter" --include="*.cs"` |

---

> **核心理念**: 代码审计 = 自动化工具初筛 × 70% + 人工深度分析 × 30%。工具能发现已知模式, 但真正的 0-day 和业务逻辑漏洞仍然需要人类分析师。2025-2026 年的趋势是 "AI + SAST + 人工" 三位一体。

> **Source**: 以上内容综合自 2025-2026 年公开安全研究、工具文档及社区实践, 包括 GitHub 安全审计仓库、OWASP 官方指南、各语言安全工具文档及学术论文 (NDSS 2026, POPL 2026, SPLASH 2025 LMPL)。
