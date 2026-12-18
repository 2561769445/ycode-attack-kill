# 参考二十四：SQL 注入现代化打法（ORM 时代实战成功线与死路全集）

> 来源：实战踩坑汇总 2026-12-18。ORM/参数化时代注入面已变，本参考是实战验证过的现代成功线与止损判据。

## 1. 现代注入面在哪（重点方向迁移）

拼接注入面在 ORM 时代基本消失，重点改为：
1. **`${}` 拼接残留**（MyBatis `$` 与 `#` 混用是常态疏漏）——实战命中：statIndicator(tableName)、dkSjwjjh/find、brbm。
2. **元数据/通用数据接口**：orderBy、sqlWhere、excuteSql、dymicSql 类接口（dymicSql 通用数据接口未授权任意模型查询 = 实战高危）。
3. **存储过程 / ASM / 报表引擎**。
4. jPaaS 集约化平台通用面：/trans/list/、/file/selectAll/、/atta/ 附件直读（同族接口面批量打）。

## 2. 绕过实战成功集（按 WAF 特性选）

- **玄武盾 = 字节流匹配 → 改编码**：UTF-16LE+BOM 绕过带内回显（严重级实锤）。
- **服务端 XSS 过滤转义 `>` → 比较符改 BETWEEN**：`>` 被转义时布尔盲注比较全废，substr/like/in/char_length 等值比较 + BETWEEN 二分可用。
- MySQL 8 可用信道：substr/like/in/char_length 等值比较；减号算术可用；if() 可能被改写（真假翻转要校准）、case when 可能被拦。
- UTL_TCP 单行 >60 字节间歇 RST → **分块 WRITE_LINE（多行 JSON 空白分隔）稳定绕过**。
- MSSQL 栈叠 → xp_cmdshell RCE：**RAISERROR 单包回显**是关键技巧，前提 sa/sysadmin。
- 杂项坑：schema 名含连字符必须反引号；`user` 是保留字；中文用 HEX() 提取；information_schema.global_variables 在 MySQL 8.x 已移除（改 performance_schema）。

## 3. 死路判据（见到即止损，记 failedPaths 带 reason）

1. **三项判死法**：单引号无报错 + 布尔无差分 + sleep 无延迟 → 参数化/安全，判定死不再回头。
2. **已修 CVE 先验证再打**：若依 orderBy 列名白名单（CVE-2022-30048 修复态实测 sleep/updatexml 全 500 无延迟）、sqlWhere field 清洗（CVE-2022-4375）、mcms search 无反射。**补丁验证打实了才计入 failedPaths**。
3. **MySQL 文件原语全灭三件套**：FILE 权限缺失（load_file=NULL）+ into/outfile/dumpfile 关键词过滤（过滤层先归一化）+ secure_file_priv 限制（plugin_dir 不可写）→ UDF 不存在。
4. general_log 投毒：SET/@/@@/`=`/GLOBAL 全封死，无语法变体可达。
5. 盲注函数黑名单：MID/ASCII/VERSION/DATABASE 被拉黑时，LENGTH(column) 能过 WAF 但真实列名还原不出 → 止损。
6. WAF 归一化先于匹配：se/**/lect 注释分离、%0a 框架拆行全灭；%0b/%0c MySQL 拒收；chunked 跨块拆关键词后端有重组检测。
7. 堆叠注入不可判时（返回无法区分堆叠生效或截断）→ 止损。
8. PREPARE/EXECUTE 在黑名单且连接池不粘 @var → 变量注入死。

## 4. 注入升级链的失败边界（先判可达再动手）

- OUTFILE/UDF：需文件写原语 + plugin_dir 可写，云环境基本不存在。
- 升 RCE 前先确认：DBA_OBJECTS 有无 Java 包（DM8 CREATE JAVA SOURCE 需支持）、ENABLE_EXTERNAL_CALL 是否开启（需重启 = 破坏性，不做）、JFUN/外部函数端口是否监听。
- **降级产出意识**：RCE 打不通时，任意文件读/写本身可落地（读 /etc/passwd、/proc/net/tcp*、mountinfo；写 /tmp 回读）——定性为文件读写原语而非 RCE，照常产出。
