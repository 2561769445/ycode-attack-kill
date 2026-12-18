# 国内云生态公网暴露面速查（一命令一判定）

> 对象存储之外，国内上云单位最常见的公网误暴露服务。发现即按"未授权检测命令"验证，命中即报。

## 数据与中间件
| 服务 | 端口 | 一条检测 | 判定 |
|---|---|---|---|
| Redis | 6379 | `redis-cli -h IP -p 6379 info server`（无密码直连） | 未授权=high；`config set dir` 可写=critical |
| MongoDB | 27017 | `mongosh --host IP --quiet --eval 'db.runCommand({listDatabases:1})'` | 列出库=high |
| Elasticsearch | 9200 | `curl IP:9200/_cat/indices` | 列出索引=high；含个人信息=critical |
| Memcached | 11211 | `stats` 返回 stats=未授权 | medium+ |
| PostgreSQL | 5432 | 弱口令 postgres/postgres 等默认组合 | medium |
| MySQL | 3306 | 弱口令 root 常见组合（注意：很多面板已绑本地） | medium |
| RabbitMQ 管理 | 15672 | guest/guest | medium-high |
| Kafka | 9092 | 无认证 topic 枚举（kcat） | 视数据 |

## 开发运维平台
| 服务 | 端口 | 检测/已知问题 |
|---|---|---|
| Nacos | 8848 | `//` 后缀绕过鉴权（/nacos/v1/auth/users?pageNo=1 前加 /）、默认 nacos/nacos、身份绕过 header（serverIdentity=value） |
| XXL-JOB | 9999/8080 | 默认 accessToken=0 执行器接管→RCE |
| Spring Boot Actuator | 8080 等堆叠 | /actuator/env /heapdump /gateway/routes（heapdump→凭据） |
| Jenkins | 8080 | /script 未授权=RCE；弱口令→Groovy 控制台 |
| GitLab | 80/443 | CVE 历史（exiftool RCE 等）；注册开放→内部项目枚举 |
| Harbor | 443 | 默认 admin/Harbor12345；API v2 项目枚举 |
| Grafana | 3000 | 匿名启用=面板全见；插件目录穿越 CVE 读文件 |
| Kibana | 5601 | 匿名=索引全见；控制台 JS 沙箱逃逸历史 CVE |
| Zabbix | 10051/80 | 弱口令 Admin/zabbix→Agent 代RCE |
| Alist | 5244 | 弱口令→挂载的全网盘文件 |
| 宝塔 | 8888 | 入口路径泄露（/safe.txt 类）+弱口令 |
| JumpServer | 80/443 | CVE-2023-42820 假接管；未授权接口枚举资产 |
| 齐 治堡垒机 | — | 历史认证绕过 CVE |
| Kubelet | 10250/10255 | /pods 匿名读→容器凭据；/exec→容器 RCE |
| etcd | 2379 | 匿名读 keyspace（含 ServiceAccount token） |
| Docker API | 2375 | `curl IP:2375/version` 未授权→挂宿主 root RCE |
| MinIO 控制台 | 9001 | 默认 minioadmin/minioadmin |

## 国内厂商设备/网关（认准即有 N-day）
| 设备 | 特征 | 已知面 |
|---|---|---|
| 深信服 SSL VPN | /por/login_psw.csp、CSCLIENT 版本串 | M7.x 版本线 N-day、12+ .csp 端点 |
| 深信服 AC | /adpoc/ 等 | 历史注入/RCE |
| 泛微 e-cology | /weaver/、e-cology 指纹 | 未授权 SQL 注入（CVE-2025-71434 形状）/log 泄露/DBconfigReader |
| 致远 OA | /seeyon/ | ajaxAction 未授权、session 泄露、A8 httponly |
| 用友 NC/GRP | /servlet/、GRP-U8 | 历史反序列化/SQL |
| 蓝凌 OA | /km/ | config 泄露、任意文件读取历史 |
| 金蝶云星空 | /k3cloud/ | 反序列化历史 |
| jPaas 政务站群 | /api-gateway/jpaas-* | XFH 域名绑定绕过（已实证）+ build/unit 形状缺陷 |
| 大华/海康 | /doc/page/、webComponents | 弱口令/未授权/历史 RCE |
| 网神/奇安信 VPN | /por/ | 版本画像→N-day |
| 华为 USG/霍尼 | — | 按版本画像 |

## 云函数/Serverless/API 网关
- 阿里 FC /api/run 调试端点、腾讯 SCF 默认输出、API 网关错误页带后端栈
- 函数日志/事件里找 AK/SK 注入
- 网关错误回显上游（X-Forwarded-* 同样适用）

## 写回规约
- 每命中一项：finding（未授权访问/信息泄露/默认凭据…按实际类）
- 只读证明即可；写操作仅在验证"可写"时用 marker 且立即清除
