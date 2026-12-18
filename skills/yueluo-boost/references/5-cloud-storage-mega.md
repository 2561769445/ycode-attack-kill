# 云存储/对象存储全景攻击（20+ 云与自建）

## 0. 端点模式总表（凡 URL/页面/CNAME 出现即套用）
| 存储 | 端点模式 | 列举 API |
|---|---|---|
| 阿里 OSS | `<bucket>.oss-<region>[-internal].aliyuncs.com` | `GET /?list-type=2`（XML ListBucketResult） |
| 腾讯 COS | `<bucket>-<appid>.cos.<region>.myqcloud.com` | `GET /`（XML） |
| 华为 OBS | `<bucket>.obs.<region>.myhuaweicloud.com` / `obs.<region>.myhichina.com` | `GET /?list-type=2` |
| AWS S3 | `<bucket>.s3.<region>.amazonaws.com` / `<bucket>.s3.amazonaws.com` / `s3.<region>.amazonaws.com/<bucket>` | `GET /?list-type=2` |
| GCS | `<bucket>.storage.googleapis.com` | `GET /storage/v1/b/<bucket>/o`（JSON）或 `GET /`（XML 兼容） |
| Azure Blob | `<account>.blob.core.windows.net/<container>` | `GET /<container>?restype=container&comp=list` |
| CF R2 | `<account>.r2.cloudflarestorage.com/<bucket>` | S3 兼容 |
| Backblaze B2 | `fNNN.backblazeb2.com/file/<bucket>/<key>` | 需 b2_list_file_names 授权（公开桶直接 GET 文件） |
| 七牛 | `<bucket>.<domain>`（自定义域名多） | 公开空间直接 GET `<空间域名>/<key>`；列举需管理端 |
| 又拍云 | `<bucket>.test.upcdn.net` / 自定义域 | 公开空间直接 GET |
| 百度 BOS | `<bucket>.<region>.bos.baidubce.com` | S3 兼容 |
| 京东云 OSS | `<bucket>.<region>.obs.jdcloud-oss.com` | S3 兼容 |
| UCloud | `<bucket>.<region>.ufileos.com` | `GET /?list-type=2` |
| DigitalOcean Spaces | `<bucket>.<region>.digitaloceanspaces.com` | S3 兼容 |
| Wasabi | `<bucket>.s3.<region>.wasabisys.com` | S3 兼容 |
| Linode/Vultr Object | `<bucket>.<region>.linodeobjects.com` / `<bucket>.<region>.vultrobject.com` | S3 兼容 |
| Oracle OCI | `<bucket>.objectstorage.<region>.oraclecloud.com` | `GET /n/<ns>/b/<bucket>/o`（JSON） |
| MinIO/自建 S3 | `minio.<domain>` / `<domain>/minio/` | `GET /minio/health/live`（存活）+ S3 API |
| 网易数帆 | `<bucket>.<region>.obs.netease.cloud`? 按实际 | S3 兼容 |

区域变体：同一桶名尝试多个 region 后缀（cn-east-1/2/3、cn-north、us-east-1/2、eu-west、ap-southeast…），桶可能存在但区域猜错 → 404 ≠ 不存在。

## 1. 匿名枚举变体（逐一试）
```bash
B=https://<bucket>.<host>
curl -s "$B/?list-type=2&max-keys=50"                       # S3 列举 v2
curl -s "$B/"                                                # 老版 XML 列举
curl -s "$B/?list-type=2&prefix=backup/"                     # prefix 子目录枚举
curl -s "$B/?list-type=2&delimiter=/&max-keys=100"           # 仿目录浏览
curl -s "$B/?versions&max-keys=20"                           # 历史版本（可能有已删敏感文件）
curl -s "$B/?uploads"                                        # 未完成的分片上传
curl -s "$B/?location"                                       # 桶所在区域
# Azure 变体
curl -s "$A/<container>?restype=container&comp=list"
curl -s "$A/<container>?restype=container&comp=list&prefix=backup/"
# GCS 变体
curl -s "$B/storage/v1/b/<bucket>/o?maxResults=50"
```

## 2. 写入/删除验证（marker 命名：任务ID+随机串）
```bash
curl -s -X PUT --data-binary "pentest-marker" "$B/.probe-<marker>.txt" -w "%{http_code}\n"   # S3 风格 PUT
curl -s -X PUT "$B/<key>" --data-binary "x" -w "%{http_code}\n"
# POST 表单上传（桶策略放行 post 时）
curl -s -X POST "$B/" -F "key=<marker>.txt" -F "file=@<marker>.txt" -w "%{http_code}\n"
# 批量删除（某些策略放行 ?delete）
curl -s -X POST "$B/?delete" --data-binary '<Delete><Object><Key><marker>.txt</Key></Object></Delete>'
# 复读 + 删除 + 复核（404=清场）
```
判定：读+写+删闭环 = critical；仅读 = high（数据泄露）；仅写 = high（篡改面）。

## 3. 策略/ACL 深化
```bash
curl -s "$B/?acl"          # ACL
curl -s "$B/?policy"       # S3 桶策略（JSON）
curl -s "$B/?policyStatus"
curl -s "$B/?tagging"
curl -s "$B/?cors"
curl -s "$B/?encryption"
# GCS IAM
curl -s "https://storage.googleapis.com/storage/v1/b/<bucket>/iam"
# Azure SAS 泄露：页面/JS/日志里出现 sig=...&sv=... → 直接可用（SAS 滥用）
```

## 4. 桶名爆破与子域接管
- 爆破源：公司名/产品名/子域前缀/项目代号 + 组合（prod/test/backup/db/log/static/app/web/img）
- 区域穷举：同桶名扫所有 region 端点，`NoSuchBucket` vs `AccessDenied`（AccessDenied=桶存在但拒绝匿名 → 有东西）
- **接管判定**：子域 CNAME 指向云桶端点 + HTTP 返回 `NoSuchBucket` → 注册同名桶即接管该子域（可挂内容/钓鱼）→ 报 finding
- Azure 静态站：`<container>.$web` + `NoSuchBucket` 同理

## 5. 内容甄别（列出的 keys 里 grep 高价值）
```
backup|dump|bak|sql|sql.gz|tar.gz|zip|conf|cfg|env|ini|key|pem|pfx|token|secret|password|db|mongo|log|id_rsa|wallet|htm|xlsx
```
- 命中 → 只读下载最小样本证明影响（脱敏记录），不批量拖库
- 桶内 AK/SK/STSToken → 验证有效性 → 关联云接管面（只读证明）

## 6. MinIO / 自建 S3
```
GET /minio/health/live        # 存活
GET /minio/health/cluster     # 集群
console: /login → 默认 minioadmin/minioadmin 试一次
API: GET /minio/admin/v3/list-users（需认证，试默认凭据）
```

## 7. 红线
- 全程 marker 命名、结束清场复核 404
- 不下载/不外传桶内真实用户数据（只证可达性+最小脱敏样本）
- 不对桶做 DoS/灌满（写单个小 marker 即止）
- 每一步写回 fact/finding：列举/写/读/删状态码 + marker 名 + 关键回显
