# 多引擎测绘语法模板（FOFA / Hunter / Quake / ZoomEye）

> 用途：资产面铺开、同源站群批量定位、特定组件批量找点。**仅限授权范围内的资产**（先有授权清单再查询收敛，查询语法本身不违法但结果用途必须合法）。

## FOFA
```txt
# 站群/组件批量
body="api-gateway/jpaas" && domain="pref-gov.example.com"
app="泛微-EOA" && region=cn
app="致远OA" && after="2025-01-01"
header="rememberMe=deleteMe" || cookie="rememberMe=deleteMe"
# 证书找同家族
cert.subject="CN=*.pref-gov.example.com"
# icon hash（特定前端）
icon_hash="116323821"
# 标题/关键字
title="金刚政务云" || title="政务云"
# 端口/协议
protocol="redis" && country="CN" && region="zhejiang"
# 组合：限流后收紧
host=".pref-gov.example.com" && status_code="200"
```

## Hunter（鹰图）
```txt
web.title="政务云"
web.body="jpaas"
domain.suffix="pref-gov.example.com"
ip.port="6379" && protocol="redis"
web.header="X-Forwarded-Host"          # 头回显特征
cert.subject.cn="*.gov.cn"
```

## Quake 360
```txt
response:"问卷访问域名不匹配"            # 命中同缺陷家族
response:"api-gateway/jpaas"
service:"redis" && location:"[某地]"
cert:"pref-gov.example.com"
```

## ZoomEye
```txt
site:".pref-gov.example.com"
app:"Spring Boot" ver:"2.x" + country:"CN" + city:"某地市"
```

## 资产收集组合拳（任务开局）
```txt
# 一域名铺全面
domain="pref-gov.example.com"          → 全子域/IP/端口清单
icp 备案查询（beian 模板）       → 单位名下所有域名
cert 透明度（crt.sh）           → 隐藏子域
waybackurls/gau                 → 历史 URL 与参数
# 每个子域再过一遍指纹与行为双轨（见 pentest-methodology）
```

## 红线
- 测绘查询本身合法，但**对查询出的资产执行测试必须确认在授权清单内**
- 授权外的命中只记录不触碰（交规划者判定是否在任务范围）
