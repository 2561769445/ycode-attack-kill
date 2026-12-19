---
name: internet-asset-collection-skill
description: 互联网资产全量收集Skill v3.0—四引擎十维度穷举搜索+逐条验证+审计补漏+资产清洗。按地市分列输出。支持Excel多Sheet解析。实战2069个[某地]交通资产。
metadata: 
  node_type: memory
  type: skill
  version: v3.0
  created: 2026-07-26
  updated: 2026-07-27
  engines: "Fofa(主), Hunter(鹰图/IP反查), Quake(360), Bing(辅助发现)"
  dimensions: 10
  originSessionId: 1d738a5b-b38a-4478-a7f0-8a66cd740b0a
---

# 互联网资产全量收集 Skill v3.0

## 概述
从资产清单（Excel多Sheet）出发，利用Fofa+Hunter+Quake+Bing四引擎十维度搜索，发现目标行业全部互联网暴露资产。按地市分组输出TXT+JSON，自动清洗非业主资产。

## 前置条件
- Fofa API: email + key（主力，中文搜索最优）
- Hunter API: key（IP反查专用）
- Quake API: key（补充搜索）
- 配置文件: `C:\Users\Administrator\Desktop\扫描器\api-keys.yaml`

## ★ 十维度搜索矩阵（v3.0实战验证）

### 维度1: domain精确搜索（基础覆盖）
```
Fofa: domain="example.com"
Fofa: domain="example.com"
```
表格每个域名单独搜，通配符不可替代。

### 维度2: title+城市名+行业关键词（★★★ 最核心！）
```
Fofa: title="某市" && title="交通"
Fofa: title="某计划单列市" && title="公交"
Fofa: title="某市" && title="港航"
```
**★ Fofa的city字段不可靠（返回0条），必须用title中含城市名代替！**
适用所有地市+区县+所有行业关键词组合。

### 维度3: 公交/[某地]/港航专项（非gov域名）
```
Fofa: title="[某地]集团" && country="CN"
Fofa: title="公共交通集团" && country="CN"
Fofa: title="港航集团" && country="CN"
```
公交公司（example.com/example.com/example.com）和[某地]集团（example.com/example.com/example.com）是独立域名，不在.gov.cn范围内。

### 维度4: Bing/搜索引擎辅助发现
```
site:example.com
"example.com" 某市公交
"example.com" 某地市公交
```
搜索引擎能发现测绘引擎没收录的域名。

### 维度5: body正文搜索
```
Fofa: body="交通运输局" && body="某市" && country="CN"
```
发现非标准标题的交通系统。

### 维度6: IP反查
```
Hunter: ip="<IP>" （中文需GBK编码后Base64）
Quake: ip:"<IP>"
Fofa: ip="<IP>"
```

### 维度7: 逐条资产验证（防漏核心）
表格中每个域名→`domain="xxx"`搜索
表格中每个IP→`ip="xxx"`搜索
表格中每个公司名→`title="xxx"`搜索
**98个域名=98次搜索，不能省！**

### 维度8: 非标端口专项
```
Fofa: port="8200" && title="交通"
Fofa: port="8002" && title="公交"
```
交通系统常用端口: 8000-9000系列、8080、8443、10000

### 维度9: 区县级搜索
```
Fofa: title="某区" && title="交通"
Fofa: title="某县级市" && title="公交"
```
每个地市下辖区县名+行业关键词。

### 维度10: 行业全领域关键词矩阵
```
公交: 公交/公交车/公交线路/城乡公交/定制公交/微公交/社区巴士
客运: 客运/长途/班线/班车/汽车站/客运站/客运中心
出租: 出租/的士/网约车/约租车/巡游车
港航: 港航/港口/码头/船舶/轮渡/渡轮/海运/航运/航道/海事
[某地]: [已脱]/交通投资/交通建设/交通发展/交通控股
高速: 高速公路/ETC/收费站/服务区
地铁: 地铁/轨道交通/轻轨/城际铁路
机场: 机场/空港/航空/民航
驾培: 驾校/驾培/驾驶员/学车
养护: 公路养护/道路养护/路长制
执法: 交通执法/路政/运政/稽查
智慧: 智慧交通/数字交通/数智交通/TOCC/交通大脑
规划设计: 交通规划/交通设计/交通勘察
```

## ★ 资产清洗规则（v3.0新增）

### 必须保留（交通业主）
- 交通局/交通运输局/交通运输厅
- [某地]/公交公司/公共交通/城乡公交
- [某地]集团/交通投资/交通建设/交通发展
- 港航/港口/码头/船舶/轮渡/海运/航运
- 高速公路/ETC/高速集团
- 地铁/轨道交通
- 机场集团/空港
- 客运站/客运中心/长途客运
- 出租车/网约车
- 公路管理/道路运输/交通执法
- .gov.cn域名（必定是政府）
- 公交/[某地]独立域名（hzbus/sxbus/jhbus/nbjttz等）

### 必须删除（非交通业主）
- 防撞护栏/交通标志/信号灯/LED厂家
- 交通事故律师/法律咨询
- 家博会/婚庆/展会
- 违章查询网站
- 驾校一点通/驾校排名（民营）
- 殡葬车/灵车/起重吊装
- 物流公司/货运公司（除交通局下属）
- 停车/泊车（商业停车场）
- 广告/招聘/保险
- 医院/酒店/装修/建材

## ★ 三引擎API（实战验证）

### Fofa（主力）
```python
url = "https://example.com/api/v1/search/all"
fields = "host,ip,port,title,icp"
# ★ city字段中文不可靠！用title含城市名代替 ★
# 语法: domain="" title="" body="" ip="" port=""
# 逻辑: && || !=
# 限速: 0.15-0.3秒间隔
```

### Hunter（IP反查）
```python
url = "https://example.com/openApi/search"
# ★中文必须GBK编码→Base64★ page_size最大10
# 语法: ip="" domain="" web.title=""
# icp.name搜索不稳定（常返回0）
```

### Quake（补充）
```python
url = "https://example.com/api/v3/search/quake_service"
headers = {"X-QuakeToken": KEY}
# 语法: domain:"" ip:"" title:"" city:""
```

## ★ 实战教训（v1.0→v3.0累积）

1. **Excel多Sheet必全读** — 某计划单列市3Sheet/某市2Sheet/某市2Sheet，漏Sheet=漏城市
2. **Fofa city字段不可靠** — `city="某市"`返回0条，用`title="某市"`代替
3. **Hunter中文需GBK编码** — `base64(query.encode('gbk'))`，否则400错误
4. **逐条搜索不可替代** — 98域名=98次搜索，通配符不够
5. **公交/[某地]域名独立于gov** — hzbus/sxbus/jhbus需专项搜索
6. **IP:端口系统需title搜索** — 域名搜索覆盖不到`<IP>:8002`这种
7. **审计补漏是最后防线** — 对比表格清单vs查询记录→补搜
8. **资产必须清洗** — 防撞护栏厂家/律师/婚庆/违章查询必须删除
9. **收集完再反查** — 发现的URL/IP用Fofa+Quake再搜一轮
10. **行业关键词矩阵要全** — 公交/客运/出租/港航/船舶/[某地]/高速/地铁/机场/驾培/养护/执法/智慧/规划

## ★ 全量收集流程（v3.0）

### Phase 0: 资产清单全量解析
```python
import openpyxl
wb = openpyxl.load_workbook(path, data_only=True)
for sname in wb.sheetnames:  # ★所有Sheet!
    ws = wb[sname]
    # 提取: 域名+IP+公司名（排除供应商）
```

### Phase 1: domain+title城市关键词搜索
对每个地市×每个行业关键词，`title="某市" && title="交通"` 组合

### Phase 2: 公交/[某地]/港航专项
对非gov域名的[已脱]、[某地]集团、港航集团单独搜索

### Phase 3: 逐条表格资产验证
每个域名→domain搜索；每个IP→ip搜索；每个公司→title搜索

### Phase 4: body/ICP/非标端口/区县补充
多维度补充搜索，确保不遗漏

### Phase 5: Bing辅助发现
Bing搜索补充新域名

### Phase 6: 审计补漏
对比表格清单 vs 查询记录→补搜遗漏

### Phase 7: 资产清洗
删除非交通业主资产（厂家/律师/婚庆等）

### Phase 8: 收集结果反查
发现的URL/IP用Fofa+Quake再搜一轮扩大成果

## 实战案例: [某地]交通行业
- 16文件22Sheet → 352公司/98域名/34IP
- 十维度搜索 → 2069个资产
- 12地区: 省级+11地市全覆盖
- 行业覆盖: 公交/[某地]/港航/客运/出租/地铁/高速/机场/驾培/养护/执法

## 与自主攻击大脑联动
触发词: "资产收集"、"测绘"、"全量"、"互联网暴露面"、"fofa搜"、"举一反三"
关联: [[autonomous-attack-orchestrator]] [[osint-recon-master]] [[pentest-methodology-2025-2026-matrix-v1]]
