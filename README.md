<div align="center">

# 月落 · YUELuo v0.4.0 增强版

**ARTEX 0.3.23 增强版 — AI 自主渗透测试平台**

仅供授权测试与学习研究

</div>

---

## v0.4.0 新增工具（5 个纯 Go）

| 工具 | 实战场景 |
|------|----------|
| browser | 无头浏览器 CDP：JS 渲染/登录表单/验证码/截图/Cookie |
| subdomain_enum | crt.sh 被动子域聚合 + DNS 存活验证 |
| aliyun_ak_check | 阿里云 AK/SK 验证 + ECS/OSS 枚举 |
| apk_static | jadx 反编译 APK/IPA/DEX + 密钥/接口提取 |
| kev_epss_monitor | CISA KEV + FIRST EPSS + NVD 近 30 天三源台账 |

## 新增引擎能力

| 能力 | 说明 |
|------|------|
| 按 host 限速池 | 进程内全局每 host 300ms（代码级） |
| 联网搜洞强制触发 | 框架信号→搜最新披露+总量+PoC；EOL≠无新洞 |
| Easy-first 铁律 | easy 优先于 hard，同族已破→批量收割 |
| 指挥官状态文件 | 每 40 调用写 state.md；压缩后首读恢复 |
| Stop 收工门禁 | 三问自检（五视角/3姿势/未测角度） |
| 验证码视觉 | 截图→视觉模型读图——秒级破解 GIF 时效 |

## 安全修复（7 路逐行审计 11 项）

customtool 权限确认 / traffic 路径逃逸 / checkKey 自比较 / 体上限 / busy 互斥 / 数组转义 / NUL 清洗 / 改密 JWT 轮换 / 密钥外送 / CSV 公式 / 库名校验

## 安装

```bash
unzip YUELuo-0.4.0-linux-amd64.zip -d yueluo && cd yueluo
sudo bash setup.sh
```

## LLM

设置→LLM 填入 OpenAI 协议 base_url/api_key/model（GLM/DeepSeek/自建网关均可）

## 技能系统

44 参考文档 + 18 脚本（yueluo-boost）+ 55 篇知识库（src-value-hunting）+ 15 域专项

## 许可

AGPL-3.0 — 沿用上游 [ARTEX](https://github.com/RuoJi6/ARTEX)。仅供授权测试。