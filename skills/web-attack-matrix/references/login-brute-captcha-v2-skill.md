---
skill: captcha-bypass
name: login-brute-captcha-v2-skill
description: 验证码识别 v2.2 — curl下载验证码→ddddocr本地优先→图鉴OCR备选→Chrome填表。★Vue/React必须用MCP fill不能用evaluate_script .value=★。6大验证码场景全覆盖。
metadata: 
  node_type: memory
  type: reference
  originSessionId: ab983f60-a376-4e77-a71c-9bae936c7051
---

# login-brute-captcha v2.2 — 验证码识别+爆破

## 核心突破
v1.0: Chrome提取→保存→OCR→回填 = 验证码过期 ❌
v2.0: curl下载→图鉴ttshitu OCR秒出→Chrome填表 = 成功 ✅
v2.1: ddddocr本地优先→图鉴备选 = 离线可用+双保险 ✅
v2.2: ⚠ **Vue/React填表必须用MCP fill！** evaluate_script的`.value=`赋值不会触发框架响应式更新，表单数据传不到后端！

**关键发现**:
- 验证码API不绑定浏览器session。curl和Chrome拿到的是同一个验证码。
- v2.1关键改进: 验证码URL中的timestamp参数必须与页面`<img src>`完全一致
- **v2.2关键改进: Vue/React的v-model/controlled component不认`.value=`赋值**，必须用Chrome MCP `fill`工具模拟真实键盘输入。

## OCR双通道 (ddddocr优先 → 图鉴备选)

### 通道1: ddddocr 本地识别 (优先)
- 安装: `pip install ddddocr` (onnxruntime<=1.17.1, numpy<2)
- 使用: `ddddocr.DdddOcr(show_ad=False).classification(image_bytes)`
- 优势: 离线可用、速度快、免网络
- 劣势: 复杂扭曲验证码准确率约50-70%

### 通道2: 图鉴 ttshitu API (备选)
- API: `http://example.com/predict`
- 账号: `juzhang / Wzy5201314`
- typeid=3 (数英混合，默认覆盖绝大多数场景)
- 超时60秒，人工不足自动重试3次

## 正确验证码管道 ⚠ 关键 — v2.2

### 管道A：传统表单（jQuery/PHP/纯HTML）— curl+ddddocr即可
```
curl下载验证码 → ddddocr(7ms) → fill填表 → click提交 ✅
```

### 管道B：Vue/React SPA — **必须用MCP fill！**
```
❌ evaluate_script: input.value = 'xxx'  → Vue的v-model不触发！React setState不更新！
✅ 正确流程:
  Step 1: evaluate_script → 提取验证码img完整src(含ts参数)
  Step 2: curl以相同URL下载 → ddddocr(7ms) → 拿到OCR结果
  Step 3: MCP fill(uid, value) → 填入验证码（触发Vue/React响应式更新+input事件链）
  Step 4: MCP click(uid) → 点击登录按钮
```

### 为什么evaluate_script .value=赋值失败？
Vue的v-model监听的是`input`事件，不是`change`事件。直接设置`.value`不会触发`input`事件。
React的controlled component依赖setState，直接改DOM无效。
**MCP fill模拟真实键盘逐字输入，触发完整的input事件链，框架才能正确响应。**

## 完整流程
```
Step 0: Chrome evaluate_script → 获取页面当前验证码img的完整src URL (含ts参数!)
Step 1: curl以完全相同URL下载验证码 → /path/captcha.png
Step 2: ddddocr优先识别 → 成功→用结果; 图鉴备选→识别
Step 3: ★ 判断框架类型 ★
        传统HTML/jQuery → evaluate_script .value= 填表即可
        Vue/React/Angular → 必须 MCP fill(uid, value) 模拟真实输入!
Step 4: Chrome click登录
Step 5: 判断URL变化/错误提示 → 成功/失败
        失败→回到Step0重新获取页面URL (验证码已刷新)
```

## 字典体系

```
用户名: dict/usernames_top.txt (40条: admin/root/sa/guest/manager...)
密码:   python wujing_passgen.py <domain> → ~500条专属定制
       + dict/passwords_merged.txt → 9,238条通用密码
       → 合并去重 → ~9,500条

爆破三级:
  L1: usernames_top(40) × passwords_merged top50 → 2000次, 1-2min
  L2: usernames_top(40) × wujing定制(~500) → 2万次, 5min  
  L3: usernames_top(40) × 合并全量(~9500) → 37万次, 限速
```

## 6大验证码场景
1. 后台登录爆破
2. 注册接口绕过（批量注册）
3. 短信轰炸（SMS Bombing）
4. 密码重置劫持
5. 评论/留言灌水
6. 投票/抽奖刷票

## 技能文件
完整SDK和文档在: `skills/login-brute-captcha-v2.md`
Python SDK: `ttshitu_ocr.py` (ocrcaptcha_url / ocrfromfile / ocrfrombase64)

Related: [[red-team-persona]] [[bjwhy-after-action-review]]
