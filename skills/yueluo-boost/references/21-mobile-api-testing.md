# 移动端 API 测试（Web 系统的移动端接口权限控制更松）

## 原理
很多 Web 系统同时提供移动端 API（独立路由），但移动端的鉴权/限流/输入校验往往比 Web 端更弱。
已部署脚本: `scripts/mobile_api_test.py <域名>`

## 隐藏路径
/m/ /mobile/ /app/ /h5/ /wap/ /mini/ /miniapp/ /mp/
/app/api/ /mobile/api/ /api/v1/mobile/ /gateway/mobile/ /gateway/app/
/app/index.php /m/index.php /mobile/api/v1/

## UA 切换
| UA | 检测目标 |
|---|---|
| Dalvik/Android | Android API 端点 |
| CFNetwork/iOS | iOS API 端点 |
| MicroMessenger | 微信小程序 API |
| okhttp | Android HTTP 库端点 |

## 差异测试
| 维度 | 测试方法 |
|---|---|
| 路径 | Web 路径 + /m/ 前缀，或直接扫 /mobile/ /app/ |
| 鉴权 | 移动端可能用不同 token 格式或跳过鉴权 |
| 限流 | 移动端可能不限速 |
| 参数 | 移动端可能接受额外参数（如 IMEI/设备ID） |
| 版本 | app_version=1 (旧版) vs app_version=99 (新版) 差异 |
| 加密 | 移动端可能用不同加密/签名方式 |

## 深化
- 移动端 API 返回的 JSON 结构通常更简单 → 更容易解析出敏感字段
- 移动端可能暴露 Web 端隐藏的字段（如内部 ID/状态/时间戳）
- 移动端注册可能不需要邮箱/手机验证 → 批量产号
- 移动端密码重置可能用不同验证方式 → 可能有绕过
