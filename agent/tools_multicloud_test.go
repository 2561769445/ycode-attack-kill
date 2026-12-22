package agent

import (
	"encoding/json"
	"testing"
)

// 冒烟：假 key 走通每家签名与网络链路，应返回结构化 verdict（无效凭据）而非 panic/空。
func TestMultiCloudFakeSmoke(t *testing.T) {
	providers := []struct {
		name string
		run  func() map[string]any
	}{
		{"tencent", func() map[string]any {
			return mcTencent("AKIDFAKEFAKEFAKE0000", "fake-secret-0000", "ap-guangzhou", true, 5)
		}},
		{"aws", func() map[string]any { return mcAWS("AKIAFAKEFAKEFAKE0000", "fake-secret-0000", "us-east-1", true, 5) }},
		{"huawei", func() map[string]any { return mcHuawei("fake-ak-0000", "fake-secret-0000", "cn-north-4", "", false, 5) }},
		{"volcengine", func() map[string]any { return mcVolc("fake-ak-0000", "fake-secret-0000", "cn-beijing", false, 5) }},
	}
	for _, p := range providers {
		out := p.run()
		b, _ := json.Marshal(out)
		t.Logf("%s => %s", p.name, string(b))
	}
}
