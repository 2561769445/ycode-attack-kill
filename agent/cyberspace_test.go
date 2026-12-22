package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestCyberspaceReconSmoke(t *testing.T) {
	SetCyberspaceConfig(`{"fofa":{"enabled":true,"email":"demo@example.com","key":"demo-key"},"hunter":{"enabled":false,"key":""},"quake":{"enabled":false},"zoomeye":{"enabled":false}}`)
	tool := cyberspaceReconTool()

	// 1) 未启用平台 → 拒绝
	in, _ := json.Marshal(map[string]any{"platform": "hunter", "query": `domain="x.com"`})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Logf("hunter(disabled) => err: %v", err)
	} else {
		b, _ := json.Marshal(res)
		t.Logf("hunter(disabled) => %s", string(b))
	}

	// 2) 已启用 + 假 key → FOFA 服务端真实响应
	in2, _ := json.Marshal(map[string]any{"platform": "fofa", "query": `domain="example.com"`, "max_items": 5})
	res2, err2 := tool.Call(context.Background(), in2, nil)
	if err2 != nil {
		t.Logf("fofa(enabled) => err: %v", err2)
	} else {
		b2, _ := json.Marshal(res2)
		t.Logf("fofa(enabled) => %s", string(b2))
	}
}
