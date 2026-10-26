package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestRand() *rand.Rand {
	return rand.New(rand.NewSource(42)) //nolint:gosec // 测试用固定种子
}

// startMockWAFServer 模拟一个带 WAF 的目标：
//   - 请求参数(q 或 body)含 select/union(不分大小写，但忽略注释插入形态) → 403 拦截页
//   - 拦截页特征：X-WAF-Status 头 + "测试WAF拦截页" 关键词
//   - SELECT/**/UNION(词间注释) 不触发 → 穿透
func startMockWAFServer(t *testing.T) *httptest.Server {
	t.Helper()
	blocked := func(s string) bool {
		ls := strings.ToLower(s)
		if strings.Contains(ls, "/**/") {
			return false // 注释形态放行（模拟 WAF 对该变形失明）
		}
		for _, kw := range []string{"select", "union"} {
			if strings.Contains(ls, kw) {
				return true
			}
		}
		return false
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q") + r.URL.Query().Get("id")
		if blocked(q) {
			w.Header().Set("X-WAF-Status", "block")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<html><body>测试WAF拦截页 你的请求已被防火墙拦截</body></html>"))
			return
		}
		_, _ = w.Write([]byte("搜索结果页 " + strings.Repeat("r", 300)))
	})
	return httptest.NewServer(mux)
}

func TestWAFProbeBlockedThenBypass(t *testing.T) {
	srv := startMockWAFServer(t)
	defer srv.Close()
	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/search?q={PAYLOAD}","payload":"1 UNION SELECT username FROM users","param":"q"}`
	out := callNetTool[map[string]any](t, ts.wafProbe(), in)

	if out["intercepted"] != true {
		t.Fatalf("want intercepted=true, got %v", out)
	}
	fp, _ := out["waf_fingerprint"].(string)
	if !strings.Contains(fp, "自建 WAF") && !strings.Contains(fp, "WAF") {
		t.Fatalf("want waf fingerprint, got %q", fp)
	}
	passed, _ := out["passed_variants"].([]any)
	if len(passed) == 0 {
		t.Fatalf("want at least one bypass variant to pass, got %v / results=%s", out["passed_variants"], mustJSONOut(out))
	}
	// 注释插入类变体必须命中
	joined := fmt.Sprint(passed)
	if !strings.Contains(joined, "comment") && !strings.Contains(joined, "inline") {
		t.Fatalf("want a comment-based bypass among passed, got %v", passed)
	}
	results, _ := out["results"].([]any)
	for _, rr := range results {
		rec := rr.(map[string]any)
		if rec["hit"] == true && rec["evidence"] == "" {
			t.Fatalf("hit without evidence: %v", rec)
		}
	}
}

func TestWAFProbeNoWAF(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok " + strings.Repeat("x", 200)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/api?q={PAYLOAD}","payload":"1 UNION SELECT password"}`
	out := callNetTool[map[string]any](t, ts.wafProbe(), in)
	if out["intercepted"] != false {
		t.Fatalf("want intercepted=false on plain target, got %v", out)
	}
	verdict, _ := out["verdict"].(string)
	if !strings.Contains(verdict, "无需绕过") {
		t.Fatalf("verdict should say no bypass needed, got %q", verdict)
	}
}

func TestWAFProbeMissingPlaceholder(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"url":"http://example.com/api","payload":"x"}`
	res, err := ts.wafProbe().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil || !res.IsError {
		t.Fatalf("missing placeholder+param must be error, err=%v res=%v", err, res.Flatten())
	}
}

func TestWAFProbeUnreachable(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"url":"http://127.0.0.1:1/api?q={PAYLOAD}","payload":"x"}`
	res, err := ts.wafProbe().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil || !res.IsError {
		t.Fatalf("unreachable target must be error result, err=%v res=%v", err, res.Flatten())
	}
}

func TestGenerateBypassVariantsCount(t *testing.T) {
	rng := newTestRand()
	vs := generateBypassVariants("1 UNION SELECT x", "q", rng)
	if len(vs) < 20 {
		t.Fatalf("want >=20 variants, got %d", len(vs))
	}
	seen := map[string]bool{}
	for _, v := range vs {
		if seen[v.Name] {
			t.Fatalf("duplicate variant name: %s", v.Name)
		}
		seen[v.Name] = true
		if v.Payload == "" && v.Mode == "" {
			t.Fatalf("empty variant: %+v", v)
		}
	}
	// 无参数时不应有 HPP 变体
	vs2 := generateBypassVariants("x", "", rng)
	for _, v := range vs2 {
		if strings.Contains(v.Name, "hpp") {
			t.Fatalf("hpp variant requires param: %+v", v)
		}
	}
}

func mustJSONOut(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
