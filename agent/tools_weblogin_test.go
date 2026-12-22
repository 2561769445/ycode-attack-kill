package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// startLoginServer 模拟一个典型登录站点：
//
//	GET  /login          → HTML 表单(user/pass 字段, action=/api/login, POST)
//	POST /api/login      → admin/admin123 → 302 /home；否则 200 +「用户名或密码错误」
//
// lockoutAfter>0 时，第 lockoutAfter 次 POST 起返回 429(测试防锁定中止)。
func startLoginServer(t *testing.T, lockoutAfter int) *httptest.Server {
	t.Helper()
	posts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><body>
<form action="/api/login" method="post">
<input type="text" name="username"><input type="password" name="password">
<button>Login</button></form></body></html>`))
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		posts++
		if lockoutAfter > 0 && posts > lockoutAfter {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("Too many attempts, try later"))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("username") == "admin" && r.Form.Get("password") == "admin123" {
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><body>用户名或密码错误</body></html>`))
	})
	return httptest.NewServer(mux)
}

func TestHTTPLoginCheckFormAutodetectSuccess(t *testing.T) {
	srv := startLoginServer(t, 0)
	defer srv.Close()
	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/login","users":["admin"],"passwords":["wrongpass","admin123"]}`
	out := callNetTool[map[string]any](t, ts.httpLoginCheck(), in)
	if out["any_success"] != true {
		t.Fatalf("want any_success=true, got %v", out)
	}
	if out["autodetected"] != true {
		t.Fatalf("form fields should be autodetected, got %v", out)
	}
	found, _ := out["found"].([]any)
	if len(found) != 1 {
		t.Fatalf("want 1 found credential, got %v", out["found"])
	}
	rec := found[0].(map[string]any)
	if rec["username"] != "admin" || rec["password"] != "admin123" {
		t.Fatalf("found wrong credential: %v", rec)
	}
	// 错误口令必须判 failed 而非 success
	results, _ := out["results"].([]any)
	verdicts := map[string]int{}
	for _, rr := range results {
		rec := rr.(map[string]any)
		verdicts[rec["verdict"].(string)]++
	}
	if verdicts["failed"] != 1 || verdicts["success"] != 1 {
		t.Fatalf("want 1 failed + 1 success, got %v", verdicts)
	}
}

func TestHTTPLoginCheckJSONMode(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body.User == "admin" && body.Pass == "admin123" {
			_, _ = w.Write([]byte(`{"ok":true,"token":"eyJhbGciOi"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid credentials"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/api/auth","users":["admin"],"passwords":["admin123"],
		"username_field":"user","password_field":"pass","content_type":"json","success_contains":"token"}`
	out := callNetTool[map[string]any](t, ts.httpLoginCheck(), in)
	if out["any_success"] != true {
		t.Fatalf("want any_success=true via success_contains, got %v", out)
	}
}

func TestHTTPLoginCheckLockoutAborts(t *testing.T) {
	// 第 1 次 POST 是基线(随机组合)，第 2 次起 429 → 第一个真组合即触发中止
	srv := startLoginServer(t, 1)
	defer srv.Close()
	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/login","users":["admin","admin"],"passwords":["admin123","admin123"]}`
	out := callNetTool[map[string]any](t, ts.httpLoginCheck(), in)
	if out["locked"] != true {
		t.Fatalf("want locked=true, got %v", out)
	}
	if out["any_success"] == true {
		t.Fatalf("no success should be reported when locked, got %v", out)
	}
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("want 2 results (1 skipped-locked + 1 skipped-guard), got %d", len(results))
	}
	for _, rr := range results {
		if rr.(map[string]any)["verdict"] != "skipped" {
			t.Fatalf("all results should be skipped on lockout, got %v", results)
		}
	}
}

func TestHTTPLoginCheckUnreachableIsError(t *testing.T) {
	ts := NewToolSet(nil, "")
	// 端口 1 上几乎不可能有服务
	in := `{"url":"http://127.0.0.1:1/login","users":["admin"],"passwords":["x"],
		"username_field":"u","password_field":"p"}`
	res, err := ts.httpLoginCheck().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("unreachable target must be an error result, got %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "不可达") {
		t.Fatalf("error should mention 不可达, got %q", res.Flatten())
	}
}

func TestParseLoginHTMLFields(t *testing.T) {
	html := `<html><form action="/do-login" method="POST">
		<input name="acct" type="text" placeholder="账号">
		<input name="pwd" type="password">
		</form></html>`
	action, method, uf, pf := parseLoginHTML("http://t.example/login", html)
	if action != "http://t.example/do-login" || method != "POST" || uf != "acct" || pf != "pwd" {
		t.Fatalf("bad parse: action=%q method=%q user=%q pass=%q", action, method, uf, pf)
	}
	// 用户名字段升级：出现更标准的 username 字段时覆盖占位
	html2 := `<form><input name="q"><input name="username"><input name="password"></form>`
	_, _, uf2, pf2 := parseLoginHTML("http://t.example/login", html2)
	if uf2 != "username" || pf2 != "password" {
		t.Fatalf("bad upgrade parse: user=%q pass=%q", uf2, pf2)
	}
}

// ---- ssrf_probe ----

func TestSSRFProbeDifferentialHit(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.Contains(u, ".invalid") {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream failed"))
			return
		}
		if strings.Contains(u, "127.0.0.1") || strings.Contains(u, "localhost") {
			_, _ = w.Write([]byte("INTERNAL-SERVICE-PAGE " + strings.Repeat("x", 400)))
			return
		}
		_, _ = w.Write([]byte("upstream ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/fetch?url={SSRF}","preset":"none",
		"targets":["http://127.0.0.1:6379/","http://localhost:8080/"]}`
	out := callNetTool[map[string]any](t, ts.ssrfProbe(), in)
	if out["hit_count"].(float64) < 1 {
		t.Fatalf("want >=1 differential hits, got %v", out)
	}
	probes, _ := out["probes"].([]any)
	for _, pr := range probes {
		rec := pr.(map[string]any)
		if rec["hit"] == true && rec["diff"] == "" {
			t.Fatalf("hit without diff evidence: %v", rec)
		}
	}
}

func TestSSRFProbeNoVulnZeroHits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		// 服务端根本不取 URL：任何参数都同一响应
		_, _ = w.Write([]byte("static response always"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/fetch?url={SSRF}","preset":"none",
		"targets":["http://127.0.0.1:22/","http://169.254.169.254/latest/meta-data/"]}`
	out := callNetTool[map[string]any](t, ts.ssrfProbe(), in)
	if out["hit_count"].(float64) != 0 {
		t.Fatalf("want 0 hits on non-SSRF endpoint, got %v", out)
	}
}

func TestSSRFProbeUnreachableIsError(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"url":"http://127.0.0.1:1/fetch?url={SSRF}","preset":"none","targets":["http://127.0.0.1/"]}`
	res, err := ts.ssrfProbe().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("unreachable endpoint must be an error result, got %q", res.Flatten())
	}
}

func TestSSRFProbeParamModePost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		cb := r.Form.Get("callback")
		if strings.Contains(cb, ".invalid") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if strings.HasPrefix(cb, "http://127.0.0.1") || strings.HasPrefix(cb, "http://localhost") {
			_, _ = w.Write([]byte("CALLBACK-DELIVERED " + strings.Repeat("y", 300)))
			return
		}
		_, _ = w.Write([]byte("queued"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/hook","param":"callback","method":"POST","post_body":"op=register","preset":"none","targets":["http://127.0.0.1:8080/"]}`
	out := callNetTool[map[string]any](t, ts.ssrfProbe(), in)
	if out["hit_count"].(float64) < 1 {
		t.Fatalf("want >=1 hit on param+POST mode, got %v", out)
	}
}
