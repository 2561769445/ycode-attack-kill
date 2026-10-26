package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthLimiterBlocksAfterMaxFails(t *testing.T) {
	l := newAuthLimiter()
	ip := "203.0.113.9"
	for i := 0; i < authFailMax; i++ {
		if l.Blocked(ip) {
			t.Fatalf("blocked too early at %d", i)
		}
		l.RecordFail(ip)
	}
	if !l.Blocked(ip) {
		t.Fatal("should be blocked after authFailMax failures")
	}
	// 其他 IP 不受影响
	if l.Blocked("198.51.100.1") {
		t.Fatal("other IP should not be affected")
	}
	// 成功认证清零
	l.RecordSuccess(ip)
	if l.Blocked(ip) {
		t.Fatal("success should reset the counter")
	}
}

func TestAuthLimiterCooldownExpiry(t *testing.T) {
	l := newAuthLimiter()
	ip := "203.0.113.10"
	for i := 0; i < authFailMax; i++ {
		l.RecordFail(ip)
	}
	if !l.Blocked(ip) {
		t.Fatal("should be blocked")
	}
	// 模拟时间流逝：直接把历史失败时间戳整体前移超过冷却时长。
	l.mu.Lock()
	old := l.fails[ip]
	shifted := make([]time.Time, len(old))
	for i, ts := range old {
		shifted[i] = ts.Add(-(authCooldown + time.Minute))
	}
	l.fails[ip] = shifted
	l.mu.Unlock()
	if l.Blocked(ip) {
		t.Fatal("block should expire after the cooldown")
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	r.RemoteAddr = "1.2.3.4:56789"
	if got := clientIP(r); got != "1.2.3.4" {
		t.Fatalf("want 1.2.3.4, got %q", got)
	}
}

// CORS 收紧回归：非回环来源不发任何 CORS 头；回环开发配对精确反射。
func TestCORSTightened(t *testing.T) {
	handler := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))

	// 恶意外部来源：不得出现 Allow-Origin
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	req.Host = "203.0.113.98:8787"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("external origin must not get CORS headers, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 本机 dev 配对：localhost 反射 + credentials
	req2 := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req2.Header.Set("Origin", "http://localhost:5173")
	req2.Host = "localhost:8787"
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("localhost pairing should be reflected, got %q", rec2.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec2.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("localhost pairing should allow credentials")
	}
}
