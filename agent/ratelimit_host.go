package agent

// 按 host 的共享限速池——R18.2 的「并发≤5/间隔≥0.3s」纪律从提示词变成代码：
// 同进程内所有攻击流量工具（dir_probe/web_probe/waf_probe/ssrf_probe/login_check/net）
// 打同一 host 时共享最小间隔，无论多少个 worker/多少个工具并发。
// 默认每 host 最小间隔 300ms（≈≤3.3 req/s/host），SetHostMinInterval 可调。

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	hostRateMu   sync.Mutex
	hostRateLast = map[string]time.Time{}
	hostRateMin  = 300 * time.Millisecond
)

func normalizeRateHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if !strings.Contains(h, "]") { // IPv6 字面量含 ']'，不去端口
		if idx := strings.LastIndex(h, ":"); idx >= 0 {
			h = h[:idx]
		}
	}
	return h
}

// hostWait 阻塞直到该 host 距上次请求 ≥ 最小间隔（封顶 30s，防时钟异常长睡）。
func hostWait(host string) {
	h := normalizeRateHost(host)
	if h == "" {
		return
	}
	hostRateMu.Lock()
	last := hostRateLast[h]
	need := hostRateMin - time.Since(last)
	hostRateLast[h] = time.Now()
	hostRateMu.Unlock()
	if need > 0 && need < 30*time.Second {
		time.Sleep(need)
	}
}

// rateLimitTransport 包一层按 host 的最小间隔限速（用于各工具的 http.Client）。
type rateLimitTransport struct {
	base http.RoundTripper
}

func (t rateLimitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil {
		hostWait(req.URL.Host)
	}
	if t.base == nil {
		return http.DefaultTransport.RoundTrip(req)
	}
	return t.base.RoundTrip(req)
}

// SetHostMinInterval 调整全局每 host 最小间隔（<=0 恢复默认 300ms）。
func SetHostMinInterval(d time.Duration) {
	hostRateMu.Lock()
	defer hostRateMu.Unlock()
	if d <= 0 {
		d = 300 * time.Millisecond
	}
	hostRateMin = d
}
