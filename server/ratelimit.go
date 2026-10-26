package server

// 认证防爆破限流器（YCode 安全加固）。公网部署下 /api/auth/login、
// /api/auth/change-password 与 HTTP Basic Auth 门禁都可被在线爆破——bcrypt 只
// 拖慢单次比对，挡不住无限重试。这里用纯内存滑动窗口按【来源 IP】限制认证失败
// 次数：窗口内失败达阈值后，该 IP 的后续认证尝试直接拒绝（不再做 bcrypt），
// 冷却期内逐步解封；成功认证立即清零该 IP 计数。仅存内存、重启重置——单管理
// 员部署足够；若前面挂了反代，需按部署情况改用可信的 X-Forwarded-For。

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	authFailWindow = 15 * time.Minute // 失败计数窗口
	authFailMax    = 8                // 窗口内允许的失败次数，达到即封
	authCooldown   = 10 * time.Minute // 触发封禁后的冷却时长
)

// authLimiter 按来源 IP 记录认证失败时间戳的滑动窗口。
type authLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

// loginLimiter 限 /api/auth/login 与 change-password；gateLimiter 限 Basic Auth
// 门禁。分开两个实例：门禁失败不应影响已持有 JWT 的管理员换密码，反之亦然。
var (
	loginLimiter = newAuthLimiter()
	gateLimiter  = newAuthLimiter()
)

func newAuthLimiter() *authLimiter {
	return &authLimiter{fails: map[string][]time.Time{}}
}

// clientIP 提取来源 IP：直连部署用 RemoteAddr。若部署在反代之后，应改为解析
// 可信的 X-Forwarded-For（避免被伪造头绕过/误封）。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Blocked 报告该 IP 当前是否处于封禁期（含冷却判定）。
func (l *authLimiter) Blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	fs := l.window(ip, now)
	if len(fs) < authFailMax {
		return false
	}
	// 达到阈值：若最近一次失败距今不足冷却时长，仍封；冷却过后窗口自然滑出。
	last := fs[len(fs)-1]
	return now.Sub(last) < authCooldown
}

// RecordFail 记录一次认证失败。
func (l *authLimiter) RecordFail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.fails[ip] = append(l.window(ip, now), now)
}

// RecordSuccess 认证成功即清零该 IP 的失败计数。
func (l *authLimiter) RecordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}

// window 返回窗口内的失败时间戳（升序），顺带清理过期数据。调用方需持锁。
func (l *authLimiter) window(ip string, now time.Time) []time.Time {
	fs := l.fails[ip]
	keep := fs[:0]
	for _, t := range fs {
		if now.Sub(t) < authFailWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = keep
	return keep
}
