package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// startTestSSHServer 起一个进程内 SSH 服务端：只接受 okuser/rightpass 的口令认证。
// 返回监听地址与关闭函数。
func startTestSSHServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "okuser" && string(pass) == "rightpass" {
				return nil, nil
			}
			return nil, errAuthRejected
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.UnknownChannelType, "test server")
				}
				_ = sconn.Close()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close(); <-done }
}

var errAuthRejected = &authErr{}

type authErr struct{}

func (*authErr) Error() string { return "auth rejected" }

func TestSSHCheckPassword(t *testing.T) {
	addr, stop := startTestSSHServer(t)
	defer stop()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	ts := NewToolSet(nil, "")
	// 正确凭据 → ok
	in := `{"host":"` + host + `","port":` + itoa(port) + `,"credentials":[{"username":"okuser","password":"rightpass"},{"username":"okuser","password":"wrong"}],"timeout_ms":5000}`
	out := callNetTool[map[string]any](t, ts.sshCheck(), in)
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %v", out)
	}
	var okSeen, failSeen bool
	for _, r := range results {
		m := r.(map[string]any)
		if m["auth"] == "ok" {
			okSeen = true
		}
		if m["auth"] == "failed" {
			failSeen = true
		}
	}
	if !okSeen || !failSeen {
		t.Fatalf("want one ok + one failed, got %v", out)
	}
	if out["any_success"] != true {
		t.Fatalf("any_success should be true, got %v", out)
	}
	if !strings.Contains(out["server_banner"].(string), "SSH-2.0") {
		t.Fatalf("banner missing: %v", out)
	}
}

// 同一用户名失败 ≥3 次后必须被防锁定兜底跳过。
func TestSSHCheckLockoutGuard(t *testing.T) {
	addr, stop := startTestSSHServer(t)
	defer stop()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	ts := NewToolSet(nil, "")
	in := `{"host":"` + host + `","port":` + itoa(port) + `,"credentials":[` +
		`{"username":"bruteforce","password":"a"},{"username":"bruteforce","password":"b"},` +
		`{"username":"bruteforce","password":"c"},{"username":"bruteforce","password":"d"}],"timeout_ms":5000}`
	out := callNetTool[map[string]any](t, ts.sshCheck(), in)
	results, _ := out["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("want 4 results, got %v", out)
	}
	last := results[3].(map[string]any)
	if last["auth"] != "skipped" {
		t.Fatalf("4th attempt must be skipped by lockout guard, got %v", last)
	}
}

func TestSSHCheckValidation(t *testing.T) {
	ts := NewToolSet(nil, "")
	cases := []string{
		`{"host":"","credentials":[{"username":"a","password":"b"}]}`,
		`{"host":"127.0.0.1","credentials":[]}`,
	}
	for _, in := range cases {
		res, err := ts.sshCheck().Call(context.Background(), json.RawMessage(in), nil)
		if err != nil || !res.IsError {
			t.Fatalf("want error for %s, got err=%v res=%q", in, err, res.Flatten())
		}
	}
	// >10 组合必须拒绝（验证器不是爆破器）
	var sb strings.Builder
	sb.WriteString(`{"host":"127.0.0.1","credentials":[`)
	for i := 0; i < 11; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"username":"u` + itoa(i) + `","password":"p"}`)
	}
	sb.WriteString(`]}`)
	res, err := ts.sshCheck().Call(context.Background(), json.RawMessage(sb.String()), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "爆破器") {
		t.Fatalf("want >10 rejection, got err=%v res=%q", err, res.Flatten())
	}
}
