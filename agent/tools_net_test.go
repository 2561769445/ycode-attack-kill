package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// callNetTool invokes one of the intranet tools and decodes its JSON envelope.
func callNetTool[T any](t *testing.T, tool actool.CoreTool, in string) T {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("tool transport error: %v", err)
	}
	var out T
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("tool result is not JSON: %v (%q)", err, res.Flatten())
	}
	return out
}

func TestExpandCIDRTool(t *testing.T) {
	ts := NewToolSet(nil, "")
	out := callNetTool[map[string]any](t, ts.expandCIDR(), `{"cidrs":["10.0.1.0/30","192.168.1.10-192.168.1.12","172.16.0.5"],"limit":64}`)
	ips, _ := out["ips"].([]any)
	if len(ips) != 8 { // /30 → 4 个地址 + 范围 3 个 + 单 IP 1 个（去重后）
		t.Fatalf("want 8 ips, got %v", out)
	}
	if out["truncated"] == true {
		t.Fatalf("unexpected truncation: %v", out)
	}
}

func TestExpandCIDRToolLimit(t *testing.T) {
	ts := NewToolSet(nil, "")
	out := callNetTool[map[string]any](t, ts.expandCIDR(), `{"cidrs":["10.0.0.0/24"],"limit":10}`)
	if out["truncated"] != true {
		t.Fatalf("want truncated=true, got %v", out)
	}
	ips, _ := out["ips"].([]any)
	if len(ips) != 10 {
		t.Fatalf("want exactly limit ips, got %d", len(ips))
	}
}

func TestExpandCIDRToolBadInput(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.expandCIDR().Call(context.Background(), json.RawMessage(`{"cidrs":["not-an-ip"]}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("want error result for bad CIDR, got %q", res.Flatten())
	}
	res, err = ts.expandCIDR().Call(context.Background(), json.RawMessage(`{"cidrs":[]}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("want error result for empty cidrs, got err=%v res=%q", err, res.Flatten())
	}
}

func TestTCPProbeLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// HTTP-ish banner so banner grabbing sees something deterministic.
			_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nServer: ycode-test\r\n\r\n"))
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	closed := ln.Addr().(*net.TCPAddr).Port + 1 // 不监听的相邻端口大概率 closed

	ts := NewToolSet(nil, "")
	in := `{"hosts":["127.0.0.1"],"ports":[` + itoa(port) + `,` + itoa(closed) + `],"preset":"none","timeout_ms":800,"grab_banner":true}`
	out := callNetTool[map[string]any](t, ts.tcpProbe(), in)
	opens, _ := out["open"].([]any)
	if len(opens) != 1 {
		t.Fatalf("want exactly 1 open port, got %v", out)
	}
	hit := opens[0].(map[string]any)
	if int(hit["port"].(float64)) != port {
		t.Fatalf("open port mismatch: %v", hit)
	}
	if !strings.Contains(hit["banner"].(string), "ycode-test") {
		t.Fatalf("banner not grabbed: %v", hit)
	}
}

func TestTCPProbeRejectsBadPreset(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.tcpProbe().Call(context.Background(), json.RawMessage(`{"hosts":["127.0.0.1"],"preset":"bogus"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("want error result for bad preset, got err=%v res=%q", err, res.Flatten())
	}
}

func TestDirProbeLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Admin Console</title></html>"))
		case "/.env":
			w.WriteHeader(http.StatusForbidden)
		case "/hidden.zip":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "")
	in := `{"base_url":"` + srv.URL + `","preset":"none","paths":["/admin/login","/.env","/hidden.zip","/none.zip"],"timeout_ms":3000}`
	out := callNetTool[map[string]any](t, ts.dirProbe(), in)
	hits, _ := out["hits"].([]any)
	if len(hits) != 3 {
		t.Fatalf("want 3 hits (404 filtered), got %v", out)
	}
	var admin, env, zip map[string]any
	for _, h := range hits {
		m := h.(map[string]any)
		switch m["path"] {
		case "/admin/login":
			admin = m
		case "/.env":
			env = m
		case "/hidden.zip":
			zip = m
		}
	}
	if admin == nil || env == nil || zip == nil {
		t.Fatalf("missing expected hits: %v", out)
	}
	if admin["title"] != "Admin Console" {
		t.Fatalf("title not extracted: %v", admin)
	}
	if env["status"].(float64) != 403 || env["note"] != "存在但受限" {
		t.Fatalf("403 hit wrong: %v", env)
	}
	if zip["status"].(float64) != 200 {
		t.Fatalf("200 hit wrong: %v", zip)
	}
}

func TestDirProbeRejectsBadBaseURL(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.dirProbe().Call(context.Background(), json.RawMessage(`{"base_url":"10.0.0.1"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("want error for schemeless base_url, got err=%v res=%q", err, res.Flatten())
	}
}

// 目标不可达时绝不能伪装成"0 命中/路径面干净"——必须返回错误结论。
func TestDirProbeUnreachableTargetIsError(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.dirProbe().Call(context.Background(), json.RawMessage(`{"base_url":"http://127.0.0.1:1","preset":"none","paths":["/a","/b"],"timeout_ms":1000}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "不可达") {
		t.Fatalf("want unreachable error, got %q", res.Flatten())
	}
}

func TestSubdomainProbeValidation(t *testing.T) {
	ts := NewToolSet(nil, "")
	cases := []string{
		`{"domain":"example.com","preset":"bogus"}`,
		`{"domain":"notadomain","preset":"none","words":["a"]}`,
		`{"domain":"example.com","resolver":"not-host-port"}`,
		`{"domain":"example.com","preset":"none","words":[]}`,
	}
	for _, in := range cases {
		res, err := ts.subdomainProbe().Call(context.Background(), json.RawMessage(in), nil)
		if err != nil || !res.IsError {
			t.Fatalf("want error for %s, got err=%v res=%q", in, err, res.Flatten())
		}
	}
}

// 不存在的域应返回 resolved=0 的正常结论（而非报错）——"没解析出来"是有效结果。
func TestSubdomainProbeNXDomainIsEmptyResult(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"domain":"definitely-not-exist-ycode-probe.invalid","preset":"none","words":["www","api"],"timeout_ms":1500}`
	out := callNetTool[map[string]any](t, ts.subdomainProbe(), in)
	if out["resolved"].(float64) != 0 || out["wildcard_dns"].(bool) {
		t.Fatalf("want 0 resolved & no wildcard, got %v", out)
	}
}

func TestOverlapWith(t *testing.T) {
	set := map[string]bool{"1.2.3.4": true}
	if !overlapWith([]string{"9.9.9.9", "1.2.3.4"}, set) {
		t.Fatal("expected overlap")
	}
	if overlapWith([]string{"9.9.9.9"}, set) {
		t.Fatal("unexpected overlap")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
