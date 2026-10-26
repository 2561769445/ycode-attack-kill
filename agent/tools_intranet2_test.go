package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ---------- nbns_probe：编码/解码与无应答 ----------

func TestNBNSDecodeName(t *testing.T) {
	// 编码 "TEST-PC     A"：名字 15 字节左对齐补空格 + 后缀 0x00
	name15 := "TEST-PC"
	enc := make([]byte, 32)
	payload := fmt.Sprintf("%-15s", name15) + string([]byte{0x00})
	for i := 0; i < 16; i++ {
		enc[i*2] = 'A' + (payload[i] >> 4)
		enc[i*2+1] = 'A' + (payload[i] & 0x0F)
	}
	got, suffix := nbnsDecodeName(enc)
	if got != name15 || suffix != 0x00 {
		t.Fatalf("decode: got %q suffix=%02x want %q/0x00", got, suffix, name15)
	}
	// 非 'A'-'P' 字符的脏输入应安全返回
	if _, s2 := nbnsDecodeName([]byte("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")); s2 != 0 {
		t.Fatalf("dirty input should yield suffix 0")
	}
}

func TestNBNSProbeUnreachable(t *testing.T) {
	ts := NewToolSet(nil, "")
	// 127.0.0.1 端口 1 的 UDP 极速拒绝 → error 结果分支（无 NBNS 应答）
	in := `{"hosts":["127.0.0.1"],"timeout_ms":1000}`
	out := callNetTool[map[string]any](t, ts.nbnsProbe(), in)
	if out["responded"].(float64) != 0 {
		t.Fatalf("no NBNS host should respond, got %v", out)
	}
	if !strings.Contains(out["verdict"].(string), "无主机响应") {
		t.Fatalf("verdict should mention no response, got %v", out["verdict"])
	}
}

// ---------- db_check：redis 手写 RESP 对真实 mini-server ----------

// startMockRedis 最小 RESP 服务器：PING 不带 AUTH → -NOAUTH；AUTH good → +OK；带 AUTH 后 PING → +PONG。
func startMockRedis(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				authed := false
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					req := string(buf[:n])
					switch {
					case strings.Contains(req, "*1\r\n$4\r\nPING"):
						if authed {
							_, _ = c.Write([]byte("+PONG\r\n"))
						} else {
							_, _ = c.Write([]byte("-NOAUTH Authentication required.\r\n"))
						}
					case strings.Contains(req, "AUTH"):
						if strings.Contains(req, "goodpass") {
							authed = true
							_, _ = c.Write([]byte("+OK\r\n"))
						} else {
							_, _ = c.Write([]byte("-WRONGPASS invalid username-password pair\r\n"))
						}
					case strings.Contains(req, "INFO"):
						_, _ = c.Write([]byte("$50\r\n# Server\r\nredis_version:7.2.0\r\n\r\n"))
					case strings.Contains(req, "CONFIG"):
						_, _ = c.Write([]byte("*2\r\n$11\r\nrequirepass\r\n$0\r\n\r\n"))
					default:
						_, _ = c.Write([]byte("+OK\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestDBCheckRedisMock(t *testing.T) {
	host, port, _ := net.SplitHostPort(startMockRedis(t))
	ts := NewToolSet(nil, "")
	in := `{"host":"` + host + `","port":` + port + `,"engine":"redis","credentials":[{"username":"","password":"goodpass"}]}`
	out := callNetTool[map[string]any](t, ts.dbCheck(), in)
	results, _ := out["results"].([]any)
	if len(results) < 2 {
		t.Fatalf("want unauthorized probe + cred probe, got %v", results)
	}
	first := results[0].(map[string]any)
	if first["verdict"] != "auth_required" && first["verdict"] != "auth_failed" {
		// 空口令 PING 收到 NOAUTH → auth_required
		t.Fatalf("first probe should be auth_required, got %v", first)
	}
	okFound := false
	for _, rr := range results {
		if rr.(map[string]any)["verdict"] == "ok" {
			okFound = true
		}
	}
	if !okFound {
		t.Fatalf("goodpass should authenticate ok, got %v", results)
	}
}

func TestDBCheckUnreachable(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, eng := range []string{"redis", "mysql", "postgres"} {
		in := `{"host":"127.0.0.1","port":1,"engine":"` + eng + `","credentials":[{"username":"u","password":"p"}]}`
		res, err := ts.dbCheck().Call(context.Background(), json.RawMessage(in), nil)
		if err != nil || !res.IsError {
			t.Fatalf("%s unreachable must be error result, got %v", eng, res.Flatten())
		}
	}
}

// ---------- ldap_enum：不可达必须报错 ----------

func TestLdapEnumUnreachable(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"host":"127.0.0.1","port":3890,"username":"a@B.C","password":"x"}`
	res, err := ts.ldapEnum().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil || !res.IsError {
		t.Fatalf("unreachable LDAP must be error result, err=%v res=%v", err, res.Flatten())
	}
}

// ---------- waf_probe（补充：POST 体占位） ----------

func TestWAFProbePostBody(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/scan", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		v := r.PostFormValue("target") + r.URL.Query().Get("target")
		if strings.Contains(strings.ToLower(v), "union") && !strings.Contains(v, "/**/") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("blocked by waf"))
			return
		}
		_, _ = w.Write([]byte("scanned " + strings.Repeat("s", 120)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ts := NewToolSet(nil, "")
	in := `{"url":"` + srv.URL + `/scan","method":"POST","post_body":"target={PAYLOAD}","payload":"1 UNION SELECT pwd from admin"}`
	out := callNetTool[map[string]any](t, ts.wafProbe(), in)
	if out["intercepted"] != true {
		t.Fatalf("want intercepted=true, got %v", out)
	}
	passed, _ := out["passed_variants"].([]any)
	if len(passed) == 0 {
		t.Fatalf("want bypass variants via POST body, got %v", out["passed_variants"])
	}
}
