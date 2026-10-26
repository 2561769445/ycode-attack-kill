package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

// ---------- asrep_roast：mock KDC ----------

// startMockKDC 起一个假 KDC：按用户名决定应答。
//
//	u_roast   → AS-REP(etype 23, cipher 48 字节)
//	u_preauth → KRB-ERROR code 25
//	u_none    → KRB-ERROR code 6
//	其它      → KRB-ERROR code 6
func startMockKDC(t *testing.T) string {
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
				var nb [4]byte
				if _, err := ioReadFull(c, nb[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(nb[:])
				req := make([]byte, n)
				if _, err := ioReadFull(c, req); err != nil {
					return
				}
				// 粗解析请求里的用户名：找 realm 之后的 cname… 直接在整包里找 u_ 前缀字符串
				user := ""
				for _, cand := range []string{"u_roast", "u_preauth", "u_none"} {
					if bytes.Contains(req, []byte(cand)) {
						user = cand
						break
					}
				}
				var reply []byte
				switch user {
				case "u_roast":
					cipher := make([]byte, 48)
					for i := range cipher {
						cipher[i] = byte(i)
					}
					// AS-REP: [APP 11] seq { pvno[0], msg-type[1]=11, crealm[2], cname[3]{[1]namestring}, enc-part[5]{etype[0],cipher[2]} }
					inner := derSeq(
						derCtx(0, derInt(5)),
						derCtx(1, derInt(11)),
						derCtx(2, derGeneralString("CORP.LOCAL")),
						derCtx(3, derSeq(derCtx(0, derInt(1)), derCtx(1, derSeq(derGeneralString("u_roast"))))),
						derCtx(5, derSeq(derCtx(0, derInt(23)), derCtx(2, derOctet(cipher)))),
					)
					reply = derTLV(0x6B, inner)
				case "u_preauth":
					reply = derTLV(0x7E, derSeq(
						derCtx(0, derInt(5)), derCtx(1, derInt(30)), derCtx(6, derInt(krbErrPreauthRequired))))
				default:
					reply = derTLV(0x7E, derSeq(
						derCtx(0, derInt(5)), derCtx(1, derInt(30)), derCtx(6, derInt(krbErrPrincipalUnknown))))
				}
				out := append(binary.BigEndian.AppendUint32(nil, uint32(len(reply))), reply...)
				_, _ = c.Write(out)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func dumpKDC(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestParseKDCReplyDirect(t *testing.T) {
	// AS-REP roastable
	cipher := make([]byte, 48)
	for i := range cipher {
		cipher[i] = byte(i)
	}
	asrep := derTLV(0x6B, derSeq(
		derCtx(0, derInt(5)),
		derCtx(1, derInt(11)),
		derCtx(2, derGeneralString("CORP.LOCAL")),
		derCtx(3, derSeq(derCtx(0, derInt(1)), derCtx(1, derSeq(derGeneralString("u_roast"))))),
		derCtx(5, derSeq(derCtx(0, derInt(23)), derCtx(2, derOctet(cipher)))),
	))
	oc := parseKDCReply(asrep)
	if oc.Kind != "roastable" || oc.Etype != 23 || oc.Hashcat == "" {
		t.Fatalf("asrep parse: %+v (hex %x)", oc, asrep)
	}
	// KRB-ERROR preauth required
	errRep := derTLV(0x7E, derSeq(
		derCtx(0, derInt(5)), derCtx(1, derInt(30)), derCtx(6, derInt(krbErrPreauthRequired))))
	oc = parseKDCReply(errRep)
	if oc.Kind != "preauth_required" || oc.ErrCode != krbErrPreauthRequired {
		t.Fatalf("error parse: %+v (hex %x)", oc, errRep)
	}
	// KRB-ERROR unknown principal
	errRep = derTLV(0x7E, derSeq(
		derCtx(0, derInt(5)), derCtx(1, derInt(30)), derCtx(6, derInt(krbErrPrincipalUnknown))))
	oc = parseKDCReply(errRep)
	if oc.Kind != "no_such_user" {
		t.Fatalf("unknown parse: %+v", oc)
	}
}

func TestAsrepRoastMockKDC(t *testing.T) {
	host, port, _ := net.SplitHostPort(startMockKDC(t))
	p, _ := strconv.Atoi(port)
	ts := NewToolSet(nil, "")
	in := `{"host":"` + host + `","port":` + fmt.Sprint(p) + `,"realm":"corp.local",
		"users":["u_roast","u_preauth","u_none"]}`
	out := callNetTool[map[string]any](t, ts.asrepRoast(), in)

	roastable, _ := out["roastable"].([]any)
	if len(roastable) != 1 || roastable[0] != "u_roast" {
		t.Fatalf("want roastable=[u_roast], got %v", out["roastable"])
	}
	valid, _ := out["valid_users"].([]any)
	if len(valid) != 1 || valid[0] != "u_preauth" {
		t.Fatalf("want valid_users=[u_preauth], got %v\nresults=%s", out["valid_users"], dumpKDC(out))
	}
	results, _ := out["results"].([]any)
	var hashcat string
	for _, rr := range results {
		rec := rr.(map[string]any)
		oc := rec["outcome"].(map[string]any)
		switch rec["username"] {
		case "u_roast":
			if oc["kind"] != "roastable" || oc["etype"].(float64) != 23 {
				t.Fatalf("bad roast outcome: %v", oc)
			}
			hashcat, _ = oc["hashcat"].(string)
		case "u_preauth":
			if oc["kind"] != "preauth_required" {
				t.Fatalf("bad preauth outcome: %v", oc)
			}
		default:
			if oc["kind"] != "no_such_user" {
				t.Fatalf("bad unknown outcome: %v", oc)
			}
		}
	}
	wantPrefix := "$krb5asrep$23$u_roast@CORP.LOCAL:"
	if !strings.HasPrefix(hashcat, wantPrefix) {
		t.Fatalf("hashcat line should start with %q, got %q", wantPrefix, hashcat)
	}
}

func TestAsrepRoastUnreachable(t *testing.T) {
	ts := NewToolSet(nil, "")
	in := `{"host":"127.0.0.1","port":1,"realm":"X","users":["a"]}`
	res, err := ts.asrepRoast().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil || !res.IsError {
		t.Fatalf("unreachable KDC must be error result, err=%v res=%v", err, res.Flatten())
	}
}

// ---------- smb_check：协议原语 ----------

func TestNTLMType2Parse(t *testing.T) {
	msg := make([]byte, 0)
	msg = append(msg, ntlmSignature...)
	msg = binary.LittleEndian.AppendUint32(msg, 2)
	msg = binary.LittleEndian.AppendUint16(msg, 10) // target len/alloc
	msg = binary.LittleEndian.AppendUint16(msg, 10)
	msg = binary.LittleEndian.AppendUint32(msg, 56) // target offset
	msg = binary.LittleEndian.AppendUint32(msg, 0x8201)
	msg = append(msg, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef) // challenge
	msg = append(msg, make([]byte, 8)...)                             // reserved
	msg = binary.LittleEndian.AppendUint16(msg, 4)                    // ti len
	msg = binary.LittleEndian.AppendUint16(msg, 4)
	msg = binary.LittleEndian.AppendUint32(msg, 52) // ti offset
	msg = binary.LittleEndian.AppendUint32(msg, 0x02000000)
	msg = append(msg, make([]byte, 4)...) // target name payload（offset 56 处占位）
	msg[52], msg[53], msg[54], msg[55] = 0x02, 0x00, 0x04, 0x00
	chal, ti, flags, err := ntlmType2(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !bytes.Equal(chal, []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}) {
		t.Fatalf("bad challenge: %x", chal)
	}
	if flags != 0x8201 {
		t.Fatalf("bad flags: %x", flags)
	}
	if len(ti) != 4 {
		t.Fatalf("bad target info: %x", ti)
	}
	// 非 NTLM 消息必须报错
	if _, _, _, err := ntlmType2([]byte("garbage-data-xyz")); err == nil {
		t.Fatalf("garbage must error")
	}
}

func TestComputeNTLMv2SelfConsistent(t *testing.T) {
	// 独立重算公式锁定行为：ntResp 前 16 字节 = HMAC-MD5(ntlmv2Hash, chal||blob)
	chal := []byte{1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	cc := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
	ti := []byte{0x02, 0x00, 0x04, 0x00}
	ft := uint64(0)
	ntResp, lmResp := computeNTLMv2("User", "Password", "Domain", chal, cc, ti, ft)
	// blob = 01010000 + 00000000 + ft(8) + cc(8) + 00000000 + ti + 00000000
	var blob []byte
	blob = append(blob, 0x01, 0x01, 0x00, 0x00)
	blob = binary.LittleEndian.AppendUint32(blob, 0)
	blob = binary.LittleEndian.AppendUint64(blob, ft)
	blob = append(blob, cc...)
	blob = binary.LittleEndian.AppendUint32(blob, 0)
	blob = append(blob, ti...)
	blob = binary.LittleEndian.AppendUint32(blob, 0)
	wantProof := hmacMD5(hmacMD5(ntHash("Password"), utf16LE("USER"+"DOMAIN")), append(append([]byte{}, chal...), blob...))
	if !bytes.Equal(ntResp[:16], wantProof) {
		t.Fatalf("nt proof mismatch: %x != %x", ntResp[:16], wantProof)
	}
	if !bytes.Equal(ntResp[16:], blob) {
		t.Fatalf("nt blob mismatch")
	}
	wantLM := hmacMD5(hmacMD5(ntHash("Password"), utf16LE("USER"+"DOMAIN")), append(append([]byte{}, chal...), cc...))
	if !bytes.Equal(lmResp[:16], wantLM) || !bytes.Equal(lmResp[16:], cc) {
		t.Fatalf("lm response mismatch")
	}
	// type3 消息头部：NTLMSSP\0 type=3
	t3 := ntlmType3("User", "Password", "Domain", chal, ti)
	if !bytes.HasPrefix(t3, []byte(ntlmSignature)) || binary.LittleEndian.Uint32(t3[8:12]) != 3 {
		t.Fatalf("type3 header malformed")
	}
}

func TestSMBStatusOracleMapping(t *testing.T) {
	verdict := func(st uint32) string {
		switch st {
		case smbStatusSuccess:
			return "ok"
		case smbStatusNoSuchUser:
			return "no_such_user"
		case smbStatusWrongPassword, smbStatusLogonFailure:
			return "wrong_password"
		case smbStatusAccountDisabled:
			return "disabled"
		case smbStatusAccountLockedOut:
			return "locked_out"
		}
		return "other"
	}
	cases := map[uint32]string{
		smbStatusSuccess:          "ok",
		smbStatusNoSuchUser:       "no_such_user",
		smbStatusWrongPassword:    "wrong_password",
		smbStatusLogonFailure:     "wrong_password",
		smbStatusAccountDisabled:  "disabled",
		smbStatusAccountLockedOut: "locked_out",
		0xDEADBE00:                "other",
	}
	for st, want := range cases {
		if got := verdict(st); got != want {
			t.Fatalf("status 0x%08X: want %s got %s", st, want, got)
		}
	}
}

func TestSMBFrameRoundTrip(t *testing.T) {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 9)
	frame := smbHeader(smb2TreeConnect, 0x1122334455667788, 0xAABBCCDD, len(body))
	copy(frame[64:], body)
	wire := smbNetBios(frame)
	n := int(wire[1])<<16 | int(wire[2])<<8 | int(wire[3])
	if n != len(frame) {
		t.Fatalf("netbios length %d != frame %d", n, len(frame))
	}
	f, err := parseSMB2(wire)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if f.command != smb2TreeConnect || f.sessionID != 0x1122334455667788 || f.treeID != 0xAABBCCDD {
		t.Fatalf("roundtrip mismatch: %+v", f)
	}
	if !bytes.Equal(f.body, body) {
		t.Fatalf("body mismatch")
	}
}

// ---------- report（render 层独立单测放 server 包外不合适；此文件聚焦 agent 包） ----------
