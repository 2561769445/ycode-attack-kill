package agent

// 扩展工具组三件套（全部源码自带、纯 Go 标准库，随二进制分发）：
//   subdomain_enum  —— crt.sh 证书透明日志聚合 + DNS 存活验证
//   aliyun_ak_check —— 阿里云 AK/SK 验证（RPC 签名 v1）+ ECS/OSS 资源枚举
//   apk_static      —— jadx 静态分析 + 密钥/接口/URL 自动提取

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

var netNoRedirect = &http.Client{
	Timeout: 60 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func httpGetString(url string, timeout time.Duration) (int, string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36")
	cl := &http.Client{Timeout: timeout}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	return resp.StatusCode, string(b), err
}

// ---------- 1. subdomain_enum ----------

func subdomainEnumTool() actool.CoreTool {
	return writeTool("subdomain_enum",
		"被动子域聚合：crt.sh 证书透明日志（无需 key）穷举子域 + 可选 DNS 解析验证存活。"+
			"输入根域名，输出 {domain,total,all,live,live_total}；live 含解析到的 IP。确认在授权范围内后用 insert_assets 批量入库。",
		obj(map[string]any{
			"domain":  str("根域名，如 example.com（必填）"),
			"resolve": map[string]any{"type": "boolean", "description": "是否 DNS 解析验证存活（默认 true）"},
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain  string `json:"domain"`
				Resolve *bool  `json:"resolve"`
			}
			_ = json.Unmarshal(in, &a)
			a.Domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a.Domain)), "*.")
			if a.Domain == "" || !strings.Contains(a.Domain, ".") {
				return actool.Errorf("domain 必填且须为合法根域名"), nil
			}
			resolve := a.Resolve == nil || *a.Resolve
			suffix := "." + a.Domain
			set := map[string]bool{}
			seenErr := ""
			for _, q := range []string{"%25." + a.Domain, "%." + a.Domain} {
				st, body, err := httpGetString("https://crt.sh/?q="+q+"&output=json", 60*time.Second)
				if err != nil {
					seenErr = err.Error()
					continue
				}
				if st != 200 {
					seenErr = fmt.Sprintf("crt.sh HTTP %d", st)
					continue
				}
				var rows []map[string]any
				if json.Unmarshal([]byte(body), &rows) != nil {
					seenErr = "响应非 JSON"
					continue
				}
				for _, r := range rows {
					nn, _ := r["name"].(string)
					for _, one := range strings.Split(nn, "\n") {
						one = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(one)), "*.")
						if strings.HasSuffix(one, suffix) && one != a.Domain {
							set[one] = true
						}
					}
				}
				seenErr = ""
				break
			}
			all := make([]string, 0, len(set))
			for k := range set {
				all = append(all, k)
			}
			sort.Strings(all)
			out := map[string]any{"domain": a.Domain, "total": len(all), "all": all}
			if resolve && len(all) > 0 {
				resolver := &net.Resolver{PreferGo: true}
				lim := make(chan struct{}, 10)
				var mu sync.Mutex
				var wg sync.WaitGroup
				live := []map[string]any{}
				for _, sub := range all {
					wg.Add(1)
					lim <- struct{}{}
					go func(sub string) {
						defer wg.Done()
						cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
						defer cancel()
						ips, err := resolver.LookupHost(cctx, sub)
						<-lim
						if err != nil || len(ips) == 0 {
							return
						}
						mu.Lock()
						live = append(live, map[string]any{"sub": sub, "ips": ips})
						mu.Unlock()
					}(sub)
				}
				wg.Wait()
				sort.Slice(live, func(i, j int) bool { return live[i]["sub"].(string) < live[j]["sub"].(string) })
				out["live"] = live
				out["live_total"] = len(live)
			}
			if seenErr != "" {
				out["note"] = "crt.sh 查询异常（可重试或换窗口）: " + seenErr
			}
			out["discipline"] = "live 子域确认在授权范围内后用 insert_assets 批量入库交规划者派意图；范围外不入库。"
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// ---------- 2. aliyun_ak_check ----------

func aliPercentEncode(s string) string {
	const hexs = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else if c == ' ' {
			b.WriteString("%20")
		} else {
			b.WriteByte('%')
			b.WriteByte(hexs[c>>4])
			b.WriteByte(hexs[c&0x0F])
		}
	}
	return b.String()
}

func aliSignRPC(secret string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var cq strings.Builder
	for i, k := range keys {
		if i > 0 {
			cq.WriteByte('&')
		}
		cq.WriteString(aliPercentEncode(k))
		cq.WriteByte('=')
		cq.WriteString(aliPercentEncode(params[k]))
	}
	sts := "GET&" + aliPercentEncode("/") + "&" + aliPercentEncode(cq.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func aliBaseParams(ak, action, region, version string) map[string]string {
	nonce := fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	p := map[string]string{
		"AccessKeyId":      ak,
		"Action":           action,
		"Format":           "JSON",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureNonce":   nonce,
		"SignatureVersion": "1.0",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"Version":          version,
	}
	if region != "" {
		p["RegionId"] = region
	}
	return p
}

func aliGet(host string, params map[string]string, secret string) (int, string, error) {
	sig := aliSignRPC(secret, params)
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	qs := make([]string, 0, len(keys)+1)
	for _, k := range keys {
		qs = append(qs, aliPercentEncode(k)+"="+aliPercentEncode(params[k]))
	}
	qs = append(qs, "Signature="+aliPercentEncode(sig))
	url := "https://" + host + "/?" + strings.Join(qs, "&")
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Moonfall-recon/1.0")
	cl := &http.Client{Timeout: 30 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), nil
}

func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func aliyunAKTool() actool.CoreTool {
	return writeTool("aliyun_ak_check",
		"阿里云 AK/SK 有效性验证 + 资源枚举（纯 API 只读）：①STS GetCallerIdentity 验证 AK 真实性；"+
			"②check_ecs=true 枚举 ECS 实例；③check_oss=true 枚举 OSS Bucket。凭据仅在授权任务内取得；结果只报身份 ARN 与资源名。",
		obj(map[string]any{
			"access_key": str("AccessKey ID（必填，LTAI 开头）"),
			"secret_key": str("AccessKey Secret（必填）"),
			"region":     str("区域，默认 cn-hangzhou"),
			"check_ecs":  map[string]any{"type": "boolean", "description": "枚举 ECS 实例（默认 false）"},
			"check_oss":  map[string]any{"type": "boolean", "description": "枚举 OSS Bucket（默认 false）"},
			"max_items":  intp("每类资源返回上限，默认 20"),
		}, "access_key", "secret_key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				AccessKey string `json:"access_key"`
				SecretKey string `json:"secret_key"`
				Region    string `json:"region"`
				CheckECS  bool   `json:"check_ecs"`
				CheckOSS  bool   `json:"check_oss"`
				MaxItems  int    `json:"max_items"`
			}
			_ = json.Unmarshal(in, &a)
			ak := strings.TrimSpace(a.AccessKey)
			sk := strings.TrimSpace(a.SecretKey)
			region := strings.TrimSpace(a.Region)
			if region == "" {
				region = "cn-hangzhou"
			}
			if ak == "" || sk == "" {
				return actool.Errorf("access_key / secret_key 必填"), nil
			}
			if a.MaxItems <= 0 {
				a.MaxItems = 20
			}
			out := map[string]any{"valid": false, "region": region}
			st, body, err := aliGet("sts."+region+".aliyuncs.com", aliBaseParams(ak, "GetCallerIdentity", region, "2015-04-01"), sk)
			if err != nil {
				out["error"] = err.Error()
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			}
			var idn map[string]any
			_ = json.Unmarshal([]byte(body), &idn)
			if st != 200 {
				code, _ := idn["Code"].(string)
				v, ok := map[string]string{
					"InvalidAccessKeyId.NotFound": "AK 不存在（无效凭据）",
					"SignatureDoesNotMatch":       "AK 存在但 SK 不匹配",
				}[code]
				if !ok {
					v = code
				}
				out["verdict"] = v
				out["detail"] = clipStr(body, 300)
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			}
			out["valid"] = true
			out["identity"] = map[string]any{
				"arn": idn["Arn"], "user_id": idn["UserId"], "account_id": idn["AccountId"], "type": idn["IdentityType"],
			}
			if a.CheckECS {
				p := aliBaseParams(ak, "DescribeInstances", region, "2014-05-26")
				p["PageSize"] = strconv.Itoa(a.MaxItems)
				st2, b2, err2 := aliGet("ecs."+region+".aliyuncs.com", p, sk)
				if err2 == nil && st2 == 200 {
					var ecs map[string]any
					_ = json.Unmarshal([]byte(b2), &ecs)
					out["ecs"] = ecs["Instances"]
				} else {
					out["ecs_error"] = fmt.Sprintf("HTTP %d: %s", st2, clipStr(b2, 200))
				}
			}
			if a.CheckOSS {
				date := time.Now().UTC().Format(http.TimeFormat)
				ss := "GET\n\n\n" + date + "\n/"
				mac := hmac.New(sha1.New, []byte(sk))
				mac.Write([]byte(ss))
				sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
				req, err := http.NewRequest("GET", "https://oss-"+region+".aliyuncs.com/", nil)
				if err == nil {
					req.Header.Set("Date", date)
					req.Header.Set("Authorization", "OSS "+ak+":"+sig)
					cl := &http.Client{Timeout: 30 * time.Second}
					resp, err := cl.Do(req)
					if err == nil {
						bd, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
						names := regexp.MustCompile(`<Name>([^<]+)</Name>`).FindAllStringSubmatch(string(bd), -1)
						bl := []string{}
						for _, n := range names {
							bl = append(bl, n[1])
							if len(bl) >= a.MaxItems {
								break
							}
						}
						if resp.StatusCode == 200 {
							out["oss_buckets"] = bl
							out["oss_total"] = len(bl)
						} else {
							out["oss_error"] = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, clipStr(string(bd), 200))
						}
					}
				}
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// ---------- 3. apk_static ----------

var secretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"aliyun_ak", regexp.MustCompile(`LTAI[A-Za-z0-9]{12,24}`)},
	{"aws_ak", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{"jdbc", regexp.MustCompile(`jdbc:(mysql|postgresql|oracle|sqlserver)://[^\s"']{6,120}`)},
	{"api_key_kv", regexp.MustCompile(`(?i)(?:api[_-]?key|app[_-]?secret|access[_-]?key)["']?\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`)},
}
var urlPattern = regexp.MustCompile(`https?://[A-Za-z0-9\.\-]+(?::\d+)?(?:/[A-Za-z0-9\._~%\-;&=\?/#]*)?`)

func jadxResolve() string {
	var cands []string
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "tools", "jadx", "bin", "jadx"))
	}
	cands = append(cands, "/root/ycode/tools/jadx/bin/jadx", "/root/tools/jadx/bin/jadx", "/usr/local/bin/jadx", "/usr/bin/jadx")
	for _, c := range cands {
		if st, e := os.Stat(c); e == nil && !st.IsDir() {
			return c
		}
	}
	if p, e := exec.LookPath("jadx"); e == nil {
		return p
	}
	return ""
}

func apkStaticTool() actool.CoreTool {
	return writeTool("apk_static",
		"APK/IPA/DEX 静态分析（jadx 反编译 + 自动提取）：①硬编码密钥（阿里云/AWS AK、GitHub token、JWT、私钥、JDBC、api_key 键值对）"+
			"②HTTP(S) 接口地址清单（≤200）③扫描概览。jadx 未安装时返回安装指引。密钥结果打码显示，完整值读输出目录对应文件。",
		obj(map[string]any{
			"apk_path":     str("APK/IPA/DEX 文件本地路径（必填，先用文件上传通道传到服务器）"),
			"out_dir":      str("反编译输出目录（可选，默认 /tmp/apk_static_<ts>）"),
			"max_findings": intp("每类发现上限，默认 30"),
		}, "apk_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ApkPath     string `json:"apk_path"`
				OutDir      string `json:"out_dir"`
				MaxFindings int    `json:"max_findings"`
			}
			_ = json.Unmarshal(in, &a)
			a.ApkPath = strings.TrimSpace(a.ApkPath)
			if a.ApkPath == "" {
				return actool.Errorf("apk_path 必填"), nil
			}
			if st, err := os.Stat(a.ApkPath); err != nil || st.IsDir() {
				return actool.Errorf("apk_path 不存在: " + a.ApkPath), nil
			}
			bin := jadxResolve()
			if bin == "" {
				return actool.Errorf("jadx 未安装：apt install jadx（Ubuntu universe 源），或下载 jadx 发行包解压后把 bin/jadx 放到 artex 同目录 tools/jadx/bin/jadx"), nil
			}
			if a.MaxFindings <= 0 {
				a.MaxFindings = 30
			}
			outDir := strings.TrimSpace(a.OutDir)
			if outDir == "" {
				outDir = fmt.Sprintf("/tmp/apk_static_%d", time.Now().UnixNano())
			}
			cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(cctx, bin, "--no-res", "-d", outDir, a.ApkPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				return actool.Errorf("jadx 反编译失败: " + err.Error() + " | " + clipStr(string(out), 200)), nil
			}
			type finding struct {
				Kind  string `json:"kind"`
				File  string `json:"file"`
				Match string `json:"match"`
			}
			sec := map[string][]finding{}
			urlSet := map[string]bool{}
			files := 0
			fpat := regexp.MustCompile(`\.(java|kt|smali|xml|json|properties|yml|txt|conf)$`)
			rel := func(fp string) string {
				if r, e := filepath.Rel(outDir, fp); e == nil {
					return r
				}
				return fp
			}
			_ = filepath.Walk(outDir, func(fp string, fi os.FileInfo, err error) error {
				if err != nil || fi == nil || fi.IsDir() || files > 20000 {
					return nil
				}
				if !fpat.MatchString(fi.Name()) || fi.Size() > 2<<20 {
					return nil
				}
				files++
				data, e2 := os.ReadFile(fp)
				if e2 != nil {
					return nil
				}
				txt := string(data)
				for _, sp := range secretPatterns {
					if len(sec[sp.kind]) >= a.MaxFindings {
						continue
					}
					for _, m := range sp.re.FindAllString(txt, 3) {
						masked := m
						if len(m) > 12 {
							masked = m[:8] + "…" + m[len(m)-4:]
						}
						sec[sp.kind] = append(sec[sp.kind], finding{sp.kind, rel(fp), masked})
						if len(sec[sp.kind]) >= a.MaxFindings {
							break
						}
					}
				}
				for _, u := range urlPattern.FindAllString(txt, 20) {
					urlSet[u] = true
					if len(urlSet) >= 200 {
						break
					}
				}
				return nil
			})
			urlList := make([]string, 0, len(urlSet))
			for u := range urlSet {
				urlList = append(urlList, u)
			}
			sort.Strings(urlList)
			if len(urlList) > 100 {
				urlList = urlList[:100]
			}
			out := map[string]any{
				"out_dir":       outDir,
				"files_scanned": files,
				"secrets":       sec,
				"urls":          urlList,
				"note":          "密钥打码展示；完整值 Read 输出目录对应文件；确认有效的凭据走凭据入库流程。",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
