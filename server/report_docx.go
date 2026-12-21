package server

// YCode 二开：Word 报告导出 —— 每个漏洞的每个步骤都带 HTTP 数据包与 Burp 浅色截图。
// 截图由随包分发的 chrome-headless-shell 对 Burp Repeater 风格 HTML 渲染而成；
// 数据包来自 finding 绑定的证据快照（请求头/响应头 + 正文预览）。

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// ---------- 步骤结构 ----------

// TrafficStep 是一个漏洞下的一个「步骤」：一次绑定的 HTTP 交互。
type TrafficStep struct {
	Index    int
	Method   string
	URL      string
	Status   int
	ReqText  string // 完整数据包文本（头 + 正文预览），用于 Word 正文
	RespText string
	BodyReq  string // 纯正文预览，用于 Burp 截图渲染
	BodyResp string
	PNG      []byte // Burp 浅色截图；为空表示截图不可用（无 chrome 等）
	Err      string // 该步骤处理中的非致命错误说明
}

const docxScreenshotCap = 60 // 单次导出截图上限，超出只给数据包文本

// ---------- 步骤收集 ----------

func (s *Server) collectSteps(ctx context.Context, fs []*db.DBFinding) map[int64][]TrafficStep {
	steps := map[int64][]TrafficStep{}
	shots := 0
	for _, f := range fs {
		if f == nil {
			continue
		}
		ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
		if err != nil || ft == nil || len(ft.Bindings) == 0 {
			continue
		}
		bs := ft.Bindings
		sort.Slice(bs, func(i, j int) bool { return bs[i].Position < bs[j].Position })
		store := s.evidenceStore()
		for i, b := range bs {
			st := TrafficStep{Index: i + 1, Method: b.Snapshot.Method, URL: b.Snapshot.URL, Status: b.Snapshot.Status}
			// 数据包 = 头块 + 正文预览；Body* 只存纯正文给 Burp 截图
			if b.Snapshot.ReqLen > 0 {
				if reqPrev, rerr := readEvidencePreview(store, b.Snapshot, "request", 0, 2048); rerr == nil {
					sep := strings.Index(reqPrev.Content, "\n\n")
					bodyOnly := reqPrev.Content
					if sep >= 0 {
						bodyOnly = reqPrev.Content[sep+2:]
					}
					st.BodyReq = bodyOnly
					st.ReqText = strings.TrimRight(b.Snapshot.ReqHead, "\n") + "\n\n" + bodyOnly
				} else {
					st.Err = "请求正文读取失败: " + rerr.Error()
				}
			}
			if b.Snapshot.RespLen > 0 {
				if respPrev, rerr := readEvidencePreview(store, b.Snapshot, "response", 0, 4096); rerr == nil {
					sep := strings.Index(respPrev.Content, "\n\n")
					bodyOnly := respPrev.Content
					if sep >= 0 {
						bodyOnly = respPrev.Content[sep+2:]
					}
					st.BodyResp = bodyOnly
					st.RespText = strings.TrimRight(b.Snapshot.RespHead, "\n") + "\n\n" + bodyOnly
				} else if st.Err != "" {
					st.Err += "；响应正文读取失败: " + rerr.Error()
				} else {
					st.Err = "响应正文读取失败: " + rerr.Error()
				}
			}
			// Burp 浅色截图（限量）
			if shots < docxScreenshotCap {
				if png, serr := s.burpShot(b.Snapshot, st.BodyReq, st.BodyResp); serr == nil && len(png) > 0 {
					st.PNG = png
					shots++
				} else if serr != nil {
					st.Err = "截图失败: " + serr.Error()
				}
			}
			steps[f.ID] = append(steps[f.ID], st)
		}
	}
	return steps
}

// ---------- Burp 浅色 HTML ----------

var hdrNameRe = regexp.MustCompile(`^([A-Za-z0-9-]+):(.*)$`)

func escapeHTMLText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// 渲染请求行与头块（浅色语法配色）
func renderReqHead(head, method, path, ver string) string {
	var sb strings.Builder
	sb.WriteString(`<span class="method">` + escapeHTMLText(method) + `</span> <span class="path">` + escapeHTMLText(path) + `</span> <span class="ver">` + escapeHTMLText(ver) + `</span>` + "\n")
	norm := strings.ReplaceAll(head, "\r\n", "\n")
	norm = strings.TrimPrefix(norm, method+" "+path+" "+ver+"\n")
	for _, line := range strings.Split(norm, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if m := hdrNameRe.FindStringSubmatch(line); m != nil {
			sb.WriteString(`<span class="hdr-n">` + escapeHTMLText(m[1]) + `</span>:` + escapeHTMLText(m[2]) + "\n")
		} else {
			sb.WriteString(escapeHTMLText(line) + "\n")
		}
	}
	return sb.String()
}

func renderRespHead(head string, status int) string {
	cls := "status-ok"
	if status >= 400 {
		cls = "status-err"
	}
	var sb strings.Builder
	sb.WriteString(`<span class="` + cls + `">HTTP/1.1 ` + strconv.Itoa(status) + `</span>` + "\n")
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "HTTP/") {
			continue
		}
		if m := hdrNameRe.FindStringSubmatch(line); m != nil {
			sb.WriteString(`<span class="hdr-n">` + escapeHTMLText(m[1]) + `</span>:` + escapeHTMLText(m[2]) + "\n")
		} else {
			sb.WriteString(escapeHTMLText(line) + "\n")
		}
	}
	return sb.String()
}

func burpLightHTML(title, method, rawURL string, status int, reqHead, reqBody, respHead, respBody string) string {
	// 请求行拆解
	path, ver := "/", "HTTP/1.1"
	if parts := strings.SplitN(strings.ReplaceAll(reqHead, "\r\n", "\n"), "\n", 3); len(parts) > 0 {
		fs := strings.Fields(parts[0])
		if len(fs) >= 2 {
			path = fs[1]
		}
		if len(fs) >= 3 {
			ver = fs[2]
		}
	}
	return `<!doctype html><html><head><meta charset="utf-8"><style>
body{margin:0;background:#dfe3ea;font:13px/1.5 "DejaVu Sans Mono","Consolas","Courier New",monospace;color:#1c2733}
.win{margin:14px;border:1px solid #9aa2b1;border-radius:8px;overflow:hidden;box-shadow:0 2px 6px rgba(30,40,60,.18)}
.titlebar{background:#414756;color:#f2f4f8;font-family:"Segoe UI",Arial,sans-serif;font-size:15px;font-weight:600;padding:9px 16px}
.tabs{background:#cdd2dd;padding:8px 14px 0;font-family:"Segoe UI",Arial,sans-serif}
.tab{display:inline-block;background:#f7f8fa;border:1px solid #9aa2b1;border-bottom:none;border-radius:6px 6px 0 0;padding:6px 22px;font-weight:700;color:#2d3540}
.meta{font-family:"Segoe UI",Arial,sans-serif;font-size:12px;color:#4a5568;padding:8px 14px;background:#eef0f4;border-bottom:1px solid #c3c9d4;word-break:break-all}
.pane{background:#fdfdfe;border-top:1px solid #c3c9d4;padding:12px 16px;white-space:pre-wrap;word-break:break-all;min-height:60px}
.label{font-family:"Segoe UI",Arial,sans-serif;font-weight:700;font-size:12px;color:#5b6472;background:#eef0f4;padding:6px 14px;border-top:1px solid #c3c9d4}
.method{color:#c0392b;font-weight:700}.path{color:#1a5276;font-weight:600}.ver{color:#7f8c8d}
.hdr-n{color:#1155cc;font-weight:600}.hdr-v{color:#2f3640}
.status-ok{color:#1e8449;font-weight:700}.status-err{color:#c0392b;font-weight:700}
.body-h{color:#6e7686}
</style></head><body>
<div class="win"><div class="titlebar">Burp Suite — Repeater</div>
<div class="tabs"><span class="tab">` + escapeHTMLText(title) + `</span></div>
<div class="meta">目标: ` + escapeHTMLText(rawURL) + `</div>
<div class="label">请求 (Request)</div>
<div class="pane">` + renderReqHead(reqHead, method, path, ver) + (func() string {
		if strings.TrimSpace(reqBody) != "" {
			return "\n" + `<span class="body-h">— 请求正文 —</span>` + "\n" + escapeHTMLText(reqBody)
		}
		return ""
	})() + `</div>
<div class="label">响应 (Response)</div>
<div class="pane">` + renderRespHead(respHead, status) + (func() string {
		if strings.TrimSpace(respBody) != "" {
			return "\n" + `<span class="body-h">— 响应正文 —</span>` + "\n" + escapeHTMLText(respBody)
		}
		return ""
	})() + `</div>
</div></body></html>`
}

// ---------- chrome 截图 ----------

func (s *Server) resolveReportChrome() string {
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		for _, p := range []string{
			filepath.Join(base, "browser", "chrome-headless-shell.exe"),
			filepath.Join(base, "browser", "chrome-headless-shell"),
		} {
			if _, e := os.Stat(p); e == nil {
				return p
			}
		}
	}
	for _, p := range []string{
		"/root/ycode/browser/chrome-headless-shell-linux64/chrome-headless-shell",
		"/root/ycode/browser/chrome-headless-shell",
	} {
		if _, e := os.Stat(p); e == nil {
			return p
		}
	}
	if p, e := exec.LookPath("chrome-headless-shell"); e == nil {
		return p
	}
	if p, e := exec.LookPath("chromium"); e == nil {
		return p
	}
	return ""
}

func (s *Server) burpShot(snap db.TrafficEvidenceSnapshot, reqBody, respBody string) ([]byte, error) {
	chrome := s.resolveReportChrome()
	if chrome == "" {
		return nil, fmt.Errorf("chrome-headless-shell 不可用")
	}
	dir, err := os.MkdirTemp("", "artex-burp-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	htmlPath := filepath.Join(dir, "burp.html")
	pngPath := filepath.Join(dir, "shot.png")
	html := burpLightHTML("Repeater", snap.Method, snap.URL, snap.Status, snap.ReqHead, reqBody, snap.RespHead, respBody)
	if err := os.WriteFile(htmlPath, []byte(html), 0o644); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, chrome,
		"--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
		"--screenshot="+pngPath, "--window-size=1200,900",
		"file://"+filepath.ToSlash(htmlPath))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(pngPath)
}

// ---------- 最小 DOCX 生成器（纯标准库） ----------

type docxB struct {
	body   strings.Builder
	media  [][]byte
	rels   []string
	nextID int
}

func (b *docxB) esc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func (b *docxB) para(style, inner string) {
	if style != "" {
		b.body.WriteString(`<w:p><w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>` + inner + `</w:p>`)
	} else {
		b.body.WriteString(`<w:p>` + inner + `</w:p>`)
	}
}

func (b *docxB) textRun(text string) string {
	var sb strings.Builder
	for _, line := range strings.Split(text, "\n") {
		sb.WriteString(`<w:t xml:space="preserve">` + b.esc(line) + `</w:t><w:br/>`)
	}
	return sb.String()
}

func (b *docxB) h1(text string) {
	b.para("Heading1", `<w:r><w:t xml:space="preserve">`+b.esc(text)+`</w:t></w:r>`)
}
func (b *docxB) h2(text string) {
	b.para("Heading2", `<w:r><w:t xml:space="preserve">`+b.esc(text)+`</w:t></w:r>`)
}
func (b *docxB) h3(text string) {
	b.para("Heading3", `<w:r><w:t xml:space="preserve">`+b.esc(text)+`</w:t></w:r>`)
}
func (b *docxB) p(text string) {
	b.para("", `<w:r><w:t xml:space="preserve">`+b.esc(text)+`</w:t></w:r>`)
}

func (b *docxB) paraRaw(style, inner string) {
	if style != "" {
		b.body.WriteString(`<w:p><w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>` + inner + `</w:p>`)
	} else {
		b.body.WriteString(`<w:p>` + inner + `</w:p>`)
	}
}
func (b *docxB) code(text string) {
	b.para("CodeBlock", `<w:r><w:t xml:space="preserve">`+b.esc(strings.TrimRight(text, "\n"))+`</w:t></w:r>`)
}

func pngSize(png []byte) (int, int, bool) {
	if len(png) < 24 || string(png[:8]) != "\x89PNG\r\n\x1a\n" {
		return 0, 0, false
	}
	w := int(binary.BigEndian.Uint32(png[16:20]))
	h := int(binary.BigEndian.Uint32(png[20:24]))
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

func (b *docxB) img(png []byte) {
	w, h, ok := pngSize(png)
	if !ok {
		return
	}
	b.nextID++
	rid := fmt.Sprintf("rIdImg%d", len(b.media)+1)
	fn := fmt.Sprintf("image%d.png", len(b.media)+1)
	b.media = append(b.media, png)
	b.rels = append(b.rels, fmt.Sprintf(`<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/%s"/>`, rid, fn))
	const maxW = 5760000 // 6.0 英寸
	cx, cy := w*9525, h*9525
	if cx > maxW {
		cy = int(float64(cy) * float64(maxW) / float64(cx))
		cx = maxW
	}
	drawing := fmt.Sprintf(`<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="%d" cy="%d"/><wp:docPr id="%d" name="Picture%d"/><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="%d" name="Picture%d"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="%s"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="%d" cy="%d"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>`,
		cx, cy, b.nextID, len(b.media), b.nextID, len(b.media), rid, cx, cy)
	b.para("", drawing)
}

func (b *docxB) build() []byte {
	var rels strings.Builder
	for _, r := range b.rels {
		rels.WriteString(r)
	}
	ct := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>`
	relsXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`
	docRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` + rels.String() + `</Relationships>`
	styles := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="等线"/><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:styleId="Normal" w:default="1"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:pPr><w:jc w:val="center"/><w:spacing w:after="400"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="黑体"/><w:b/><w:sz w:val="56"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:outlineLvl w:val="0"/><w:spacing w:before="360" w:after="160"/></w:pPr><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="黑体"/><w:b/><w:sz w:val="36"/><w:color w:val="1F3864"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:pPr><w:outlineLvl w:val="1"/><w:spacing w:before="280" w:after="120"/></w:pPr><w:rPr><w:rFonts w:eastAsia="黑体"/><w:b/><w:sz w:val="30"/><w:color w:val="2E5395"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:pPr><w:outlineLvl w:val="2"/><w:spacing w:before="200" w:after="100"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/><w:basedOn w:val="Normal"/><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/><w:spacing w:after="60"/><w:pBdr><w:top w:val="single" w:sz="4" w:color="D0D0D0"/><w:left w:val="single" w:sz="4" w:color="D0D0D0"/><w:bottom w:val="single" w:sz="4" w:color="D0D0D0"/><w:right w:val="single" w:sz="4" w:color="D0D0D0"/></w:pBdr></w:pPr><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="18"/></w:rPr></w:style></w:styles>`
	document := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:body>` + b.body.String() + `<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1200" w:bottom="1440" w:left="1200"/></w:sectPr></w:body></w:document>`

	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	must := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err == nil {
			_, _ = w.Write(data)
		}
	}
	must("[Content_Types].xml", []byte(ct))
	must("_rels/.rels", []byte(relsXML))
	must("word/document.xml", []byte(document))
	must("word/_rels/document.xml.rels", []byte(docRels))
	must("word/styles.xml", []byte(styles))
	for i, png := range b.media {
		must(fmt.Sprintf("word/media/image%d.png", i+1), png)
	}
	zw.Close()
	return buf.Bytes()
}

// ---------- Word 报告组装 ----------

func sevCN(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "信息"
	}
	return s
}

var severities = []string{"critical", "high", "medium", "low", "info"}

func severityOrder(s string) int {
	for i, v := range severities {
		if strings.EqualFold(s, v) {
			return i
		}
	}
	return len(severities)
}

// PentestDocx 把报告组装为 Word（每个漏洞的每个步骤都带数据包与 Burp 截图）。
// steps: findingID → 该漏洞的已验证交互步骤；缺少步骤的漏洞只输出证据文本段。
func PentestDocx(in report.ReportInput, steps map[int64][]TrafficStep) []byte {
	b := &docxB{}
	gen := in.GeneratedAt.Format("2006-01-02 15:04")

	// 封面
	b.para("Title", `<w:r><w:t xml:space="preserve">`+b.esc(in.Title)+`</w:t></w:r>`)
	b.paraRaw("", `<w:r><w:t xml:space="preserve">任务：`+b.esc(in.TaskName)+`</w:t></w:r>`)
	if in.TaskDesc != "" {
		b.paraRaw("", `<w:r><w:t xml:space="preserve">授权范围：`+b.esc(in.TaskDesc)+`</w:t></w:r>`)
	}
	if in.Goal != "" {
		b.paraRaw("", `<w:r><w:t xml:space="preserve">目标：`+b.esc(in.Goal)+`</w:t></w:r>`)
	}
	b.paraRaw("", `<w:r><w:t xml:space="preserve">报告生成时间：`+b.esc(gen)+`</w:t></w:r>`)

	// 排序：严重程度 → 时间
	fs := in.Findings
	sort.SliceStable(fs, func(i, j int) bool {
		if severityOrder(fs[i].Severity) != severityOrder(fs[j].Severity) {
			return severityOrder(fs[i].Severity) < severityOrder(fs[j].Severity)
		}
		return fs[i].ID < fs[j].ID
	})

	// 摘要
	b.h1("一、发现统计")
	b.p(fmt.Sprintf("共 %d 个发现。", len(fs)))
	for _, sv := range severities {
		n := 0
		for _, f := range fs {
			if strings.EqualFold(f.Severity, sv) {
				n++
			}
		}
		if n > 0 {
			b.p("· " + sevCN(sv) + "：" + strconv.Itoa(n) + " 个")
		}
	}

	// 资产清单
	if len(in.Assets) > 0 {
		b.h1("二、资产清单")
		for _, a := range in.Assets {
			line := "· [" + a.Type + "] " + a.Label
			if a.Detail != "" {
				line += " — " + a.Detail
			}
			b.p(line)
		}
	}

	// 逐漏洞详情 + 每一步数据包与截图
	b.h1("三、漏洞详情与验证过程")
	if len(fs) == 0 {
		b.p("（无发现）")
	}
	num := 0
	for _, f := range fs {
		num++
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		b.h2(fmt.Sprintf("3.%d %s — %s", num, sevCN(f.Severity), title))
		b.p("漏洞类型：" + f.VulnClass)
		if f.Summary != "" {
			b.p("概述：" + f.Summary)
		}
		steps := steps[f.ID]
		if len(steps) == 0 {
			b.h3("验证过程")
			if f.Evidence != "" {
				b.code(f.Evidence)
			} else {
				b.p("（该发现未绑定 HTTP 交互步骤）")
			}
			continue
		}
		b.h3("验证步骤（每步含数据包与 Burp 截图）")
		for _, st := range steps {
			b.h3(fmt.Sprintf("步骤 %d：%s %s", st.Index, st.Method, st.URL))
			if st.Status > 0 {
				b.p("响应状态：" + strconv.Itoa(st.Status))
			}
			if st.Err != "" {
				b.p("（备注：" + st.Err + "）")
			}
			if len(st.PNG) > 0 {
				b.img(st.PNG)
			}
			if st.ReqText != "" {
				b.p("HTTP 请求：")
				b.code(st.packetReq())
			}
			if st.RespText != "" {
				b.p("HTTP 响应：")
				b.code(st.packetResp())
			}
		}
		if f.Evidence != "" && len(steps) == 0 {
			b.code(f.Evidence)
		}
	}

	// 修复建议汇总
	b.h1("四、修复建议汇总")
	num = 0
	for _, f := range fs {
		num++
		title := f.Name
		if title == "" {
			title = f.VulnClass
		}
		b.p(fmt.Sprintf("%d. %s — %s", num, title, sevCN(f.Severity)))
	}
	b.p("（各项修复建议见对应漏洞详情章节；通用建议：最小权限、参数化查询、输入校验、凭据轮换与日志监控。）")

	return b.build()
}

// packetReq / packetResp：数据包文本（头 + 正文预览）
func (st TrafficStep) packetReq() string {
	if st.ReqText != "" {
		return st.ReqText
	}
	return ""
}

func (st TrafficStep) packetResp() string {
	if st.RespText != "" {
		return st.RespText
	}
	return ""
}
