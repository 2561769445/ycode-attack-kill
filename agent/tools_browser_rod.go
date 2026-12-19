package agent

// 无头浏览器工具（rod/CDP v0.116）——补 JS 渲染/登录表单/验证码交互/截图面。
// 浏览器二进制解析顺序：exe同目录 browser/chrome-headless-shell（发布包自带）
// → /root/ycode/browser/ → 系统 chromium/chrome → PATH。都没有时返回带指引的错误。
// 动作协议：url + actions[]（goto/click/fill/eval/wait/wait_selector），与 http 工具同风格。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func resolveBrowserBin() string {
	var cands []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		cands = append(cands,
			filepath.Join(dir, "browser", "chrome-headless-shell"),
			filepath.Join(dir, "browser", "chrome", "chrome"),
		)
	}
	cands = append(cands,
		"/root/ycode/browser/chrome-headless-shell",
		"/usr/bin/chromium", "/usr/bin/chromium-browser",
		"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
	)
	for _, c := range cands {
		if st, e := os.Stat(c); e == nil && !st.IsDir() {
			return c
		}
	}
	if p, e := exec.LookPath("chromium"); e == nil {
		return p
	}
	if p, e := exec.LookPath("google-chrome"); e == nil {
		return p
	}
	return ""
}

// BrowserTool is the CDP headless-browser tool (rod v0.116). Registered for
// worker + planner; the browser binary is resolved at call time, so bundling
// the browser into the release dir needs no rebuild.
func (t *ToolSet) BrowserTool() actool.CoreTool {
	return writeTool("browser",
		"无头浏览器（真实 Chrome CDP）：打开 URL 等 JS 渲染完再取正文/表单/链接/Cookie，可逐步 click/fill/eval。登录表单、验证码后的页面、SPA 站点、http 工具看不到的内容用这个。"+
			"actions 步骤数组按序执行：{act:'goto'|'click'|'fill'|'eval'|'wait'|'wait_selector', selector:CSS选择器, value:要填的值, url:跳转地址, js:页面内执行的JS, wait_ms:毫秒}。"+
			"例（登录）：[{act:'fill',selector:'#username',value:'u'},{act:'fill',selector:'#password',value:'p'},{act:'click',selector:'button[type=submit]'}]。",
		obj(map[string]any{
			"url":            str("目标 URL（必填）"),
			"actions":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "动作步骤数组（可选）"},
			"wait_ms":        intp("goto 后渲染等待毫秒，默认 1500"),
			"max_text_chars": intp("返回正文上限，默认 4000"),
			"screenshot":     map[string]any{"type": "boolean", "description": "截图保存到工作目录"},
			"proxy":          str("代理 http://IP:PORT（可空）"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL          string           `json:"url"`
				Actions      []map[string]any `json:"actions"`
				WaitMs       int              `json:"wait_ms"`
				MaxTextChars int              `json:"max_text_chars"`
				Screenshot   bool             `json:"screenshot"`
				Proxy        string           `json:"proxy"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url 必填"), nil
			}
			bin := resolveBrowserBin()
			if bin == "" {
				return actool.Errorf("浏览器未就绪：未找到 chrome-headless-shell/chromium。请把 chrome-headless-shell 放到 artex 同目录 browser/ 下（发布包自带），或在系统安装 chromium"), nil
			}
			if a.MaxTextChars <= 0 {
				a.MaxTextChars = 4000
			}
			if a.WaitMs <= 0 {
				a.WaitMs = 1500
			}
			errs := []string{}
			stepsDone := 0
			result := map[string]any{"target": a.URL, "browser_bin": bin, "steps_done": 0, "errors": errs}

			err := func() error {
				l := launcher.New().Bin(bin).Headless(true).Set("no-sandbox").Set("disable-dev-shm-usage").Set("disable-gpu")
				if strings.TrimSpace(a.Proxy) != "" {
					l = l.Proxy(a.Proxy)
				}
				u, err := l.Launch()
				if err != nil {
					return fmt.Errorf("launch: %w", err)
				}
				brow := rod.New().ControlURL(u).Timeout(150 * time.Second)
				if err := brow.Connect(); err != nil {
					return fmt.Errorf("connect: %w", err)
				}
				defer brow.Close()
				page, err := brow.Page(proto.TargetCreateTarget{URL: a.URL})
				if err != nil {
					return fmt.Errorf("open page: %w", err)
				}
				_ = page.WaitStable(time.Duration(a.WaitMs) * time.Millisecond)

				for i, st := range a.Actions {
					act, _ := st["act"].(string)
					sel, _ := st["selector"].(string)
					val, _ := st["value"].(string)
					jsv, _ := st["js"].(string)
					stepWait := 800
					if w, ok := st["wait_ms"].(float64); ok && w > 0 {
						stepWait = int(w)
					}
					switch act {
					case "goto":
						u2, _ := st["url"].(string)
						if u2 == "" {
							errs = append(errs, fmt.Sprintf("step%d: goto 缺 url", i))
							continue
						}
						if err := page.Navigate(u2); err != nil {
							errs = append(errs, fmt.Sprintf("step%d goto: %v", i, err))
							continue
						}
						_ = page.WaitStable(time.Duration(stepWait) * time.Millisecond)
					case "click":
						if sel == "" {
							errs = append(errs, fmt.Sprintf("step%d click: 缺 selector", i))
							continue
						}
						cexpr := fmt.Sprintf("(function(){var e=document.querySelector(%q); if(!e) return 'nf'; e.click(); return 'ok';})()", sel)
						res, err := page.Evaluate(rod.Eval(cexpr))
						clicked := false
						if err == nil && res != nil {
							var v string
							if e2 := res.Value.Unmarshal(&v); e2 == nil && v == "ok" {
								clicked = true
							}
						}
						if !clicked {
							errs = append(errs, fmt.Sprintf("step%d click: 元素未找到或点击失败", i))
							continue
						}
						_ = page.WaitStable(time.Duration(stepWait) * time.Millisecond)
					case "fill":
						if sel == "" {
							errs = append(errs, fmt.Sprintf("step%d fill: 缺 selector", i))
							continue
						}
						el, err := page.Element(sel)
						if err != nil {
							errs = append(errs, fmt.Sprintf("step%d fill: %v", i, err))
							continue
						}
						if err := el.Input(val); err != nil {
							errs = append(errs, fmt.Sprintf("step%d fill: %v", i, err))
							continue
						}
					case "eval":
						if strings.TrimSpace(jsv) == "" {
							errs = append(errs, fmt.Sprintf("step%d eval: 缺 js", i))
							continue
						}
						res, err := page.Evaluate(rod.Eval(jsv))
						if err != nil {
							errs = append(errs, fmt.Sprintf("step%d eval: %v", i, err))
							continue
						}
						if res != nil {
							var v any
							if e2 := res.Value.Unmarshal(&v); e2 == nil {
								result["eval_result"] = v
							}
						}
					case "wait":
						time.Sleep(time.Duration(stepWait) * time.Millisecond)
					case "wait_selector":
						if _, err := page.Element(sel); err != nil {
							errs = append(errs, fmt.Sprintf("step%d wait_selector: %v", i, err))
							continue
						}
					default:
						errs = append(errs, fmt.Sprintf("step%d: 未知 act %q", i, act))
						continue
					}
					stepsDone++
				}

				expr := fmt.Sprintf(`JSON.stringify({final_url: location.href, title: document.title, text: (document.body?document.body.innerText:'').slice(0,%d), forms: Array.from(document.forms).slice(0,10).map(f=>({action:f.action,method:f.method,inputs:Array.from(f.elements).slice(0,20).map(e=>(e.name||'?')+':'+e.type)})), links: Array.from(document.links).slice(0,40).map(a=>a.href)})`, a.MaxTextChars)
				if res, err := page.Evaluate(rod.Eval(expr)); err == nil && res != nil {
					var v any
					if e2 := res.Value.Unmarshal(&v); e2 == nil {
						if m, ok := v.(map[string]any); ok {
							for k, vv := range m {
								result[k] = vv
							}
						}
					}
				}
				if a.Screenshot {
					if buf, err := page.Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng}); err == nil {
						fp := filepath.Join(os.TempDir(), fmt.Sprintf("browser_shot_%d.png", time.Now().UnixNano()))
						if err := os.WriteFile(fp, buf, 0o600); err == nil {
							result["screenshot"] = fp
						}
					}
				}
				if cookies, err := page.Cookies([]string{}); err == nil {
					cc := make([]map[string]any, 0, len(cookies))
					for _, ck := range cookies {
						cc = append(cc, map[string]any{"name": ck.Name, "value": ck.Value, "domain": ck.Domain, "path": ck.Path})
						if len(cc) >= 30 {
							break
						}
					}
					result["cookies"] = cc
				}
				return nil
			}()
			if err != nil {
				errs = append(errs, err.Error())
			}
			result["steps_done"] = stepsDone
			result["errors"] = errs
			out, _ := json.Marshal(result)
			return actool.Text(string(out)), nil
		})
}
