package agent

// 测绘平台（网络空间测绘）配置与查询工具：FOFA / 鹰图 Hunter / 360 Quake / ZoomEye。
// 配置由 server 设置页写入 settings.cyberspace_config（JSON），经 SetCyberspaceConfig
// 推给 agent 包级持有器；未启用的平台直接拒绝查询。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// ---- 配置持有器 ----

type CyberPlatform struct {
	Enabled bool   `json:"enabled"`
	Email   string `json:"email,omitempty"` // FOFA 需要
	Key     string `json:"key"`
}

type CyberspaceConfig struct {
	FOFA    CyberPlatform `json:"fofa"`
	Hunter  CyberPlatform `json:"hunter"`
	Quake   CyberPlatform `json:"quake"`
	ZoomEye CyberPlatform `json:"zoomeye"`
}

var cyberspaceCfg atomic.Value // string

func SetCyberspaceConfig(cfgJSON string) {
	cyberspaceCfg.Store(cfgJSON)
}

func getCyberspaceConfig() CyberspaceConfig {
	var cfg CyberspaceConfig
	if v, ok := cyberspaceCfg.Load().(string); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &cfg)
	}
	return cfg
}

// ---- HTTP ----

func cyberGet(url string, headers [][2]string, timeout time.Duration) (int, string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(b), nil
}

func cyberPostJSON(url string, headers [][2]string, body string, timeout time.Duration) (int, string, error) {
	req, err := http.NewRequest("POST", url, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(b), nil
}

// ---- 各平台查询 ----

func cyberFOFA(email, key, query string, size int) map[string]any {
	out := map[string]any{"platform": "fofa"}
	qb := base64.StdEncoding.EncodeToString([]byte(query))
	u := fmt.Sprintf("https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&size=%d&fields=host,ip,port,title,domain,protocol",
		url.QueryEscape(email), url.QueryEscape(key), url.QueryEscape(qb), size)
	_, body, err := cyberGet(u, nil, 30*time.Second)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		Error   bool    `json:"error"`
		ErrMsg  string  `json:"errmsg"`
		Size    int     `json:"size"`
		Results [][]any `json:"results"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil {
		out["error"] = "响应解析失败"
		out["detail"] = fmt.Sprintf("%.300s", body)
		return out
	}
	if resp.Error {
		out["error"] = resp.ErrMsg
		return out
	}
	rows := []map[string]any{}
	fields := []string{"host", "ip", "port", "title", "domain", "protocol"}
	for _, r := range resp.Results {
		row := map[string]any{}
		for i, f := range fields {
			if i < len(r) {
				row[f] = r[i]
			}
		}
		rows = append(rows, row)
	}
	out["valid"] = true
	out["total"] = resp.Size
	out["results"] = rows
	return out
}

func cyberHunter(key, query string, size int) map[string]any {
	out := map[string]any{"platform": "hunter"}
	qb := base64.StdEncoding.EncodeToString([]byte(query))
	u := fmt.Sprintf("https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=1&page_size=%d&is_web=3",
		url.QueryEscape(key), url.QueryEscape(qb), size)
	_, body, err := cyberGet(u, nil, 30*time.Second)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			Total int `json:"total"`
			Arr   []struct {
				URL      string `json:"url"`
				IP       string `json:"ip"`
				Port     int    `json:"port"`
				Domain   string `json:"domain"`
				WebTitle string `json:"web_title"`
			} `json:"arr"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil {
		out["error"] = "响应解析失败"
		out["detail"] = fmt.Sprintf("%.300s", body)
		return out
	}
	if resp.Code != 0 {
		out["error"] = fmt.Sprintf("code=%d %s", resp.Code, resp.Msg)
		return out
	}
	rows := []map[string]any{}
	for _, a := range resp.Data.Arr {
		rows = append(rows, map[string]any{
			"url": a.URL, "ip": a.IP, "port": a.Port, "domain": a.Domain, "title": a.WebTitle,
		})
	}
	out["valid"] = true
	out["total"] = resp.Data.Total
	out["results"] = rows
	return out
}

func cyberQuake(key, query string, size int) map[string]any {
	out := map[string]any{"platform": "quake"}
	body := fmt.Sprintf(`{"query":"%s","start":0,"limit":%d}`, strings.ReplaceAll(query, `"`, `\"`), size)
	_, body, err := cyberPostJSON("https://quake.360.net/api/v3/search/quake_service",
		[][2]string{{"X-QuakeToken", key}}, body, 30*time.Second)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    []struct {
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Hostname string `json:"hostname"`
			Service  struct {
				Name string `json:"name"`
			} `json:"service"`
		} `json:"data"`
		Meta struct {
			Total int `json:"total"`
		} `json:"meta"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil {
		out["error"] = "响应解析失败"
		out["detail"] = fmt.Sprintf("%.300s", body)
		return out
	}
	if resp.Code != 0 {
		out["error"] = fmt.Sprintf("code=%d %s", resp.Code, resp.Message)
		return out
	}
	rows := []map[string]any{}
	for _, d := range resp.Data {
		rows = append(rows, map[string]any{
			"ip": d.IP, "port": d.Port, "hostname": d.Hostname, "service": d.Service.Name,
		})
	}
	out["valid"] = true
	out["total"] = resp.Meta.Total
	out["results"] = rows
	return out
}

func cyberZoomEye(key, query string, size int) map[string]any {
	out := map[string]any{"platform": "zoomeye"}
	u := fmt.Sprintf("https://api.zoomeye.hk/host/search?query=%s&page=1&size=%d", url.QueryEscape(query), size)
	_, body, err := cyberGet(u, [][2]string{{"API-KEY", key}}, 30*time.Second)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Matches []struct {
			Site      string   `json:"site"`
			IP        string   `json:"ip"`
			Port      int      `json:"port"`
			Hostnames []string `json:"hostnames"`
		} `json:"matches"`
		Total int `json:"total"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil {
		out["error"] = "响应解析失败"
		out["detail"] = fmt.Sprintf("%.300s", body)
		return out
	}
	if resp.Code != 0 {
		out["error"] = fmt.Sprintf("code=%d %s", resp.Code, resp.Message)
		return out
	}
	rows := []map[string]any{}
	for _, m := range resp.Matches {
		rows = append(rows, map[string]any{
			"site": m.Site, "ip": m.IP, "port": m.Port, "hostname": strings.Join(m.Hostnames, ","),
		})
	}
	out["valid"] = true
	out["total"] = resp.Total
	out["results"] = rows
	return out
}

// ---- 工具 ----

func cyberspaceReconTool() actool.CoreTool {
	return writeTool("cyberspace_recon",
		"网络空间测绘平台查询（FOFA/鹰图 Hunter/360 Quake/ZoomEye）：授权范围内资产测绘、子域与指纹收集。"+
			"查询语法为各平台原生语法（FOFA 如 domain=\"example.com\"；Hunter 如 ip.port=\"80\" && domain.suffix=\".example.com\"；"+
			"Quake 如 domain:\"example.com\"；ZoomEye 如 hostname:\"example.com\"）。平台需在 设置→测绘平台 中配置并开启，"+
			"未启用的平台会拒绝查询。key 仅在授权任务内使用，结果只含资产标识信息。",
		obj(map[string]any{
			"platform": map[string]any{"type": "string", "description": "测绘平台：fofa | hunter | quake | zoomeye",
				"enum": []string{"fofa", "hunter", "quake", "zoomeye"}},
			"query":     str("平台原生语法查询串（必填）"),
			"max_items": intp("返回上限，默认 20，最大 100"),
		}, "platform", "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Platform string `json:"platform"`
				Query    string `json:"query"`
				MaxItems int    `json:"max_items"`
			}
			_ = json.Unmarshal(in, &a)
			platform := strings.ToLower(strings.TrimSpace(a.Platform))
			query := strings.TrimSpace(a.Query)
			if platform == "" || query == "" {
				return actool.Errorf("platform / query 必填"), nil
			}
			if a.MaxItems <= 0 {
				a.MaxItems = 20
			}
			if a.MaxItems > 100 {
				a.MaxItems = 100
			}
			cfg := getCyberspaceConfig()
			var pc CyberPlatform
			var known bool
			switch platform {
			case "fofa":
				pc, known = cfg.FOFA, true
			case "hunter":
				pc, known = cfg.Hunter, true
			case "quake":
				pc, known = cfg.Quake, true
			case "zoomeye":
				pc, known = cfg.ZoomEye, true
			}
			if !known {
				return actool.Errorf("未知平台：" + platform), nil
			}
			if !pc.Enabled {
				return actool.Errorf(fmt.Sprintf("测绘平台 %s 未启用（设置 → 测绘平台 中开启）", platform)), nil
			}
			var out map[string]any
			switch platform {
			case "fofa":
				out = cyberFOFA(pc.Email, pc.Key, query, a.MaxItems)
			case "hunter":
				out = cyberHunter(pc.Key, query, a.MaxItems)
			case "quake":
				out = cyberQuake(pc.Key, query, a.MaxItems)
			case "zoomeye":
				out = cyberZoomEye(pc.Key, query, a.MaxItems)
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
