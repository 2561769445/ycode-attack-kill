// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to a dev-ish value for local
// builds; the suffix marks this fork so the self-updater (which only
// understands plain vMAJOR.MINOR.PATCH and refuses suffixed versions) never
// overwrites the fork with an upstream ARTEX release binary.
var version = "0.3.23-yueluo"

const banner = `
  *        .    *      月落  YUELuo      *   .
        *          .        .        *
   .        __       *   .      .
        . /  \\   *     .   *        .
   *     \\   \\  .    月出而作 · 月落而息
     .    /   /    *  自主渗透测试系统
        _\\   \\_  .   *        *      .
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  月落 · AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// bootstrapWindowsPG starts the bundled portable PostgreSQL on Windows so that
// double-clicking artex.exe "just works". Zero-env: when pgsql/ is absent it
// downloads the portable build once (~300MB), extracts it next to the exe,
// initdb's the data dir and starts it; config.json is generated on the fly.
// The headless browser is fetched the same way when missing. No-op on
// non-Windows and whenever an external/Docker database is already configured
// (config.json pointing away from the bundled pgsql).
func bootstrapWindowsPG(cfgPath string) {
	if runtime.GOOS != "windows" {
		return
	}
	// 外部数据库已配置时绝不 bootstrap 便携 PG：config.json 已给出 database
	// （dsn、远程 host、密码或非便携默认端口）或 ARTEX_PG_DSN 存在，说明用户
	// 自己管数据库——再下 300MB 便携 PG 既浪费时间，也会在下载源不可达时把
	// 本来能正常启动的服务搞挂（函数注释一直承诺这个 no-op 分支，此前从未实现）。
	if os.Getenv("ARTEX_PG_DSN") != "" {
		return
	}
	if b, err := os.ReadFile(cfgPath); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			if db, ok := m["database"].(map[string]any); ok && mcExternalDBConfigured(db) {
				log.Printf("[PG] 检测到外部数据库配置（%s），跳过便携 PostgreSQL 引导", mcDBHint(db))
				return
			}
		}
	}
	exeDir, err := filepath.Abs(filepath.Dir(os.Args[0]))
	if err != nil {
		return
	}
	pgDir := filepath.Join(exeDir, "pgsql")
	pgCtl := filepath.Join(pgDir, "bin", "pg_ctl.exe")
	if _, err := os.Stat(pgCtl); err != nil {
		fmt.Println("[PG] 未检测到便携 PostgreSQL —— 自动下载（约 300MB，仅一次，已下载过则跳过）...")
		if !mcEnsurePortablePG(exeDir, pgDir) {
			fmt.Println("[PG] 自动下载失败。请手动从 https://www.enterprisedb.com/download-postgresql-binaries 下载并解压到", pgDir)
			return
		}
		fmt.Println("[PG] 便携 PostgreSQL 就绪")
	}

	// 目标端口：config.json database.port，缺省 5433（与 install.bat 一致）
	port := 5433
	if b, err := os.ReadFile(cfgPath); err == nil {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			if db, ok := m["database"].(map[string]any); ok {
				if v, ok := db["port"].(float64); ok && v > 0 {
					port = int(v)
				}
			}
		}
	} else {
		// config.json 缺失：生成指向便携 PG 的缺省配置，双击即可用
		def := map[string]any{
			"server":   map[string]any{"addr": ":8787"},
			"database": map[string]any{"host": "127.0.0.1", "port": port, "user": "ycode", "password": "", "dbname": "ycode", "sslmode": "disable"},
		}
		if b, err := json.MarshalIndent(def, "", "  "); err == nil {
			if os.WriteFile(cfgPath, b, 0o644) == nil {
				log.Printf("[PG] config.json 缺失，已生成缺省配置（便携 PG 端口 %d）", port)
			}
		}
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = conn.Close()
		return // 已在运行
	}

	dataDir := filepath.Join(pgDir, "data")
	if _, err := os.Stat(filepath.Join(dataDir, "PG_VERSION")); err != nil {
		fmt.Println("[PG] 首次初始化便携数据库...")
		initdb := filepath.Join(pgDir, "bin", "initdb.exe")
		cmd := exec.Command(initdb, "-D", dataDir, "-U", "ycode", "-A", "trust", "--encoding=UTF8", "--locale=C")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		_ = cmd.Run()
	}

	fmt.Println("[PG] 启动便携 PostgreSQL (port", port, ")...")
	logFile := filepath.Join(pgDir, "pg.log")
	start := exec.Command(pgCtl, "-D", dataDir, "-l", logFile,
		"-o", fmt.Sprintf("-p %d -c listen_addresses=127.0.0.1", port), "start")
	start.Stdout, start.Stderr = os.Stdout, os.Stderr
	_ = start.Run()

	for i := 0; i < 30; i++ {
		time.Sleep(time.Second)
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = conn.Close()
			fmt.Println("[PG] 运行中")
			break
		}
		if i == 29 {
			fmt.Println("[PG] 启动失败，请查看", logFile)
			return
		}
	}

	// 无头浏览器（缺则自动下载，失败不影响主功能）
	mcEnsureBrowser(exeDir)
}

// mcExternalDBConfigured 判断 config.json 的 database 段是否指向「用户自管」的
// 数据库：dsn 非空、host 非本机回环、带密码、或端口不是便携 PG 默认的 5433，
// 任一命中即视为外部数据库。install.bat 生成的缺省配置（127.0.0.1:5433 无密码）
// 不会命中，仍走便携 PG 引导。
func mcExternalDBConfigured(db map[string]any) bool {
	if s, ok := db["dsn"].(string); ok && strings.TrimSpace(s) != "" {
		return true
	}
	if host, ok := db["host"].(string); ok && host != "" &&
		host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return true
	}
	if s, ok := db["password"].(string); ok && s != "" {
		return true
	}
	if v, ok := db["port"].(float64); ok && v > 0 && int(v) != 5433 {
		return true
	}
	return false
}

// mcDBHint 生成数据库配置的一句话提示（用于跳过引导时的日志）。
func mcDBHint(db map[string]any) string {
	if s, ok := db["dsn"].(string); ok && strings.TrimSpace(s) != "" {
		return "dsn"
	}
	host, _ := db["host"].(string)
	port, _ := db["port"].(float64)
	if port <= 0 {
		port = 5432
	}
	return fmt.Sprintf("%s:%d", host, int(port))
}

// mcEnsurePortablePG downloads and extracts the portable PostgreSQL into
// <exeDir>/pgsql. Returns true when pg_ctl.exe is present afterwards.
func mcEnsurePortablePG(exeDir, pgDir string) bool {
	pgCtl := filepath.Join(pgDir, "bin", "pg_ctl.exe")
	zips := []string{
		// 主源：EDB 官方 binaries 直链（sbp.enterprisedb.com 的 getfile 链接
		// 2026-12 起持续 404，只留作最后兜底）。
		"https://get.enterprisedb.com/postgresql/postgresql-16.6-1-windows-x64-binaries.zip",
		"https://sbp.enterprisedb.com/getfile.jsp?fileid=1258390",
	}
	zipPath := filepath.Join(exeDir, "pgsql-portable.zip")
	okFile := false
	for _, u := range zips {
		fmt.Println("[PG] 下载:", u)
		if mcDownloadFile(u, zipPath, 10*time.Minute) {
			okFile = true
			break
		}
		fmt.Println("[PG] 该源下载失败，尝试备用源...")
	}
	if !okFile {
		return false
	}
	fmt.Println("[PG] 解压到", pgDir)
	if !mcExtractZIP(zipPath, exeDir, "pgsql") {
		_ = os.Remove(zipPath)
		return false
	}
	_ = os.Remove(zipPath)
	_, err := os.Stat(pgCtl)
	return err == nil
}

// mcEnsureBrowser downloads chrome-headless-shell into <exeDir>/browser when
// missing. Best-effort: failures only disable the browser tool.
func mcEnsureBrowser(exeDir string) {
	browserDir := filepath.Join(exeDir, "browser")
	target := filepath.Join(browserDir, "chrome-headless-shell.exe")
	if _, err := os.Stat(target); err == nil {
		return
	}
	fmt.Println("[浏览器] 未检测到 chrome-headless-shell —— 自动下载（约 120MB，仅一次）...")
	u := "https://registry.npmmirror.com/-/binary/chrome-for-testing/131.0.6778.204/win64/chrome-headless-shell-win64.zip"
	zipPath := filepath.Join(exeDir, "chs.zip")
	if !mcDownloadFile(u, zipPath, 8*time.Minute) {
		fmt.Println("[浏览器] 下载失败（browser 工具不可用，其余正常）")
		return
	}
	fmt.Println("[浏览器] 解压到", browserDir)
	if !mcExtractZIP(zipPath, browserDir, "") {
		_ = os.Remove(zipPath)
		return
	}
	_ = os.Remove(zipPath)
	// 把内层 exe 提到 browser/ 根（与 install.bat 行为一致）
	_ = filepath.Walk(browserDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && info.Name() == "chrome-headless-shell.exe" {
			if p != target {
				b, e := os.ReadFile(p)
				if e == nil {
					_ = os.WriteFile(target, b, 0o755)
				}
			}
			return filepath.SkipAll
		}
		return nil
	})
	if _, err := os.Stat(target); err == nil {
		fmt.Println("[浏览器] chrome-headless-shell 就绪")
	}
}

// mcDownloadFile streams url to dest, printing coarse progress. Returns true on
// success (non-empty file).
// mcDownloadFile 下载 url 到 dest。支持断点续传：中途被掐断后保留已下载字节，
// 重试时带 Range 从断点继续（实测 EDB 300MB 便携包国内直连偶尔中途断流，
// 无续传时每次都前功尽弃——这是"装到一半失败"的主因）。最多 4 轮尝试，
// 全部失败时保留 .part 文件与进度提示，调用方引导手动放置。
func mcDownloadFile(url, dest string, timeout time.Duration) bool {
	const attempts = 4
	client := &http.Client{Timeout: timeout}
	var total int64
	partFile := dest + ".part"
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			fmt.Printf("  断线，第 %d/%d 次续传（已完成 %.0fMB）...\n", attempt-1, attempts-1, float64(total)/(1024*1024))
			time.Sleep(2 * time.Second)
		}
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return false
		}
		if total > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", total))
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Println("  下载错误:", err)
			continue
		}
		if resp.StatusCode == 200 {
			total = 0 // 服务端不支持 Range，全量重下
		} else if resp.StatusCode != 206 {
			resp.Body.Close()
			if resp.StatusCode == 416 && total > 0 {
				return true // 断点已到文件末尾：上次其实已下完
			}
			fmt.Println("  HTTP", resp.StatusCode)
			continue
		}
		flag := os.O_CREATE | os.O_WRONLY
		if resp.StatusCode == 206 && total > 0 {
			flag |= os.O_APPEND
		} else {
			total = 0
		}
		f, err := os.OpenFile(partFile, flag, 0o644)
		if err != nil {
			resp.Body.Close()
			return false
		}
		var buf = make([]byte, 512*1024)
		nextMB := (total/(1024*1024)/20 + 1) * 20
		cut := false
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := f.Write(buf[:n]); werr != nil {
					f.Close()
					resp.Body.Close()
					return false
				}
				total += int64(n)
				if total >= nextMB*1024*1024 {
					fmt.Printf("  已下载 %.0fMB...\n", float64(total)/(1024*1024))
					nextMB += 20
				}
			}
			if rerr != nil {
				cut = rerr != io.EOF
				break
			}
		}
		f.Close()
		resp.Body.Close()
		if !cut {
			if err := os.Rename(partFile, dest); err != nil {
				// 同目录 Rename 失败（跨卷等极端场景）时退化为拷贝
				src, rerr := os.Open(partFile)
				if rerr != nil {
					return false
				}
				dst, derr := os.Create(dest)
				if derr != nil {
					src.Close()
					return false
				}
				_, _ = io.Copy(dst, src)
				src.Close()
				dst.Close()
			}
			return total > 1024*1024
		}
	}
	fmt.Println("  多次续传后仍未完成，已保留断点文件", partFile)
	return false
}

// mcExtractZIP extracts zipPath into destDir. When stripFirst is non-empty,
// entries whose first path segment equals it are re-rooted into destDir
// (EDB's zip carries a "pgsql/" top folder). Guards against zip-slip.
func mcExtractZIP(zipPath, destDir, stripFirst string) bool {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		fmt.Println("  zip 打开失败:", err)
		return false
	}
	defer r.Close()
	for _, f := range r.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		if stripFirst != "" {
			parts := strings.SplitN(name, "/", 2)
			if len(parts) < 2 || parts[0] != stripFirst {
				continue
			}
			name = parts[1]
		}
		if name == "" {
			continue
		}
		clean := filepath.Clean(filepath.Join(destDir, name))
		if !strings.HasPrefix(clean, filepath.Clean(destDir)+string(filepath.Separator)) && clean != filepath.Clean(destDir) {
			continue // zip-slip
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(clean, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(clean), 0o755)
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(out, rc)
		out.Close()
		rc.Close()
	}
	return true
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	// Windows 双击直启：自动拉起随包分发的便携 PostgreSQL（pgsql/ 目录），
	// 并在 config.json 缺失时生成指向它的缺省配置。Linux/Docker 部署不受影响。
	bootstrapWindowsPG(cfgPath)

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("月落 %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
