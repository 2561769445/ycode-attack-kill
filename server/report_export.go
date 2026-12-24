package server

// 渗透测试报告导出（YCode 二开）：GET /api/exploration/findings/report?format=md|html
// 把一批 findings（scope/ids/filter 语义与 findingsExport 完全一致）渲染成一份
// 可交付的渗透测试报告 —— 执行摘要 / 风险统计 / 漏洞详情（证据+复现）/ 资产清单。
// 带 task 参数时读取该任务元信息（名称/描述/目标）作为报告上下文；HTML 版为月落
// 主题、零外部依赖、打印友好。

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func (s *Server) findingsReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = "html"
	}
	if format != "md" && format != "html" && format != "docx" {
		writeErr(w, 400, "bad format: "+format+" (支持 md/html)")
		return
	}

	// ---- 选取 findings：复用导出的 scope/ids/filter 语义 ----
	// YCode 二开：带 task/task_id 参数时强制按任务过滤（Word 报告按任务导出）
	var ids []int64
	var filter db.FindingFilter
	filter = findingFilterFromQuery(q)
	if t := strings.TrimSpace(q.Get("task")); t != "" {
		filter.TaskID = t
	}
	if t := strings.TrimSpace(q.Get("task_id")); t != "" {
		filter.TaskID = t
	}
	switch q.Get("scope") {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
	case "filtered", "":
		// filter 已在上方由 findingFilterFromQuery(q) 构建过，这里不能再重建：
		// 重建会把上面 task/task_id 写入的 TaskID 覆盖抹掉，仅带 task 参数的
		// 导出会静默退化成全量报告。
	default:
		writeErr(w, 400, "bad scope: "+q.Get("scope"))
		return
	}
	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// ---- 任务上下文（有 task 参数时带任务名/描述/目标） ----
	taskName, taskDesc, taskGoal := "", "", ""
	if t := s.m.ResolveTask(q.Get("task")); t != nil {
		taskName = t.Name
		taskDesc = t.Description
		taskGoal = t.Goal
	}

	// ---- 资产：finding→label 映射 + 汇总清单 ----
	assetsByID := s.resolveFindingAssets(fs)
	labels := map[int64]string{}
	seen := map[int64]bool{}
	var views []report.AssetView
	for _, f := range fs {
		for _, id := range f.AssetIDs {
			if a, ok := assetsByID[id]; ok {
				labels[id] = assetLabel(a)
			}
		}
	}
	for _, f := range fs {
		for _, id := range f.AssetIDs {
			if a, ok := assetsByID[id]; ok && !seen[id] {
				seen[id] = true
				detail := strings.TrimSpace(a.PageTitle)
				if len(detail) > 60 {
					detail = detail[:60]
				}
				views = append(views, report.AssetView{Type: a.Type, Label: assetLabel(a), Detail: detail})
			}
		}
	}

	in := report.ReportInput{
		TaskName:    taskName,
		TaskDesc:    taskDesc,
		Goal:        taskGoal,
		Findings:    fs,
		AssetLabels: labels,
		Assets:      views,
		GeneratedAt: time.Now(),
	}

	stamp := in.GeneratedAt.Format("20060102-150405")
	switch format {
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pentest-report-%s.md"`, stamp))
		_, _ = w.Write([]byte(report.PentestMarkdown(in)))
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pentest-report-%s.html"`, stamp))
		_, _ = w.Write([]byte(report.PentestHTML(in)))
	case "docx":
		// YCode 二开：Word 报告 —— 每个漏洞的每个步骤都带 HTTP 数据包与 Burp 浅色截图
		steps := s.collectSteps(r.Context(), fs)
		data := PentestDocx(in, steps)
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pentest-report-%s.docx"`, stamp))
		_, _ = w.Write(data)
	}
}
