package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

func handleAdminPage(req *sdk.Request, cfg Settings) *sdk.Response {
	activeTab := resolveTab(req.Input)
	inspectID := strings.TrimSpace(req.Input["inspect_id"])
	actorLabel := "staff:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "admin")

	var notice *sdk.Notice
	var audit string
	var deepDiag *DeepForensicsDiagnosis
	showExport := req.Action == "export_csv"

	switch req.Action {
	case "scan_fleet":
		mode := req.Input["mode"]
		if mode != "risky" {
			mode = "all"
		}
		jobID, reused, err := EnqueueFleetScan(mode, actorLabel)
		if err != nil {
			return &sdk.Response{UserError: "启动批量巡检失败：" + err.Error(), Error: err.Error()}
		}
		if reused {
			notice = &sdk.Notice{Tone: "info", Text: "已有巡检任务在运行中：" + jobID}
		} else {
			modeZH := "全量巡检"
			if mode == "risky" {
				modeZH = "高危与未检复检"
			}
			notice = &sdk.Notice{Tone: "success", Text: "已启动后台" + modeZH + "任务（多阶段异步执行）"}
			audit = "vm_audit enqueue fleet_scan mode=" + mode + " job=" + jobID
		}

	case "scan_one":
		sid := firstNonEmpty(req.Input["service_id"], inspectID)
		if sid == "" {
			return &sdk.Response{UserError: "缺少服务 ID"}
		}
		svc, err := host.GetService(sid)
		if err != nil || svc == nil {
			return &sdk.Response{UserError: "未找到对应虚拟机服务"}
		}
		rep, alerted, serr := ScanSingleService(svc, loadTemplateOSMap(), cfg, actorLabel)
		if serr != nil {
			return &sdk.Response{UserError: "单机深度审计失败：" + serr.Error(), Error: serr.Error()}
		}
		inspectID = sid
		txt := fmt.Sprintf("审计完成：%s 评分 %d（%s，QGA=%s）", rep.Hostname, rep.RiskScore, severityLabelZH(rep.Severity), rep.QGAStatus)
		if alerted {
			txt += "，已推送告警"
		}
		notice = &sdk.Notice{Tone: severityTone(rep.Severity), Text: txt}
		audit = fmt.Sprintf("vm_audit scan_one %s score=%d sev=%s", sid, rep.RiskScore, rep.Severity)

	case "inspect":
		inspectID = strings.TrimSpace(req.Input["service_id"])

	case "deep_inspect":
		sid := firstNonEmpty(req.Input["service_id"], inspectID)
		if sid == "" {
			return &sdk.Response{UserError: "缺少服务 ID"}
		}
		svc, err := host.GetService(sid)
		if err != nil || svc == nil {
			return &sdk.Response{UserError: "未找到对应虚拟机服务"}
		}
		scope := NormalizeDeepScope(req.Input["scope"])
		inspectID = sid
		rec, derr := RunDeepForensics(svc, loadTemplateOSMap(), cfg, scope, actorLabel)
		if derr != nil {
			prevRep, _, _ := LoadReport(sid)
			deepDiag = DiagnoseDeepForensicsError(svc, prevRep, scope, derr, host.Now())
			tone := "warning"
			sev := SevLow
			if deepDiag.SuspectedEvasion {
				tone = "danger"
				sev = SevHigh
			}
			notice = &sdk.Notice{Tone: tone, Text: deepDiag.ShortNotice}
			_ = AppendIncident(IncidentRecord{
				Kind:      "forensics",
				Severity:  sev,
				ServiceID: sid,
				Hostname:  svc.Hostname,
				Actor:     actorLabel,
				Title:     "实时深入取证未成功：" + deepScopeLabelZH(scope),
				Detail:    deepDiag.ShortNotice,
			})
			audit = fmt.Sprintf("vm_audit deep_inspect_failed %s scope=%s kind=%s", sid, scope, deepDiag.Kind)
			break
		}
		notice = &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("实时深入取证完成：%s（%s，共 %d 个模块，解析 %d 条去重 NAT 规则）",
				svc.Hostname, deepScopeLabelZH(scope), len(rec.Sections), len(rec.NATDecoded)),
		}
		audit = fmt.Sprintf("vm_audit deep_inspect %s scope=%s sections=%d", sid, scope, len(rec.Sections))

	case "clear_deep":
		sid := firstNonEmpty(req.Input["service_id"], inspectID)
		if sid != "" {
			DeleteDeepForensics(sid)
			inspectID = sid
			notice = &sdk.Notice{Tone: "info", Text: "已清除该实例缓存的实时深入取证记录"}
		}

	case "close_inspect":
		inspectID = ""

	case "ack_report":
		sid := firstNonEmpty(req.Input["service_id"], inspectID)
		if sid == "" {
			return &sdk.Response{UserError: "缺少服务 ID"}
		}
		rep, ok, err := LoadReport(sid)
		if err != nil || !ok {
			return &sdk.Response{UserError: "该实例暂无审计报告"}
		}
		rep.Acknowledged = true
		rep.AckBy = actorLabel
		rep.AckAt = host.Now().UTC().Format("2006-01-02T15:04:05Z")
		if err := SaveReport(rep); err != nil {
			return &sdk.Response{UserError: "更新核查状态失败：" + err.Error()}
		}
		_ = AppendIncident(IncidentRecord{
			Kind:      "ack",
			Severity:  rep.Severity,
			ServiceID: sid,
			Hostname:  rep.Hostname,
			Actor:     actorLabel,
			Title:     "已标记人工核查",
			Detail:    fmt.Sprintf("原风险评分=%d (%s)", rep.RiskScore, severityLabelZH(rep.Severity)),
		})
		notice = &sdk.Notice{Tone: "success", Text: "已标记 " + rep.Hostname + " 为已核查"}
		audit = "vm_audit ack " + sid

	case "whitelist_save":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{UserError: "请填写服务 UUID"}
		}
		scope := strings.TrimSpace(req.Input["scope"])
		switch scope {
		case "all", "nested_virt", "containers", "resource_abuse", "network_abuse":
		default:
			scope = "nested_virt"
		}
		reason := clipRunes(strings.TrimSpace(req.Input["reason"]), 240)
		if reason == "" {
			return &sdk.Response{UserError: "请填写豁免原因（便于审计追溯）"}
		}
		hostname := sid
		if svc, err := host.GetService(sid); err == nil && svc != nil {
			hostname = svc.Hostname
		}
		wl := &WhitelistEntry{
			ServiceID: sid,
			Hostname:  hostname,
			Scope:     scope,
			Reason:    reason,
			CreatedBy: actorLabel,
			CreatedAt: host.Now().UTC().Format("2006-01-02T15:04:05Z"),
		}
		if err := SaveWhitelist(wl); err != nil {
			return &sdk.Response{UserError: "保存白名单失败：" + err.Error()}
		}
		// Immediately refresh report/summary exemption flags losslessly.
		if rep, ok, _ := LoadReport(sid); ok {
			ReapplyWhitelistToReport(rep, wl)
			_ = SaveReport(rep)
		}
		_ = AppendIncident(IncidentRecord{
			Kind:      "whitelist",
			Severity:  SevInfo,
			ServiceID: sid,
			Hostname:  hostname,
			Actor:     actorLabel,
			Title:     "已添加白名单豁免：" + whitelistScopeLabel(scope),
			Detail:    reason,
		})
		notice = &sdk.Notice{Tone: "success", Text: "已添加豁免：" + hostname}
		audit = "vm_audit whitelist_save " + sid + " scope=" + scope

	case "whitelist_remove":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{UserError: "缺少服务 ID"}
		}
		_ = DeleteWhitelist(sid)
		if rep, ok, _ := LoadReport(sid); ok {
			ReapplyWhitelistToReport(rep, nil)
			_ = SaveReport(rep)
		}
		notice = &sdk.Notice{Tone: "info", Text: "已移除豁免规则"}
		audit = "vm_audit whitelist_remove " + sid

	case "power_shutdown", "power_stop":
		sid := firstNonEmpty(req.Input["service_id"], inspectID)
		cmd := "shutdown"
		label := "优雅关机 (ACPI)"
		if req.Action == "power_stop" {
			cmd = "stop"
			label = "强制断电止损"
		}
		if sid == "" {
			return &sdk.Response{UserError: "缺少服务 ID"}
		}
		hostname := sid
		if svc, err := host.GetService(sid); err == nil && svc != nil {
			hostname = svc.Hostname
		}
		if err := host.ServicePower(sid, cmd); err != nil {
			return &sdk.Response{UserError: label + "失败：" + err.Error(), Error: err.Error()}
		}
		_ = AppendIncident(IncidentRecord{
			Kind:      req.Action,
			Severity:  SevHigh,
			ServiceID: sid,
			Hostname:  hostname,
			Actor:     actorLabel,
			Title:     "已下发" + label,
			Detail:    "管理员于安全审计台手动处置",
		})
		notice = &sdk.Notice{Tone: "warning", Text: "已对 " + hostname + " 下发" + label + "指令"}
		audit = "vm_audit " + req.Action + " " + sid

	case "sync_schedule":
		msg, err := SyncPatrolSchedule(cfg)
		if err != nil {
			return &sdk.Response{UserError: msg, Error: err.Error()}
		}
		notice = &sdk.Notice{Tone: "success", Text: msg}
		audit = "vm_audit sync_schedule"

	case "test_alert":
		if cfg.AlertChannel == "off" {
			return &sdk.Response{UserError: "当前告警推送通道已设为「关闭」，请先在插件配置中选择 ops 或 admin"}
		}
		title, body := FormatTestStaffAlert(actorLabel, cfg)
		_, err := host.NotifyStaffAlert(cfg.AlertChannel, title, body, staffAlertTopicTitle)
		if err != nil {
			return &sdk.Response{UserError: "告警测试失败：" + err.Error(), Error: err.Error()}
		}
		notice = &sdk.Notice{Tone: "success", Text: "测试告警已推送到通道：" + cfg.AlertChannel}
		audit = "vm_audit test_alert channel=" + cfg.AlertChannel

	case "reset_cache":
		purged, err := PurgeCachedReportsAndCooldowns()
		if err != nil {
			return &sdk.Response{UserError: "清理缓存报告失败：" + err.Error(), Error: err.Error()}
		}
		jobID, reused, qerr := EnqueueFleetScan("all", actorLabel)
		if qerr != nil {
			return &sdk.Response{UserError: fmt.Sprintf("已清理 %d 条缓存报告，但启动重扫失败：%s", purged, qerr.Error()), Error: qerr.Error()}
		}
		if reused {
			notice = &sdk.Notice{Tone: "info", Text: fmt.Sprintf("已清理 %d 条缓存报告与冷却记录，已有巡检任务在运行：%s", purged, jobID)}
		} else {
			notice = &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已清理 %d 条缓存报告与冷却记录（保留白名单），并已启动全量重扫", purged)}
		}
		audit = fmt.Sprintf("vm_audit reset_cache purged=%d job=%s", purged, jobID)

	case "clear_incidents":
		_ = ClearIncidents()
		notice = &sdk.Notice{Tone: "info", Text: "已清空近期流水记录"}
		audit = "vm_audit clear_incidents"

	case "filter_risks":
		activeTab = "risks"
	case "filter_all":
		activeTab = "all"
	case "export_csv":
		showExport = true
		notice = &sdk.Notice{Tone: "info", Text: "已生成 CSV 报表，可一键复制"}
	case "close_export":
		showExport = false
	case "refresh":
		// Clean redraw after async progress completion.
	}

	blocks := buildAdminPageBlocks(req, cfg, activeTab, inspectID, showExport, deepDiag)
	return &sdk.Response{
		Blocks: blocks,
		Notice: notice,
		Audit:  audit,
	}
}

func buildAdminPageBlocks(req *sdk.Request, cfg Settings, activeTab, inspectID string, showExport bool, deepDiag *DeepForensicsDiagnosis) []sdk.Block {
	services, _ := listAllLiveServices()
	allSummaries, _ := LoadAllSummaries()
	summaries := FilterSummariesInScope(allSummaries, services, cfg)
	whitelists, _ := LoadAllWhitelists()
	incidents, _ := LoadIncidents()
	stats := LoadFleetStats()

	sumByID := make(map[string]AuditSummary, len(summaries))
	for _, s := range summaries {
		sumByID[s.ServiceID] = s
	}

	// Count live in-scope VMs and risk buckets.
	inScopeTotal := 0
	runningTotal := 0
	auditedCount := 0
	critHighCount := 0
	nestedCount := 0
	minerNetCount := 0
	unackRiskCount := 0
	for i := range services {
		svc := &services[i]
		if !cfg.InScope(svc) {
			continue
		}
		inScopeTotal++
		if strings.EqualFold(svc.PowerState, "running") || svc.PowerState == "" {
			runningTotal++
		}
	}
	for _, sm := range summaries {
		auditedCount++
		if sm.Severity == SevCritical || sm.Severity == SevHigh {
			critHighCount++
		}
		if severityRank(sm.Severity) >= severityRank(SevMedium) && !sm.Acknowledged && !sm.Whitelisted {
			unackRiskCount++
		}
		for _, c := range sm.Categories {
			if c == CatNestedVirt {
				nestedCount++
			}
			if c == CatCryptoMining || c == CatNetworkAbuse {
				minerNetCount++
			}
		}
	}

	lastStatusText := "未执行"
	lastStatusTone := "neutral"
	if stats.LastStatus != "" {
		switch stats.LastStatus {
		case "running":
			lastStatusText = "巡检中"
			lastStatusTone = "warning"
		case "succeeded":
			lastStatusText = fmt.Sprintf("完成 (%d台)", stats.LastScanned)
			lastStatusTone = "success"
		case "failed":
			lastStatusText = "失败"
			lastStatusTone = "danger"
		}
	}

	var blocks []sdk.Block

	// 1. Top stats KPI bar
	blocks = append(blocks, sdk.Block{
		Type:  "stats",
		Title: "PVE 安全审计态势总览（仅管理员可见）",
		Items: []sdk.KV{
			{Label: "纳管实例", Value: fmt.Sprintf("%d（运行 %d）", inScopeTotal, runningTotal), Mono: true},
			{Label: "已审计覆盖", Value: fmt.Sprintf("%d / %d", auditedCount, inScopeTotal), Mono: true},
			{Label: "严重 / 高危", Value: strconv.Itoa(critHighCount), Tone: toneIfPos(critHighCount, "danger", "success"), Mono: true},
			{Label: "疑似二次售卖", Value: strconv.Itoa(nestedCount), Tone: toneIfPos(nestedCount, "danger", "success"), Mono: true},
			{Label: "挖矿 / 网络滥用", Value: strconv.Itoa(minerNetCount), Tone: toneIfPos(minerNetCount, "warning", "success"), Mono: true},
			{Label: "最近巡检", Value: lastStatusText, Tone: lastStatusTone},
		},
	})

	// 2. Active async fleet scan progress card
	if stats.ActiveJobID != "" {
		if j, err := host.JobGet(stats.ActiveJobID); err == nil && j != nil {
			if j.Status == "queued" || j.Status == "running" {
				blocks = append(blocks, sdk.Block{
					Type:             "progress",
					Title:            "后台多阶段批量巡检进度",
					Tone:             "info",
					JobID:            j.ID,
					Stage:            firstNonEmpty(j.Stage, j.Status),
					Percent:          j.Progress,
					PollIntervalMS:   2000,
					OnCompleteAction: "refresh",
					Cancellable:      true,
				})
			} else if j.Status == "succeeded" || j.Status == "failed" || j.Status == "cancelled" {
				stats.ActiveJobID = ""
				if j.Status == "failed" {
					stats.LastStatus = "failed"
					stats.LastError = j.Error
				}
				_ = SaveFleetStats(stats)
			}
		}
	}

	// 3. Global action bar
	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{Label: "立即全量巡检", Action: "scan_fleet", Values: map[string]string{"mode": "all", "tab": activeTab}, Style: "primary"},
			{Label: "快速复检高危与未检", Action: "scan_fleet", Values: map[string]string{"mode": "risky", "tab": activeTab}, Style: "secondary"},
			{Label: "同步定时计划", Action: "sync_schedule", Values: map[string]string{"tab": activeTab}, Style: "secondary"},
			{Label: "导出 CSV 报表", Action: "export_csv", Values: map[string]string{"tab": activeTab}, Style: "ghost", Nav: true},
			{Label: "测试告警推送", Action: "test_alert", Values: map[string]string{"tab": activeTab}, Style: "ghost"},
		},
	})

	// 3b. Optional CSV export snippet
	if showExport {
		blocks = append(blocks, sdk.Block{
			Type: "code",
			Code: &sdk.CodeBlockSpec{
				Title:     fmt.Sprintf("审计汇总报表 CSV（共 %d 条）", len(summaries)),
				Filename:  "vm-audit-report.csv",
				Language:  "csv",
				Code:      buildAuditCSV(summaries),
				CopyLabel: "复制 CSV",
				MaxLines:  16,
			},
		}, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{Label: "收起报表", Action: "close_export", Values: map[string]string{"tab": activeTab}, Style: "ghost", Nav: true},
			},
		})
	}

	// 3c. Multi-node posture breakdown when >= 2 distinct nodes exist in scope
	nodeOpts, nodeBlock := buildNodePosture(services, sumByID, cfg)
	if nodeBlock != nil {
		blocks = append(blocks, *nodeBlock)
	}

	// 4. Optional inline forensic detail panel
	if inspectID != "" {
		blocks = append(blocks, buildInspectDetailBlocks(inspectID, activeTab, deepDiag)...)
	}

	// 5. Four client-side tabs (Lazy: false for zero-latency switching)
	riskBadge := ""
	if unackRiskCount > 0 {
		riskBadge = strconv.Itoa(unackRiskCount)
	}
	tabs := []sdk.TabSpec{
		{
			ID:     "risks",
			Label:  "风险看板",
			Badge:  riskBadge,
			Lazy:   false,
			Blocks: buildRisksTabBlocks(summaries, nodeOpts, req.Input),
		},
		{
			ID:     "all",
			Label:  "全部实例巡检台",
			Badge:  strconv.Itoa(inScopeTotal),
			Lazy:   false,
			Blocks: buildAllServicesTabBlocks(services, sumByID, nodeOpts, cfg, req.Input),
		},
		{
			ID:     "incidents",
			Label:  "告警与处置流水",
			Badge:  strconv.Itoa(len(incidents)),
			Lazy:   false,
			Blocks: buildIncidentsTabBlocks(incidents),
		},
		{
			ID:     "whitelists",
			Label:  "白名单与策略",
			Badge:  strconv.Itoa(len(whitelists)),
			Lazy:   false,
			Blocks: buildWhitelistsTabBlocks(whitelists, cfg, stats),
		},
	}

	blocks = append(blocks, sdk.Block{
		Type:      "tabs",
		ActiveTab: activeTab,
		Tabs:      tabs,
	})

	return blocks
}

func buildInspectDetailBlocks(serviceID, activeTab string, deepDiag *DeepForensicsDiagnosis) []sdk.Block {
	rep, ok, err := LoadReport(serviceID)
	if err != nil || !ok {
		var empty []sdk.Block
		if deepDiag != nil {
			empty = append(empty, buildDeepDiagnosisBlock(deepDiag))
		}
		empty = append(empty, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "暂无取证报告",
			Text:  "该实例尚未生成审计报告，可点击「立即深度审计」抓取最新 QGA 与 RRD 证据。",
		}, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{Label: "立即深度审计", Action: "scan_one", Values: map[string]string{"service_id": serviceID, "tab": activeTab}, Style: "primary"},
				{Label: "收起详情", Action: "close_inspect", Values: map[string]string{"tab": activeTab}, Style: "ghost", Nav: true},
			},
		})
		return empty
	}

	out := []sdk.Block{
		{
			Type:  "callout",
			Tone:  severityTone(rep.Severity),
			Title: fmt.Sprintf("取证详情：%s（风险评分 %d · %s）", rep.Hostname, rep.RiskScore, severityLabelZH(rep.Severity)),
			Text:  firstNonEmpty(rep.TopRuleTitle, "未命中违规规则；客机探针与 PVE RRD 指标均在安全基线内。"),
		},
	}

	// Plain-Chinese explanation card (so non-kernel admins and customers immediately understand!)
	headline, bullets, verifyHint := ExplainReportPlainly(rep)
	explainText := headline
	if len(bullets) > 0 {
		explainText += "\n\n" + strings.Join(bullets, "\n")
	}
	if verifyHint != "" {
		explainText += "\n\n" + verifyHint
	}
	out = append(out, sdk.Block{
		Type:  "callout",
		Tone:  severityTone(rep.Severity),
		Title: "审计结论",
		Text:  explainText,
	})

	out = append(out, sdk.Block{
		Type:  "kv",
		Title: "实例与探针上下文",
		Items: []sdk.KV{
			{Label: "主机名 / VMID", Value: fmt.Sprintf("%s (VMID %d)", rep.Hostname, rep.VMID), Mono: true},
			{Label: "客户邮箱", Value: firstNonEmpty(rep.UserEmail, "-")},
			{Label: "节点 / IP", Value: fmt.Sprintf("%s · %s", rep.NodeName, firstNonEmpty(rep.IPv4, "-")), Mono: true},
			{Label: "QGA 状态", Value: qgaStatusLabel(rep.QGAStatus), Tone: qgaStatusTone(rep.QGAStatus)},
			{Label: "1h CPU 均值/峰值", Value: fmt.Sprintf("%.1f%% / %.1f%%", rep.RRD.AvgCPUPct, rep.RRD.MaxCPUPct), Mono: true},
			{Label: "1h 出向均值/峰值", Value: fmt.Sprintf("%.1f / %.1f Mbps", rep.RRD.AvgNetOutMbps, rep.RRD.MaxNetOutMbps), Mono: true},
			{Label: "1h 磁盘IO均值/峰值", Value: fmt.Sprintf("%.1f / %.1f MB/s", rep.RRD.AvgDiskIOMbps, rep.RRD.MaxDiskIOMbps), Mono: true},
			{Label: "审计时间", Value: rep.ScannedAt, Mono: true},
		},
	})

	if len(rep.Findings) > 0 {
		rows := make([]sdk.Row, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			sevText := severityLabelZH(f.Severity)
			tone := severityTone(f.Severity)
			if f.Exempted {
				sevText += " (已豁免)"
				tone = "neutral"
			}
			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: sevText, Tone: tone},
					{Text: categoryLabelZH(f.Category)},
					{Text: fmt.Sprintf("+%d", f.Score), Mono: true},
					{Text: f.Title, Sub: f.RuleID},
					{Text: f.Evidence, Mono: true},
				},
			})
		}
		out = append(out, sdk.Block{
			Type:    "table",
			Title:   "命中规则与原始证据",
			Columns: []string{"等级", "类别", "分值", "规则", "证据摘要"},
			Rows:    rows,
		})
	}

	// Patrol-time Top Processes snapshot (if captured)
	if rep.ProbeSnapshot != nil && len(rep.ProbeSnapshot.TopProcs) > 0 {
		procRows := make([]sdk.Row, 0, len(rep.ProbeSnapshot.TopProcs))
		for i, pr := range rep.ProbeSnapshot.TopProcs {
			if i >= 15 {
				break
			}
			procRows = append(procRows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: pr.PID, Mono: true},
					{Text: fmt.Sprintf("%.1f%%", pr.CPU), Mono: true},
					{Text: fmt.Sprintf("%.1f%%", pr.Mem), Mono: true},
					{Text: pr.Comm, Mono: true},
					{Text: pr.Args, Mono: true},
				},
			})
		}
		out = append(out, sdk.Block{
			Type:    "table",
			Title:   fmt.Sprintf("巡检时进程快照（Top %d）", len(procRows)),
			Columns: []string{"PID", "CPU%", "MEM%", "进程名", "启动命令行"},
			Rows:    procRows,
		})
	}

	if deepDiag != nil {
		out = append(out, buildDeepDiagnosisBlock(deepDiag))
	}

	// On-demand read-only live deep forensics action bar
	out = append(out, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{Label: "全量深入取证", Action: "deep_inspect", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "scope": "all", "tab": activeTab}, Style: "primary"},
			{Label: "查容器/虚拟化", Action: "deep_inspect", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "scope": "virt", "tab": activeTab}, Style: "secondary"},
			{Label: "查进程树", Action: "deep_inspect", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "scope": "procs", "tab": activeTab}, Style: "secondary"},
			{Label: "查端口/NAT", Action: "deep_inspect", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "scope": "net", "tab": activeTab}, Style: "secondary"},
			{Label: "查服务/计划任务/登录", Action: "deep_inspect", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "scope": "persist", "tab": activeTab}, Style: "secondary"},
		},
	})

	if deep, dok, _ := LoadDeepForensics(serviceID); dok && deep != nil {
		out = append(out, buildDeepForensicsBlocks(deep, serviceID, activeTab)...)
	}

	// 1-hour PVE RRD telemetry chart
	if rep.RRDSeries != nil && (len(rep.RRDSeries.CPUPercent) > 0 || len(rep.RRDSeries.NetOutBytes) > 0) {
		var series []sdk.ChartSeries
		if len(rep.RRDSeries.CPUPercent) > 0 {
			series = append(series, sdk.ChartSeries{Name: "CPU %", Tone: "danger", Points: rep.RRDSeries.CPUPercent})
		}
		if len(rep.RRDSeries.NetOutBytes) > 0 {
			pts := make([]sdk.ChartPoint, 0, len(rep.RRDSeries.NetOutBytes))
			for _, p := range rep.RRDSeries.NetOutBytes {
				pts = append(pts, sdk.ChartPoint{Ts: p.Ts, Value: round1(p.Value * 8.0 / 1_000_000.0)})
			}
			series = append(series, sdk.ChartSeries{Name: "出向带宽 Mbps", Tone: "warning", Points: pts})
		}
		if len(rep.RRDSeries.DiskIOBytes) > 0 {
			pts := make([]sdk.ChartPoint, 0, len(rep.RRDSeries.DiskIOBytes))
			for _, p := range rep.RRDSeries.DiskIOBytes {
				pts = append(pts, sdk.ChartPoint{Ts: p.Ts, Value: round1(p.Value / (1024.0 * 1024.0))})
			}
			series = append(series, sdk.ChartSeries{Name: "磁盘IO MB/s", Tone: "info", Points: pts})
		}
		out = append(out, sdk.Block{
			Type: "chart",
			Chart: &sdk.ChartSpec{
				Title:     "PVE 1 小时性能趋势",
				ChartType: "line",
				Series:    series,
			},
		})
	}

	noticeText := FormatCustomerNotice(rep)
	if noticeText == "" {
		noticeText = rep.CustomerNotice
	}
	if noticeText != "" {
		out = append(out, sdk.Block{
			Type: "code",
			Code: &sdk.CodeBlockSpec{
				Title:     "客户工单通知模板",
				Filename:  fmt.Sprintf("notice-%s.txt", rep.Hostname),
				Language:  "text",
				Code:      noticeText,
				CopyLabel: "复制工单内容",
				MaxLines:  14,
			},
		})
	}

	summaryText := rep.ProbeSummary
	if rep.ProbeSnapshot != nil {
		summaryText = FormatProbeSummary(rep)
	}
	if summaryText != "" {
		out = append(out, sdk.Block{
			Type: "code",
			Code: &sdk.CodeBlockSpec{
				Title:     "技术取证原始摘要",
				Filename:  fmt.Sprintf("audit-%s.txt", rep.Hostname),
				Language:  "text",
				Code:      summaryText,
				CopyLabel: "复制取证摘要",
				MaxLines:  20,
			},
		})
	}

	out = append(out, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{Label: "立即重新取证", Action: "scan_one", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "tab": activeTab}, Style: "primary"},
			{Label: "标记已核查", Action: "ack_report", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "tab": activeTab}, Style: "secondary", Disabled: rep.Acknowledged, DisabledReason: "已标记核查"},
			whitelistModalButton(serviceID, rep.Hostname, activeTab, "设置白名单豁免"),
			{Label: "优雅关机 (ACPI)", Action: "power_shutdown", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "tab": activeTab}, Style: "secondary", Confirm: "确认对 " + rep.Hostname + " 发送优雅关机指令？"},
			{Label: "强制断电止损", Action: "power_stop", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "tab": activeTab}, Style: "danger", Confirm: "将立即强制切断该虚拟机电源，可能导致未落盘数据丢失。", ConfirmInput: "STOP"},
			{Label: "收起详情", Action: "close_inspect", Values: map[string]string{"tab": activeTab}, Style: "ghost", Nav: true},
		},
	})
	return out
}

func buildRisksTabBlocks(summaries []AuditSummary, nodeOpts []sdk.SelectOption, input map[string]string) []sdk.Block {
	minLevel := firstNonEmpty(input["min_level"], "low")
	catFilter := strings.TrimSpace(input["category"])
	nodeFilter := strings.TrimSpace(input["node_id"])
	query := strings.ToLower(strings.TrimSpace(input["q"]))

	fields := []sdk.FormField{
		{Key: "q", Label: "搜索", Type: "text", Value: input["q"], Placeholder: "主机名 / IP / 客户邮箱 / 节点"},
		{
			Key: "min_level", Label: "最低风险", Type: "select", Value: minLevel,
			Options: []sdk.SelectOption{
				{Value: "critical", Label: "仅严重 (≥80)"},
				{Value: "high", Label: "高危及以上 (≥60)"},
				{Value: "medium", Label: "中危及以上 (≥35)"},
				{Value: "low", Label: "全部有风险 (≥15)"},
			},
		},
		{
			Key: "category", Label: "风险类别", Type: "select", Value: catFilter,
			Options: []sdk.SelectOption{
				{Value: "", Label: "全部类别"},
				{Value: CatNestedVirt, Label: "二次虚拟化"},
				{Value: CatCryptoMining, Label: "恶意挖矿"},
				{Value: CatNetworkAbuse, Label: "网络滥用"},
				{Value: CatResourceAbuse, Label: "资源异常"},
				{Value: CatQGAEvasion, Label: "QGA/对抗"},
			},
		},
	}
	if len(nodeOpts) > 1 {
		fields = append(fields, sdk.FormField{
			Key: "node_id", Label: "节点", Type: "select", Value: nodeFilter, Options: nodeOpts,
		})
	}
	blocks := []sdk.Block{
		{
			Type:   "form",
			Fields: fields,
			Submit: &sdk.Button{Label: "筛选", Action: "filter_risks", Values: map[string]string{"tab": "risks"}, Style: "secondary"},
		},
	}

	var rows []sdk.Row
	for _, sm := range summaries {
		if severityRank(sm.Severity) < severityRank(minLevel) {
			continue
		}
		if catFilter != "" && !containsString(sm.Categories, catFilter) {
			continue
		}
		if nodeFilter != "" && sm.NodeID != nodeFilter {
			continue
		}
		if query != "" {
			hay := strings.ToLower(sm.Hostname + " " + sm.IPv4 + " " + sm.UserEmail + " " + sm.NodeName + " " + sm.TopRuleTitle)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		statusLabel := severityLabelZH(sm.Severity)
		tone := severityTone(sm.Severity)
		if sm.Whitelisted {
			statusLabel += "·白名单"
		} else if sm.Acknowledged {
			statusLabel += "·已核查"
			tone = "neutral"
		}
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: statusLabel, Sub: fmt.Sprintf("评分 %d", sm.RiskScore), Tone: tone},
				{Text: sm.Hostname, Sub: fmt.Sprintf("VMID %d · %s", sm.VMID, sm.NodeName), Link: "/admin/services?open=" + sm.ServiceID},
				{Text: firstNonEmpty(sm.UserEmail, "-"), Sub: firstNonEmpty(sm.IPv4, "-"), Mono: true},
				{Text: firstNonEmpty(sm.TopRuleTitle, "-"), Sub: formatCategoryList(sm.Categories)},
				{Text: fmt.Sprintf("CPU %.0f%% / 出向 %.0fM", sm.AvgCPUPct, sm.AvgNetOutMbps), Sub: "QGA: " + qgaStatusLabel(sm.QGAStatus), Mono: true},
			},
			Buttons: []sdk.Button{
				{Label: "取证详情", Action: "inspect", Values: map[string]string{"service_id": sm.ServiceID, "tab": "risks"}, Style: "primary", Nav: true},
				{Label: "重扫", Action: "scan_one", Values: map[string]string{"service_id": sm.ServiceID, "tab": "risks"}, Style: "secondary"},
				whitelistModalButton(sm.ServiceID, sm.Hostname, "risks", "豁免"),
				{Label: "强制断电", Action: "power_stop", Values: map[string]string{"service_id": sm.ServiceID, "tab": "risks"}, Style: "danger", Confirm: "确认强制断电止损 " + sm.Hostname + "？", ConfirmInput: "STOP"},
			},
		})
		if len(rows) >= 200 {
			break
		}
	}

	if len(rows) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: "当前筛选条件下无风险实例",
			Text:  "若尚未执行首次巡检，请点击上方「立即全量巡检」。",
		})
		return blocks
	}
	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("风险实例列表（%d 台）", len(rows)),
		Columns: []string{"风险等级", "虚拟机", "客户 / IP", "主要命中规则", "1h 指标 / QGA"},
		Rows:    rows,
	})
	return blocks
}

func buildAllServicesTabBlocks(services []sdk.Service, sumByID map[string]AuditSummary, nodeOpts []sdk.SelectOption, cfg Settings, input map[string]string) []sdk.Block {
	query := strings.ToLower(strings.TrimSpace(input["all_q"]))
	nodeFilter := strings.TrimSpace(input["all_node_id"])
	fields := []sdk.FormField{
		{Key: "all_q", Label: "检索", Type: "text", Value: input["all_q"], Placeholder: "主机名 / IP / 客户邮箱 / 节点"},
	}
	if len(nodeOpts) > 1 {
		fields = append(fields, sdk.FormField{
			Key: "all_node_id", Label: "节点", Type: "select", Value: nodeFilter, Options: nodeOpts,
		})
	}
	blocks := []sdk.Block{
		{
			Type:   "form",
			Fields: fields,
			Submit: &sdk.Button{Label: "搜索", Action: "filter_all", Values: map[string]string{"tab": "all"}, Style: "secondary"},
		},
	}

	// Copy and sort in-scope services: highest risk first, then unaudited, then hostname.
	var list []sdk.Service
	for i := range services {
		svc := services[i]
		if !cfg.InScope(&svc) {
			continue
		}
		if nodeFilter != "" && svc.Node.ID != nodeFilter {
			continue
		}
		if query != "" {
			ip := ""
			if len(svc.IPv4) > 0 {
				ip = svc.IPv4[0]
			}
			hay := strings.ToLower(svc.Hostname + " " + ip + " " + svc.UserEmail + " " + svc.Node.Name)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		list = append(list, svc)
	}
	sort.Slice(list, func(i, j int) bool {
		si, oki := sumByID[list[i].ID]
		sj, okj := sumByID[list[j].ID]
		if oki != okj {
			return oki
		}
		if si.RiskScore != sj.RiskScore {
			return si.RiskScore > sj.RiskScore
		}
		return list[i].Hostname < list[j].Hostname
	})

	rows := make([]sdk.Row, 0, len(list))
	for _, svc := range list {
		sm, audited := sumByID[svc.ID]
		ip := "-"
		if len(svc.IPv4) > 0 {
			ip = svc.IPv4[0]
		}
		auditText, auditSub, auditTone := "未审计", "等待巡检", "neutral"
		qgaText := "-"
		if audited {
			auditText = fmt.Sprintf("%s (%d)", severityLabelZH(sm.Severity), sm.RiskScore)
			auditSub = sm.ScannedAt
			auditTone = severityTone(sm.Severity)
			qgaText = qgaStatusLabel(sm.QGAStatus)
		}
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: svc.Hostname, Sub: fmt.Sprintf("VMID %d · %s", svc.VMID, svc.Node.Name), Link: "/admin/services?open=" + svc.ID},
				{Text: firstNonEmpty(svc.UserEmail, "-"), Sub: ip, Mono: true},
				{Text: firstNonEmpty(svc.PlanName, "-"), Sub: firstNonEmpty(svc.PowerState, svc.Status)},
				{Text: auditText, Sub: auditSub, Tone: auditTone},
				{Text: qgaText},
			},
			Buttons: []sdk.Button{
				{Label: "单机审计", Action: "scan_one", Values: map[string]string{"service_id": svc.ID, "tab": "all"}, Style: "primary"},
				{Label: "查看报告", Action: "inspect", Values: map[string]string{"service_id": svc.ID, "tab": "all"}, Style: "secondary", Disabled: !audited, DisabledReason: "暂无报告", Nav: true},
			},
		})
		if len(rows) >= 200 {
			break
		}
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("纳管实例清单（展示 %d / %d）", len(rows), len(list)),
		Columns: []string{"虚拟机", "客户 / IP", "套餐 / 状态", "最近审计结果", "QGA"},
		Rows:    rows,
	})
	return blocks
}

func buildIncidentsTabBlocks(incidents []IncidentRecord) []sdk.Block {
	blocks := []sdk.Block{
		{
			Type: "actions",
			Buttons: []sdk.Button{
				{Label: "清空流水", Action: "clear_incidents", Values: map[string]string{"tab": "incidents"}, Style: "ghost", Confirm: "确认清空近期告警与处置流水？（不影响系统审计日志）"},
			},
		},
	}
	if len(incidents) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "暂无告警与处置流水",
			Text:  "后续巡检摘要、风险推送告警、白名单变更与断电止损记录均会汇聚在此处。",
		})
		return blocks
	}
	rows := make([]sdk.Row, 0, len(incidents))
	for _, inc := range incidents {
		target := firstNonEmpty(inc.Hostname, inc.ServiceID, "全局")
		link := ""
		if inc.ServiceID != "" {
			link = "/admin/services?open=" + inc.ServiceID
		}
		extra := inc.Detail
		if inc.AlertError != "" {
			extra += " | 推送异常: " + inc.AlertError
		}
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: inc.Time, Mono: true},
				{Text: incidentKindLabel(inc.Kind), Tone: severityTone(inc.Severity)},
				{Text: target, Sub: inc.Actor, Link: link},
				{Text: inc.Title, Sub: extra},
			},
		})
	}
	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("近期安全告警与处置记录（最近 %d 条）", len(rows)),
		Columns: []string{"时间 (UTC)", "类型", "目标 / 操作人", "摘要"},
		Rows:    rows,
	})
	return blocks
}

func buildWhitelistsTabBlocks(whitelists []WhitelistEntry, cfg Settings, stats FleetStats) []sdk.Block {
	alertReady := "未知"
	alertTone := "neutral"
	if st, err := host.NotifyStaffAlertStatus(); err == nil && st != nil {
		if cfg.AlertChannel == "admin" {
			if ready, _ := st["admin_ready"].(bool); ready {
				alertReady = "已就绪（admin 私信）"
				alertTone = "success"
			} else {
				alertReady = "未就绪（请检查管理员 Bot 绑定）"
				alertTone = "warning"
			}
		} else if cfg.AlertChannel == "ops" {
			if ready, _ := st["ops_ready"].(bool); ready {
				alertReady = "已就绪（ops 通道）"
				alertTone = "success"
			} else {
				alertReady = "未就绪（请检查客服工作台/Bot 配置）"
				alertTone = "warning"
			}
		} else {
			alertReady = "已关闭"
		}
	}

	schedState := "已关闭"
	if cfg.AutoPatrolEnabled {
		schedState = fmt.Sprintf("%s (%s)", cfg.PatrolCron, cfg.PatrolTimezone)
		if scs, err := host.ScheduleList(20, 0); err == nil {
			for _, sc := range scs {
				if sc.ScheduleKey == patrolScheduleKey && sc.NextRunAt != "" {
					schedState += " · 下次: " + sc.NextRunAt
					break
				}
			}
		}
	}

	blocks := []sdk.Block{
		{
			Type:  "kv",
			Title: "当前巡检与告警策略",
			Items: []sdk.KV{
				{Label: "定时自动巡检", Value: schedState, Mono: true},
				{Label: "新机首检", Value: boolZH(cfg.ScanOnProvision, "开通 10 分钟后自动执行", "已关闭")},
				{Label: "QGA 超时阈值", Value: fmt.Sprintf("%d 秒", cfg.QGATimeoutSec), Mono: true},
				{Label: "资源异常阈值", Value: fmt.Sprintf("CPU≥%.0f%% / 出向≥%.0fMbps / IO≥%.0fMB/s", cfg.CPUSustainedPct, cfg.NetOutSustainedMbps, cfg.DiskIOSustainedMBps), Mono: true},
				{Label: "容器切分阈值", Value: fmt.Sprintf("%d 个（叠加 init/sshd 与 DNAT）", cfg.ContainerResellThreshold), Mono: true},
				{Label: "告警通道状态", Value: alertReady, Tone: alertTone},
				{Label: "最近巡检时间", Value: firstNonEmpty(stats.LastFinishedAt, stats.LastStartedAt, "-"), Mono: true},
			},
		},
		{
			Type: "actions",
			Buttons: []sdk.Button{
				{
					Label:  "手动新增豁免",
					Action: "whitelist_save",
					Style:  "primary",
					Modal: &sdk.ModalSpec{
						Title:       "添加白名单豁免规则",
						Description: "被豁免的风险项仍会保留在取证详情中供复查，但不再计入风险评分与告警。",
						SubmitLabel: "保存豁免",
						Fields: []sdk.FormField{
							{Key: "service_id", Label: "服务 UUID", Type: "text", Required: true, Placeholder: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
							{
								Key: "scope", Label: "豁免范围", Type: "select", Value: "nested_virt", Required: true,
								Options: []sdk.SelectOption{
									{Value: "nested_virt", Label: "仅二次虚拟化（保留挖矿/扫描/资源监测）"},
									{Value: "containers", Label: "仅容器密度与 NAT 转发"},
									{Value: "network_abuse", Label: "仅网络行为（P2P/Tor/连接数，保留偷IP与DDoS）"},
									{Value: "resource_abuse", Label: "仅 CPU/带宽/IO 持续高占用"},
									{Value: "all", Label: "全部风险项"},
								},
							},
							{Key: "reason", Label: "豁免原因", Type: "textarea", Required: true, Placeholder: "例如：已签合同允许跑 K8s / 嵌套测试环境"},
						},
					},
				},
				{
					Label:   "清理缓存报告并全量重扫",
					Action:  "reset_cache",
					Values:  map[string]string{"tab": "whitelists"},
					Style:   "secondary",
					Confirm: "确认清空当前缓存的审计报告与告警冷却记录并立即重新全量巡检？（白名单豁免配置将完整保留）",
				},
			},
		},
	}

	if len(whitelists) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "暂无白名单豁免规则",
			Text:  "可在风险看板行内或单机服务器详情页快速设置豁免，避免授权客户反复触发告警。",
		})
		return blocks
	}
	rows := make([]sdk.Row, 0, len(whitelists))
	for _, wl := range whitelists {
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: firstNonEmpty(wl.Hostname, wl.ServiceID), Sub: wl.ServiceID, Link: "/admin/services?open=" + wl.ServiceID, Mono: true},
				{Text: whitelistScopeLabel(wl.Scope), Tone: "info"},
				{Text: wl.Reason},
				{Text: wl.CreatedBy, Sub: wl.CreatedAt, Mono: true},
			},
			Buttons: []sdk.Button{
				{Label: "移除豁免", Action: "whitelist_remove", Values: map[string]string{"service_id": wl.ServiceID, "tab": "whitelists"}, Style: "danger", Confirm: "确认移除该实例的豁免规则？"},
			},
		})
	}
	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("已配置白名单豁免（%d 台）", len(rows)),
		Columns: []string{"虚拟机", "豁免范围", "原因", "添加人 / 时间"},
		Rows:    rows,
	})
	return blocks
}

func whitelistModalButton(serviceID, hostname, tab, label string) sdk.Button {
	return sdk.Button{
		Label:  label,
		Action: "whitelist_save",
		Style:  "ghost",
		Values: map[string]string{"service_id": serviceID, "tab": tab},
		Modal: &sdk.ModalSpec{
			Title:       "设置豁免：" + hostname,
			Description: "推荐按需选择局部豁免范围（例如仅豁免二次虚拟化），继续保留挖矿与发包攻击检测。",
			SubmitLabel: "保存豁免",
			Fields: []sdk.FormField{
				{
					Key: "scope", Label: "豁免范围", Type: "select", Value: "nested_virt", Required: true,
					Options: []sdk.SelectOption{
						{Value: "nested_virt", Label: "仅二次虚拟化"},
						{Value: "containers", Label: "仅容器/NAT 规则"},
						{Value: "network_abuse", Label: "仅网络行为(P2P/Tor/连接数)"},
						{Value: "resource_abuse", Label: "仅持续资源高占用"},
						{Value: "all", Label: "全部风险项"},
					},
				},
				{Key: "reason", Label: "豁免原因", Type: "textarea", Required: true, Placeholder: "请填写授权工单号或业务说明"},
			},
		},
	}
}

func resolveTab(input map[string]string) string {
	t := firstNonEmpty(input["tab"], input["_ui_tab"], "risks")
	switch t {
	case "risks", "all", "incidents", "whitelists":
		return t
	default:
		return "risks"
	}
}

func whitelistScopeLabel(scope string) string {
	switch scope {
	case "all":
		return "全部风险项"
	case "nested_virt":
		return "二次虚拟化"
	case "containers":
		return "容器/NAT 规则"
	case "network_abuse":
		return "网络行为(P2P/Tor)"
	case "resource_abuse":
		return "资源高占用"
	default:
		return scope
	}
}

func incidentKindLabel(kind string) string {
	switch kind {
	case "alert":
		return "风险告警"
	case "power_shutdown":
		return "优雅关机"
	case "power_stop":
		return "强制断电"
	case "whitelist":
		return "白名单"
	case "ack":
		return "人工核查"
	case "forensics":
		return "深入取证"
	case "scan_summary":
		return "巡检完成"
	default:
		return kind
	}
}

func qgaStatusLabel(st string) string {
	switch st {
	case "ok":
		return "在线"
	case "exec_blocked":
		return "封禁exec"
	case "offline":
		return "失联"
	case "skipped_windows":
		return "跳过(Windows)"
	case "skipped_stopped":
		return "跳过(已关机)"
	case "skipped_lxc":
		return "LXC模式"
	case "skipped_host_gate":
		return "跳过(宿主门控)"
	default:
		return firstNonEmpty(st, "-")
	}
}

func qgaStatusTone(st string) string {
	switch st {
	case "ok":
		return "success"
	case "offline", "exec_blocked":
		return "danger"
	default:
		return "neutral"
	}
}

type nodeAgg struct {
	ID      string
	Name    string
	Total   int
	Audited int
	Crit    int
	High    int
	Med     int
	QGAOff  int
}

func buildNodePosture(services []sdk.Service, sumByID map[string]AuditSummary, cfg Settings) ([]sdk.SelectOption, *sdk.Block) {
	byID := map[string]*nodeAgg{}
	for i := range services {
		svc := &services[i]
		if !cfg.InScope(svc) || svc.Node.ID == "" {
			continue
		}
		agg := byID[svc.Node.ID]
		if agg == nil {
			agg = &nodeAgg{ID: svc.Node.ID, Name: firstNonEmpty(svc.Node.Name, svc.Node.ID)}
			byID[svc.Node.ID] = agg
		}
		agg.Total++
		if sm, ok := sumByID[svc.ID]; ok {
			agg.Audited++
			switch sm.Severity {
			case SevCritical:
				agg.Crit++
			case SevHigh:
				agg.High++
			case SevMedium:
				agg.Med++
			}
			if sm.QGAStatus == "offline" || sm.QGAStatus == "exec_blocked" {
				agg.QGAOff++
			}
		}
	}
	list := make([]*nodeAgg, 0, len(byID))
	for _, a := range byID {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })

	opts := []sdk.SelectOption{{Value: "", Label: "全部节点"}}
	for _, a := range list {
		opts = append(opts, sdk.SelectOption{Value: a.ID, Label: a.Name})
	}
	if len(list) < 2 {
		return opts, nil
	}
	rows := make([]sdk.Row, 0, len(list))
	for _, a := range list {
		critHigh := a.Crit + a.High
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: a.Name, Mono: true},
				{Text: fmt.Sprintf("%d / %d", a.Audited, a.Total), Mono: true},
				{Text: strconv.Itoa(critHigh), Tone: toneIfPos(critHigh, "danger", "success"), Mono: true},
				{Text: strconv.Itoa(a.Med), Tone: toneIfPos(a.Med, "warning", "neutral"), Mono: true},
				{Text: strconv.Itoa(a.QGAOff), Tone: toneIfPos(a.QGAOff, "danger", "success"), Mono: true},
			},
		})
	}
	blk := &sdk.Block{
		Type:    "table",
		Title:   "各节点安全态势分布",
		Columns: []string{"节点", "已审计 / 总数", "严重 / 高危", "中危", "QGA 失联/封禁"},
		Rows:    rows,
	}
	return opts, blk
}

func buildDeepDiagnosisBlock(diag *DeepForensicsDiagnosis) sdk.Block {
	tone := "warning"
	if diag.SuspectedEvasion {
		tone = "danger"
	} else if diag.Kind == "guest_stopped" || diag.Kind == "guest_windows" {
		tone = "info"
	}
	text := diag.Detail
	if diag.RawError != "" {
		text += "\n\n原始返回：" + diag.RawError
	}
	return sdk.Block{
		Type:  "callout",
		Tone:  tone,
		Title: diag.Title,
		Text:  text,
	}
}

func buildDeepForensicsBlocks(deep *DeepForensicsRecord, serviceID, activeTab string) []sdk.Block {
	var blocks []sdk.Block
	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: fmt.Sprintf("实时深入取证结果：%s（%s）", deepScopeLabelZH(deep.Scope), deep.CapturedAt),
		Text:  fmt.Sprintf("操作人：%s · 仅执行只读命令，未修改客机配置或读取敏感凭证（24 小时内有效缓存）。", firstNonEmpty(deep.CapturedBy, "admin")),
	})
	if len(deep.NATDecoded) > 0 {
		blocks = append(blocks, sdk.Block{
			Type: "code",
			Code: &sdk.CodeBlockSpec{
				Title:     fmt.Sprintf("端口转发映射（去重 %d 条）", len(deep.NATDecoded)),
				Filename:  fmt.Sprintf("nat-decoded-%s.txt", deep.Hostname),
				Language:  "text",
				Code:      strings.Join(deep.NATDecoded, "\n"),
				CopyLabel: "复制转发清单",
				MaxLines:  16,
			},
		})
	}
	for _, sec := range deep.Sections {
		blocks = append(blocks, sdk.Block{
			Type: "code",
			Code: &sdk.CodeBlockSpec{
				Title:     sec.Title,
				Filename:  fmt.Sprintf("deep-%s-%s.txt", strings.ToLower(sec.Key), deep.Hostname),
				Language:  "text",
				Code:      sec.Content,
				CopyLabel: "复制此模块",
				MaxLines:  18,
			},
		})
	}
	if activeTab != "" {
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{Label: "清除深入取证缓存", Action: "clear_deep", Values: map[string]string{"service_id": serviceID, "inspect_id": serviceID, "tab": activeTab}, Style: "ghost"},
			},
		})
	}
	return blocks
}

func csvSafeCell(s string) string {
	t := strings.TrimLeft(s, " ")
	if t != "" {
		switch t[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

func buildAuditCSV(sums []AuditSummary) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"service_id", "hostname", "vmid", "node", "ipv4", "user_email", "plan", "risk_score", "severity", "qga_status", "avg_cpu_pct", "avg_net_out_mbps", "avg_disk_io_mbps", "categories", "top_rule", "whitelisted", "acknowledged", "scanned_at"})
	for _, sm := range sums {
		_ = w.Write([]string{
			csvSafeCell(sm.ServiceID),
			csvSafeCell(sm.Hostname),
			strconv.Itoa(int(sm.VMID)),
			csvSafeCell(sm.NodeName),
			csvSafeCell(sm.IPv4),
			csvSafeCell(sm.UserEmail),
			csvSafeCell(sm.PlanName),
			strconv.Itoa(sm.RiskScore),
			csvSafeCell(severityLabelZH(sm.Severity)),
			csvSafeCell(qgaStatusLabel(sm.QGAStatus)),
			fmt.Sprintf("%.1f", sm.AvgCPUPct),
			fmt.Sprintf("%.1f", sm.AvgNetOutMbps),
			fmt.Sprintf("%.1f", sm.AvgDiskIOMbps),
			csvSafeCell(strings.Join(sm.Categories, "|")),
			csvSafeCell(sm.TopRuleTitle),
			strconv.FormatBool(sm.Whitelisted),
			strconv.FormatBool(sm.Acknowledged),
			csvSafeCell(sm.ScannedAt),
		})
	}
	w.Flush()
	return buf.String()
}

func formatCategoryList(cats []string) string {
	if len(cats) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(cats))
	for _, c := range cats {
		parts = append(parts, categoryLabelZH(c))
	}
	return strings.Join(parts, " / ")
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func toneIfPos(n int, posTone, zeroTone string) string {
	if n > 0 {
		return posTone
	}
	return zeroTone
}

func boolZH(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}
