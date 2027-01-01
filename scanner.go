package main

import (
	"fmt"
	"strings"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

const (
	fleetBatchPerStage = 6
	fleetStageBudget   = 40 * time.Second
	patrolScheduleKey  = "auto_patrol"
	jobKindFleetScan   = "fleet_scan"
	jobKindSingleScan  = "single_scan"
)

func loadTemplateOSMap() map[string]string {
	tmpls, err := host.ListTemplates()
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(tmpls)*2)
	for _, t := range tmpls {
		if t.ID != "" {
			out[t.ID] = t.OSFamily
		}
		if t.Slug != "" {
			out[t.Slug] = t.OSFamily
		}
	}
	return out
}

func resolveOSFamily(svc *sdk.Service, osMap map[string]string) string {
	if svc == nil || osMap == nil {
		return ""
	}
	if svc.TemplateID != "" {
		if f := osMap[svc.TemplateID]; f != "" {
			return f
		}
	}
	if svc.TemplateSlug != "" {
		if f := osMap[svc.TemplateSlug]; f != "" {
			return f
		}
	}
	return ""
}

// listAllLiveServices pages through ListServices until all non-terminated rows are collected.
func listAllLiveServices() ([]sdk.Service, error) {
	var all []sdk.Service
	offset := 0
	for page := 0; page < 20; page++ {
		rows, total, err := host.ListServices("", "", 500, offset)
		if err != nil {
			return all, err
		}
		all = append(all, rows...)
		if len(rows) < 500 || (total > 0 && len(all) >= total) {
			break
		}
		offset += len(rows)
	}
	return all, nil
}

// ScanSingleService runs read-only PVE RRD metrics + QGA guest probe (when
// applicable), persists report & summary, and emits a cooldown-guarded alert.
func ScanSingleService(svc *sdk.Service, osMap map[string]string, cfg Settings, trigger string) (*AuditReport, bool, error) {
	if svc == nil || svc.ID == "" {
		return nil, false, fmt.Errorf("service is empty")
	}
	now := host.Now().UTC()
	wl, _ := LoadWhitelist(svc.ID)

	// 1. PVE 1-hour RRD metrics (works even when QGA is offline or Windows).
	metrics, metricsErr := host.ServiceMetrics(svc.ID)
	if metricsErr != nil {
		host.Log("warn", "service.metrics failed for "+svc.ID+": "+metricsErr.Error())
	}

	// 2. Single read-only QGA probe for running Linux guests.
	osFamily := resolveOSFamily(svc, osMap)
	var probe *GuestProbeSnapshot
	var qgaErr error
	isStopped := svc.PowerState != "" && !strings.EqualFold(svc.PowerState, "running")
	isWin := isWindowsService(svc, osFamily)
	if !isStopped && !isWin {
		rep, err := host.GuestExec(svc.ID, BuildGuestProbeScript(), cfg.QGATimeoutSec)
		if err != nil {
			qgaErr = err
		} else if rep.Exited && rep.ExitCode != 0 && strings.TrimSpace(rep.Stdout) == "" {
			qgaErr = fmt.Errorf("probe exit %d: %s", rep.ExitCode, clipRunes(strings.TrimSpace(rep.Stderr), 160))
		} else {
			parsed, perr := ParseGuestProbe(rep.Stdout)
			if perr != nil {
				qgaErr = perr
			} else {
				probe = parsed
			}
		}
	}

	report := AnalyzeService(svc, osFamily, probe, qgaErr, metrics, wl, cfg, now)
	if err := SaveReport(report); err != nil {
		return report, false, err
	}

	// 3. Emit alert if risk meets threshold and not in cooldown.
	alertSent := maybeEmitRiskAlert(report, cfg, trigger)
	return report, alertSent, nil
}

const (
	tgLineBreak          = " \u2028"
	tgSectionBreak       = " \u2028\u2028"
	staffAlertTopicTitle = "🛡️ VM安全审计"
)

func severityEmoji(sev string) string {
	switch sev {
	case SevCritical:
		return "🔴"
	case SevHigh:
		return "🟠"
	case SevMedium:
		return "🟡"
	case SevLow:
		return "🔵"
	default:
		return "🟢"
	}
}

func triggerLabelZH(trigger string) string {
	switch {
	case trigger == "fleet:all":
		return "全量巡检"
	case trigger == "fleet:risky":
		return "高危复检"
	case trigger == "job:single_scan":
		return "自动首检"
	case trigger == "manual":
		return "手动单扫"
	case strings.HasPrefix(trigger, "staff:"):
		return "管理员手动"
	case strings.HasPrefix(trigger, "api:"):
		return "API 触发"
	case strings.HasPrefix(trigger, "upgrade:"):
		return "升级重扫"
	default:
		return firstNonEmpty(trigger, "定时巡检")
	}
}

// FormatStaffAlert builds a Telegram-safe title and body using U+2028 line
// separators so multi-line formatting survives host plainText (<0x20) stripping.
func FormatStaffAlert(rep *AuditReport, trigger string) (string, string) {
	title := clipRunes(fmt.Sprintf("%s VM安全审计｜%s (%d分)｜%s",
		severityEmoji(rep.Severity), severityLabelZH(rep.Severity), rep.RiskScore, rep.Hostname), 180)

	var sections []string
	var meta []string
	meta = append(meta, fmt.Sprintf("🖥 实例：%s（VMID %d · %s）", rep.Hostname, rep.VMID, firstNonEmpty(rep.NodeName, "-")))
	meta = append(meta, fmt.Sprintf("🌐 地址：%s｜套餐：%s", firstNonEmpty(rep.IPv4, "-"), firstNonEmpty(rep.PlanName, "-")))
	meta = append(meta, fmt.Sprintf("👤 客户：%s", firstNonEmpty(rep.UserEmail, "-")))
	meta = append(meta, fmt.Sprintf("🛡 评估：%d 分（%s）· QGA %s · %s",
		rep.RiskScore, severityLabelZH(rep.Severity), qgaStatusLabel(rep.QGAStatus), triggerLabelZH(trigger)))
	if rep.RRD.Samples > 0 {
		meta = append(meta, fmt.Sprintf("📊 1h指标：CPU %.1f%% (峰值 %.1f%%) · 出向 %.1f Mbps · IO %.1f MB/s",
			rep.RRD.AvgCPUPct, rep.RRD.MaxCPUPct, rep.RRD.AvgNetOutMbps, rep.RRD.AvgDiskIOMbps))
	}
	sections = append(sections, strings.Join(meta, tgLineBreak))

	var rules []string
	cnt := 0
	for _, f := range rep.Findings {
		if f.Score <= 0 || f.Exempted {
			continue
		}
		if cnt < 5 {
			rules = append(rules, fmt.Sprintf("▸ [%s +%d] %s", severityLabelZH(f.Severity), f.Score, f.Title))
			if ev := strings.TrimSpace(clipRunes(f.Evidence, 140)); ev != "" {
				rules = append(rules, "   └ "+ev)
			}
		}
		cnt++
	}
	if cnt > 0 {
		header := fmt.Sprintf("⚠️ 命中规则（%d 项）", cnt)
		if cnt > 5 {
			header = fmt.Sprintf("⚠️ 命中规则（展示前 5 / 共 %d 项）", cnt)
		}
		sections = append(sections, header+tgLineBreak+strings.Join(rules, tgLineBreak))
	}

	sections = append(sections, "💡 请点击下方按钮或登录后台「插件 → VM 安全审计」复核处置。")
	body := clipRunes(strings.Join(sections, tgSectionBreak), 3400)
	return title, body
}

// FormatTestStaffAlert renders a connectivity test message with the same layout.
func FormatTestStaffAlert(actorLabel string, cfg Settings) (string, string) {
	title := "🟢 VM安全审计｜连通性测试"
	lines := []string{
		fmt.Sprintf("👤 操作人：%s", firstNonEmpty(actorLabel, "admin")),
		fmt.Sprintf("📡 推送通道：%s", cfg.AlertChannel),
		fmt.Sprintf("🎯 告警阈值：%s｜冷却：%d 小时", severityLabelZH(cfg.AlertMinLevel), cfg.AlertCooldownHours),
		"💡 当前告警通道工作正常（v1.1.0 多行排版已启用）。",
	}
	return title, strings.Join(lines, tgLineBreak)
}

func maybeEmitRiskAlert(rep *AuditReport, cfg Settings, trigger string) bool {
	if rep == nil || cfg.AlertChannel == "off" || rep.Acknowledged {
		return false
	}
	if severityRank(rep.Severity) < severityRank(cfg.AlertMinLevel) {
		return false
	}
	if AlertInCooldown(rep.ServiceID) {
		return false
	}

	title, body := FormatStaffAlert(rep, trigger)
	_, err := host.NotifyStaffAlert(cfg.AlertChannel, title, body, staffAlertTopicTitle)
	inc := IncidentRecord{
		Time:      host.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Kind:      "alert",
		Severity:  rep.Severity,
		ServiceID: rep.ServiceID,
		Hostname:  rep.Hostname,
		Actor:     trigger,
		Title:     firstNonEmpty(rep.TopRuleTitle, "风险告警"),
		Detail:    fmt.Sprintf("评分=%d, 规则数=%d, 通道=%s", rep.RiskScore, rep.FindingCount, cfg.AlertChannel),
		AlertSent: err == nil,
	}
	if err != nil {
		inc.AlertError = clipRunes(err.Error(), 200)
		host.Log("warn", "staff alert failed for "+rep.ServiceID+": "+err.Error())
	} else {
		SetAlertCooldown(rep.ServiceID, rep.Severity, cfg.AlertCooldownHours)
	}
	_ = AppendIncident(inc)
	_ = host.AuditWrite("vm_audit.alert", "service", rep.ServiceID,
		fmt.Sprintf("severity=%s score=%d top=%s sent=%v", rep.Severity, rep.RiskScore, rep.TopRuleTitle, err == nil), "ok")
	return err == nil
}

// EnqueueFleetScan starts an asynchronous multi-stage fleet patrol job.
func EnqueueFleetScan(mode, actorLabel string) (string, bool, error) {
	if mode != "risky" {
		mode = "all"
	}
	if acq, tok, _, lerr := host.LockAcquire("lock:enqueue_fleet", 10); lerr == nil && acq {
		defer func() { _, _ = host.LockRelease("lock:enqueue_fleet", tok) }()
	}
	st := LoadFleetStats()
	if st.ActiveJobID != "" {
		if j, err := host.JobGet(st.ActiveJobID); err == nil && j != nil && (j.Status == "queued" || j.Status == "running") {
			return j.ID, true, nil
		}
	}
	idem := ""
	if strings.HasPrefix(actorLabel, "schedule:") {
		bucket := host.Now().UTC().Format("200601021504")
		idem = fmt.Sprintf("fleet:%s:%s", mode, bucket)
	}
	jobID, err := host.JobEnqueue(jobKindFleetScan, map[string]any{
		"mode":  mode,
		"actor": actorLabel,
	}, "", idem, 0, 3, 90)
	if err != nil {
		return "", false, err
	}
	nowStr := host.Now().UTC().Format("2006-01-02T15:04:05Z")
	st.ActiveJobID = jobID
	st.LastJobID = jobID
	st.LastMode = mode
	st.LastActor = actorLabel
	st.LastStartedAt = nowStr
	st.LastStatus = "running"
	st.LastError = ""
	_ = SaveFleetStats(st)
	return jobID, false, nil
}

// RunFleetScanJob executes one bounded stage of a multi-stage fleet patrol job.
func RunFleetScanJob(req *sdk.Request, cfg Settings) *sdk.Response {
	if req.Job == nil {
		return &sdk.Response{Error: "missing job context"}
	}
	jobID := req.Job.ID
	stageStart := host.Now()

	st, exists, err := LoadFleetScanState(jobID)
	if err != nil {
		return &sdk.Response{Error: "load fleet scan state: " + err.Error()}
	}
	if !exists {
		mode, _ := req.Job.Payload["mode"].(string)
		if mode != "risky" {
			mode = "all"
		}
		actor, _ := req.Job.Payload["actor"].(string)
		if actor == "" {
			actor = "system"
		}
		services, lerr := listAllLiveServices()
		if lerr != nil {
			return &sdk.Response{Error: "list services: " + lerr.Error()}
		}
		liveIDs := make(map[string]bool, len(services))
		for _, svc := range services {
			liveIDs[svc.ID] = true
		}
		// Prune stale summaries for terminated/missing services.
		if sums, serr := LoadAllSummaries(); serr == nil {
			for _, sm := range sums {
				if !liveIDs[sm.ServiceID] {
					DeleteServiceRecords(sm.ServiceID)
				}
			}
		}
		sumMap := map[string]AuditSummary{}
		if mode == "risky" {
			if sums, serr := LoadAllSummaries(); serr == nil {
				for _, sm := range sums {
					sumMap[sm.ServiceID] = sm
				}
			}
		}
		targets := make([]string, 0, len(services))
		for i := range services {
			svc := &services[i]
			if !cfg.InScope(svc) || !strings.EqualFold(svc.Status, "active") {
				continue
			}
			if mode == "risky" {
				if sm, ok := sumMap[svc.ID]; ok && sm.Severity == SevClean && sm.QGAStatus == "ok" {
					continue
				}
			}
			targets = append(targets, svc.ID)
		}
		st = &FleetScanState{
			JobID:     jobID,
			Mode:      mode,
			Actor:     actor,
			StartedAt: stageStart.UTC().Format("2006-01-02T15:04:05Z"),
			TargetIDs: targets,
		}
		if err := SaveFleetScanState(st); err != nil {
			return &sdk.Response{Error: "save fleet scan state: " + err.Error()}
		}
		_ = host.JobProgress(2, "已锁定巡检目标", fmt.Sprintf("mode=%s targets=%d", mode, len(targets)))
	}

	osMap := loadTemplateOSMap()
	processedThisStage := 0
	for st.Cursor < len(st.TargetIDs) && processedThisStage < fleetBatchPerStage {
		if processedThisStage > 0 && host.Now().Sub(stageStart) >= fleetStageBudget {
			break
		}
		sid := st.TargetIDs[st.Cursor]
		st.Cursor++
		processedThisStage++

		svc, gerr := host.GetService(sid)
		if gerr != nil || svc == nil {
			st.Errors++
			continue
		}
		if !cfg.InScope(svc) || !strings.EqualFold(svc.Status, "active") {
			continue
		}
		rep, alerted, serr := ScanSingleService(svc, osMap, cfg, "fleet:"+st.Mode)
		if serr != nil {
			st.Errors++
			host.Log("warn", "scan service "+sid+" failed: "+serr.Error())
		} else if rep != nil {
			st.Scanned++
			if alerted {
				st.AlertsSent++
			}
			switch rep.Severity {
			case SevCritical:
				st.Critical++
			case SevHigh:
				st.High++
			case SevMedium:
				st.Medium++
			}
			if rep.QGAStatus == "offline" {
				st.QGAOffline++
			}
		}
		pct := 95
		if len(st.TargetIDs) > 0 {
			pct = (st.Cursor * 95) / len(st.TargetIDs)
			if pct < 5 {
				pct = 5
			}
		}
		_ = host.JobProgress(pct, fmt.Sprintf("巡检中 %d/%d", st.Cursor, len(st.TargetIDs)),
			fmt.Sprintf("%s (%s)", svc.Hostname, sid))
	}

	// More VMs remaining -> checkpoint and requeue next stage.
	if st.Cursor < len(st.TargetIDs) {
		if err := SaveFleetScanState(st); err != nil {
			return &sdk.Response{Error: "checkpoint fleet scan: " + err.Error()}
		}
		return &sdk.Response{RequeueAfter: 2}
	}

	// Final stage: publish stats, send patrol summary alert if critical/high found.
	DeleteFleetScanState(jobID)
	finishedAt := host.Now().UTC().Format("2006-01-02T15:04:05Z")
	fs := FleetStats{
		ActiveJobID:    "",
		LastJobID:      jobID,
		LastMode:       st.Mode,
		LastActor:      st.Actor,
		LastStartedAt:  st.StartedAt,
		LastFinishedAt: finishedAt,
		LastStatus:     "succeeded",
		LastScanned:    st.Scanned,
		LastCritical:   st.Critical,
		LastHigh:       st.High,
		LastMedium:     st.Medium,
		LastQGAOffline: st.QGAOffline,
	}
	_ = SaveFleetStats(fs)
	_ = AppendIncident(IncidentRecord{
		Time:      finishedAt,
		Kind:      "scan_summary",
		Severity:  summarySeverity(st.Critical, st.High, st.Medium),
		Actor:     st.Actor,
		Title:     fmt.Sprintf("巡检完成（%s）：已扫 %d 台", st.Mode, st.Scanned),
		Detail:    fmt.Sprintf("严重=%d 高危=%d 中危=%d QGA失联=%d 告警推送=%d 异常=%d", st.Critical, st.High, st.Medium, st.QGAOffline, st.AlertsSent, st.Errors),
		AlertSent: st.AlertsSent > 0,
	})
	_ = host.AuditWrite("vm_audit.fleet_scan", "plugin", "idc_vm_audit",
		fmt.Sprintf("mode=%s scanned=%d critical=%d high=%d medium=%d qga_offline=%d alerts=%d",
			st.Mode, st.Scanned, st.Critical, st.High, st.Medium, st.QGAOffline, st.AlertsSent), "ok")
	_ = host.JobProgress(100, "巡检完成", fmt.Sprintf("scanned=%d critical=%d high=%d", st.Scanned, st.Critical, st.High))
	return &sdk.Response{
		JobResult: map[string]any{
			"mode":        st.Mode,
			"scanned":     st.Scanned,
			"critical":    st.Critical,
			"high":        st.High,
			"medium":      st.Medium,
			"qga_offline": st.QGAOffline,
			"alerts_sent": st.AlertsSent,
			"errors":      st.Errors,
		},
	}
}

func RunSingleScanJob(req *sdk.Request, cfg Settings) *sdk.Response {
	sid := ""
	if req.Service != nil && req.Service.ID != "" {
		sid = req.Service.ID
	}
	if sid == "" && req.Job != nil && req.Job.Payload != nil {
		sid, _ = req.Job.Payload["service_id"].(string)
	}
	if sid == "" {
		return &sdk.Response{Error: "missing service_id"}
	}
	svc, err := host.GetService(sid)
	if err != nil || svc == nil {
		return &sdk.Response{Error: "service not found"}
	}
	if !cfg.InScope(svc) {
		return &sdk.Response{JobResult: map[string]any{"skipped": true, "reason": "out_of_scope"}}
	}
	_ = host.JobProgress(20, "采集指标与客机只读探针", svc.Hostname)
	rep, alerted, serr := ScanSingleService(svc, loadTemplateOSMap(), cfg, "job:single_scan")
	if serr != nil {
		return &sdk.Response{Error: "single scan: " + serr.Error()}
	}
	_ = host.JobProgress(100, "审计完成", fmt.Sprintf("risk=%d(%s)", rep.RiskScore, rep.Severity))
	return &sdk.Response{
		JobResult: map[string]any{
			"service_id": rep.ServiceID,
			"risk_score": rep.RiskScore,
			"severity":   rep.Severity,
			"qga_status": rep.QGAStatus,
			"alert_sent": alerted,
		},
	}
}

// SyncPatrolSchedule aligns the host cron schedule with current plugin settings.
func SyncPatrolSchedule(cfg Settings) (string, error) {
	if !cfg.AutoPatrolEnabled {
		_, err := host.ScheduleDelete(patrolScheduleKey)
		if err != nil {
			return "移除定时巡检失败: " + err.Error(), err
		}
		return "定时自动巡检已关闭", nil
	}
	sc, err := host.ScheduleUpsert(patrolScheduleKey, cfg.PatrolCron, cfg.PatrolTimezone, "", map[string]any{
		"kind": patrolScheduleKey,
	}, true)
	if err != nil {
		return "同步定时巡检失败: " + err.Error(), err
	}
	if sc != nil && sc.NextRunAt != "" {
		return "定时巡检已同步，下次执行：" + sc.NextRunAt, nil
	}
	return "定时巡检已同步", nil
}

func summarySeverity(crit, high, med int) string {
	switch {
	case crit > 0:
		return SevCritical
	case high > 0:
		return SevHigh
	case med > 0:
		return SevMedium
	default:
		return SevClean
	}
}
