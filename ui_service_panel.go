package main

import (
	"fmt"
	"strings"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

func handleAdminServicePanel(req *sdk.Request, cfg Settings) *sdk.Response {
	if req.Service == nil || req.Service.ID == "" {
		return &sdk.Response{Hidden: true}
	}
	svc := req.Service
	actorLabel := "staff:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "admin")

	var notice *sdk.Notice
	var audit string
	var deepDiag *DeepForensicsDiagnosis

	switch req.Action {
	case "scan_one":
		rep, alerted, err := ScanSingleService(svc, loadTemplateOSMap(), cfg, actorLabel)
		if err != nil {
			return &sdk.Response{UserError: "深度审计失败：" + err.Error(), Error: err.Error()}
		}
		txt := fmt.Sprintf("审计完成：风险评分 %d（%s，QGA=%s）", rep.RiskScore, severityLabelZH(rep.Severity), qgaStatusLabel(rep.QGAStatus))
		if alerted {
			txt += "，已推送告警"
		}
		notice = &sdk.Notice{Tone: severityTone(rep.Severity), Text: txt}
		audit = fmt.Sprintf("vm_audit service_panel scan %s score=%d", svc.ID, rep.RiskScore)

	case "deep_inspect":
		scope := NormalizeDeepScope(req.Input["scope"])
		rec, err := RunDeepForensics(svc, loadTemplateOSMap(), cfg, scope, actorLabel)
		if err != nil {
			prevRep, _, _ := LoadReport(svc.ID)
			deepDiag = DiagnoseDeepForensicsError(svc, prevRep, scope, err, host.Now())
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
				ServiceID: svc.ID,
				Hostname:  svc.Hostname,
				Actor:     actorLabel,
				Title:     "实时深入取证未成功：" + deepScopeLabelZH(scope),
				Detail:    deepDiag.ShortNotice,
			})
			audit = fmt.Sprintf("vm_audit service_panel deep_inspect_failed %s scope=%s kind=%s", svc.ID, scope, deepDiag.Kind)
			break
		}
		notice = &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("深入取证完成：%s（%d 个模块，解析 %d 条去重 NAT 规则）", deepScopeLabelZH(scope), len(rec.Sections), len(rec.NATDecoded)),
		}
		audit = fmt.Sprintf("vm_audit service_panel deep_inspect %s scope=%s", svc.ID, scope)

	case "whitelist_save":
		scope := strings.TrimSpace(req.Input["scope"])
		switch scope {
		case "all", "nested_virt", "containers", "resource_abuse", "network_abuse":
		default:
			scope = "nested_virt"
		}
		reason := clipRunes(strings.TrimSpace(req.Input["reason"]), 240)
		if reason == "" {
			return &sdk.Response{UserError: "请填写豁免原因"}
		}
		wl := &WhitelistEntry{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			Scope:     scope,
			Reason:    reason,
			CreatedBy: actorLabel,
			CreatedAt: host.Now().UTC().Format("2006-01-02T15:04:05Z"),
		}
		if err := SaveWhitelist(wl); err != nil {
			return &sdk.Response{UserError: "保存白名单失败：" + err.Error()}
		}
		if rep, ok, _ := LoadReport(svc.ID); ok {
			ReapplyWhitelistToReport(rep, wl)
			_ = SaveReport(rep)
		}
		_ = AppendIncident(IncidentRecord{
			Kind:      "whitelist",
			Severity:  SevInfo,
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			Actor:     actorLabel,
			Title:     "已添加白名单豁免：" + whitelistScopeLabel(scope),
			Detail:    reason,
		})
		notice = &sdk.Notice{Tone: "success", Text: "已设置白名单豁免：" + whitelistScopeLabel(scope)}
		audit = "vm_audit whitelist_save " + svc.ID + " scope=" + scope

	case "whitelist_remove":
		_ = DeleteWhitelist(svc.ID)
		if rep, ok, _ := LoadReport(svc.ID); ok {
			ReapplyWhitelistToReport(rep, nil)
			_ = SaveReport(rep)
		}
		notice = &sdk.Notice{Tone: "info", Text: "已取消白名单豁免"}
		audit = "vm_audit whitelist_remove " + svc.ID

	case "power_shutdown", "power_stop":
		cmd := "shutdown"
		label := "优雅关机 (ACPI)"
		if req.Action == "power_stop" {
			cmd = "stop"
			label = "强制断电止损"
		}
		if err := host.ServicePower(svc.ID, cmd); err != nil {
			return &sdk.Response{UserError: label + "失败：" + err.Error(), Error: err.Error()}
		}
		_ = AppendIncident(IncidentRecord{
			Kind:      req.Action,
			Severity:  SevHigh,
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			Actor:     actorLabel,
			Title:     "已下发" + label,
			Detail:    "管理员于服务器详情页安全面板处置",
		})
		notice = &sdk.Notice{Tone: "warning", Text: "已下发" + label + "指令"}
		audit = "vm_audit " + req.Action + " " + svc.ID
	}

	rep, ok, _ := LoadReport(svc.ID)
	wl, _ := LoadWhitelist(svc.ID)

	var blocks []sdk.Block
	if !ok {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "尚未执行安全审计",
			Text:  "点击下方按钮即可通过 QGA 只读探针与 PVE RRD 指标立即完成一次深度合规取证。",
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  severityTone(rep.Severity),
			Title: fmt.Sprintf("风险评分：%d（%s）", rep.RiskScore, severityLabelZH(rep.Severity)),
			Text:  firstNonEmpty(rep.TopRuleTitle, "未检测到二次虚拟化、挖矿、发包扫描或持续异常资源占用。"),
		})
		headline, bullets, verifyHint := ExplainReportPlainly(rep)
		explainText := headline
		if len(bullets) > 0 {
			explainText += "\n\n" + strings.Join(bullets, "\n")
		}
		if verifyHint != "" {
			explainText += "\n\n" + verifyHint
		}
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  severityTone(rep.Severity),
			Title: "审计结论",
			Text:  explainText,
		})
		items := []sdk.KV{
			{Label: "QGA 状态", Value: qgaStatusLabel(rep.QGAStatus), Tone: qgaStatusTone(rep.QGAStatus)},
			{Label: "1h CPU 均值/峰值", Value: fmt.Sprintf("%.1f%% / %.1f%%", rep.RRD.AvgCPUPct, rep.RRD.MaxCPUPct), Mono: true},
			{Label: "1h 出向带宽", Value: fmt.Sprintf("%.1f / %.1f Mbps", rep.RRD.AvgNetOutMbps, rep.RRD.MaxNetOutMbps), Mono: true},
			{Label: "1h 磁盘 IO", Value: fmt.Sprintf("%.1f / %.1f MB/s", rep.RRD.AvgDiskIOMbps, rep.RRD.MaxDiskIOMbps), Mono: true},
			{Label: "最近审计", Value: rep.ScannedAt, Mono: true},
		}
		if wl != nil {
			items = append(items, sdk.KV{Label: "白名单豁免", Value: whitelistScopeLabel(wl.Scope), Tone: "info"})
		}
		blocks = append(blocks, sdk.Block{Type: "kv", Items: items})

		if len(rep.Findings) > 0 {
			rows := make([]sdk.Row, 0, len(rep.Findings))
			for _, f := range rep.Findings {
				sev := severityLabelZH(f.Severity)
				tone := severityTone(f.Severity)
				if f.Exempted {
					sev += "(豁免)"
					tone = "neutral"
				}
				rows = append(rows, sdk.Row{
					Cells: []sdk.Cell{
						{Text: sev, Tone: tone},
						{Text: categoryLabelZH(f.Category)},
						{Text: f.Title, Sub: f.Evidence},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "命中规则",
				Columns: []string{"等级", "类别", "规则与证据"},
				Rows:    rows,
			})
		}

		if rep.FindingCount > 0 {
			noticeText := FormatCustomerNotice(rep)
			if noticeText == "" {
				noticeText = rep.CustomerNotice
			}
			blocks = append(blocks, sdk.Block{
				Type: "code",
				Code: &sdk.CodeBlockSpec{
					Title:     "客户工单通知模板",
					Filename:  fmt.Sprintf("notice-%s.txt", svc.Hostname),
					Language:  "text",
					Code:      noticeText,
					CopyLabel: "复制工单内容",
					MaxLines:  12,
				},
			})
		}
		if rep.FindingCount > 0 {
			summaryText := rep.ProbeSummary
			if rep.ProbeSnapshot != nil {
				summaryText = FormatProbeSummary(rep)
			}
			if summaryText != "" {
				blocks = append(blocks, sdk.Block{
					Type: "code",
					Code: &sdk.CodeBlockSpec{
						Title:     "技术取证原始摘要",
						Filename:  fmt.Sprintf("audit-%s.txt", svc.Hostname),
						Language:  "text",
						Code:      summaryText,
						CopyLabel: "复制取证摘要",
						MaxLines:  14,
					},
				})
			}
		}
	}

	if deepDiag != nil {
		blocks = append(blocks, buildDeepDiagnosisBlock(deepDiag))
	}

	if deep, dok, _ := LoadDeepForensics(svc.ID); dok && deep != nil {
		blocks = append(blocks, buildDeepForensicsBlocks(deep, svc.ID, "")...)
	}

	btns := []sdk.Button{
		{Label: "立即审计", Action: "scan_one", Style: "primary"},
		{Label: "深入取证", Action: "deep_inspect", Values: map[string]string{"scope": "all"}, Style: "secondary"},
		{Label: "查容器/虚拟化", Action: "deep_inspect", Values: map[string]string{"scope": "virt"}, Style: "secondary"},
		{Label: "查进程树", Action: "deep_inspect", Values: map[string]string{"scope": "procs"}, Style: "secondary"},
		{Label: "查端口/NAT", Action: "deep_inspect", Values: map[string]string{"scope": "net"}, Style: "secondary"},
	}
	if wl != nil {
		btns = append(btns, sdk.Button{
			Label:   "取消豁免",
			Action:  "whitelist_remove",
			Style:   "secondary",
			Confirm: "确认取消该实例的白名单豁免？",
		})
	} else {
		btns = append(btns, whitelistModalButton(svc.ID, svc.Hostname, "", "设置豁免"))
	}
	btns = append(btns,
		sdk.Button{Label: "优雅关机", Action: "power_shutdown", Style: "secondary", Confirm: "确认对 " + svc.Hostname + " 发送优雅关机指令？"},
		sdk.Button{Label: "强制断电止损", Action: "power_stop", Style: "danger", Confirm: "将立即强制断电 " + svc.Hostname + "！", ConfirmInput: "STOP"},
	)
	blocks = append(blocks, sdk.Block{Type: "actions", Buttons: btns})

	return &sdk.Response{Blocks: blocks, Notice: notice, Audit: audit}
}
