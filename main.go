package main

import (
	"fmt"
	"strings"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

func handle(req *sdk.Request) *sdk.Response {
	if req == nil {
		return &sdk.Response{Error: "nil request"}
	}

	// Hard admin-only defense-in-depth gate: never render or operate for
	// customers or customer-facing surfaces even if misrouted.
	if strings.EqualFold(req.Actor.Type, "customer") {
		return &sdk.Response{Hidden: true, Error: "admin-only plugin"}
	}
	switch req.Kind {
	case sdk.KindClientPanel, sdk.KindClientPage, sdk.KindCheckoutHook, sdk.KindStreamAuth, sdk.KindFileAuth, sdk.KindWebhook:
		return &sdk.Response{Hidden: true, Error: "admin-only plugin"}
	}

	cfg := parseSettings(req.Config)

	if purged, _ := EnsureV102Migration(); purged > 0 && req.Kind != sdk.KindJob {
		_, _, _ = EnqueueFleetScan("all", "upgrade:v1.0.2")
	}

	switch req.Kind {
	case sdk.KindAdminPage:
		return handleAdminPage(req, cfg)
	case sdk.KindAdminServicePanel:
		return handleAdminServicePanel(req, cfg)
	case sdk.KindJob:
		return handleJob(req, cfg)
	case sdk.KindEvent:
		return handleEvent(req, cfg)
	case sdk.KindAPI:
		return handleAdminAPI(req, cfg)
	case "forensics":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{StatusCode: 400, UserError: "service_id is required", Data: map[string]any{"error": "service_id is required"}}
		}
		svc, err := host.GetService(sid)
		if err != nil || svc == nil {
			return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": "service not found"}}
		}
		scope := NormalizeDeepScope(req.Input["scope"])
		actorLabel := "api:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "staff")
		rec, ferr := RunDeepForensics(svc, loadTemplateOSMap(), cfg, scope, actorLabel)
		if ferr != nil {
			return &sdk.Response{StatusCode: 500, UserError: ferr.Error(), Error: ferr.Error(), Data: map[string]any{"error": ferr.Error()}}
		}
		return &sdk.Response{StatusCode: 200, Data: map[string]any{"forensics": rec}}

	default:
		return &sdk.Response{Hidden: true, Error: "unsupported request kind"}
	}
}

func handleJob(req *sdk.Request, cfg Settings) *sdk.Response {
	if req.Job == nil {
		return &sdk.Response{Error: "missing job context"}
	}
	switch req.Job.Kind {
	case jobKindFleetScan:
		return RunFleetScanJob(req, cfg)
	case jobKindSingleScan:
		return RunSingleScanJob(req, cfg)
	case "forensics":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{StatusCode: 400, UserError: "service_id is required", Data: map[string]any{"error": "service_id is required"}}
		}
		svc, err := host.GetService(sid)
		if err != nil || svc == nil {
			return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": "service not found"}}
		}
		scope := NormalizeDeepScope(req.Input["scope"])
		actorLabel := "api:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "staff")
		rec, ferr := RunDeepForensics(svc, loadTemplateOSMap(), cfg, scope, actorLabel)
		if ferr != nil {
			return &sdk.Response{StatusCode: 500, UserError: ferr.Error(), Error: ferr.Error(), Data: map[string]any{"error": ferr.Error()}}
		}
		return &sdk.Response{StatusCode: 200, Data: map[string]any{"forensics": rec}}

	default:
		return &sdk.Response{Error: "unknown job kind: " + req.Job.Kind}
	}
}

func handleEvent(req *sdk.Request, cfg Settings) *sdk.Response {
	if req.Event == nil {
		return &sdk.Response{}
	}
	switch req.Event.Name {
	case sdk.EventPluginEnabled, sdk.EventPluginConfigured:
		if _, err := SyncPatrolSchedule(cfg); err != nil {
			host.Log("warn", "sync patrol schedule failed: "+err.Error())
		}

	case sdk.EventPluginUpgraded:
		_ = ClearAllAlertCooldowns()
		if _, err := SyncPatrolSchedule(cfg); err != nil {
			host.Log("warn", "sync patrol schedule failed: "+err.Error())
		}

	case sdk.EventScheduleTriggered:
		kind, _ := req.Event.Payload["kind"].(string)
		if kind == patrolScheduleKey || kind == "" {
			if _, _, err := EnqueueFleetScan("all", "schedule:auto_patrol"); err != nil {
				host.Log("warn", "enqueue scheduled fleet scan failed: "+err.Error())
			}
		}

	case sdk.EventServiceProvisioned:
		if cfg.ScanOnProvision && req.Service != nil && cfg.InScope(req.Service) {
			sid := req.Service.ID
			_, err := host.JobEnqueue(jobKindSingleScan,
				map[string]any{"service_id": sid},
				sid,
				"init:"+sid,
				600, 2, 60)
			if err != nil {
				host.Log("warn", "enqueue provision initial scan failed: "+err.Error())
			}
		}

	case sdk.EventServiceReinstalled:
		if req.Service != nil && req.Service.ID != "" {
			sid := req.Service.ID
			_ = host.KVDelete(prefixSummary + sid)
			_ = host.KVDelete(prefixReport + sid)
			_ = host.KVDelete(prefixCooldown + sid)
			DeleteDeepForensics(sid)
			if cfg.InScope(req.Service) {
				hourBucket := host.Now().UTC().Format("2006010215")
				_, err := host.JobEnqueue(jobKindSingleScan,
					map[string]any{"service_id": sid},
					sid,
					"reinstall:"+sid+":"+hourBucket,
					300, 2, 60)
				if err != nil {
					host.Log("warn", "enqueue reinstall scan failed: "+err.Error())
				}
			}
		}

	case sdk.EventServiceMigrated:
		if req.Service != nil && req.Service.ID != "" && cfg.InScope(req.Service) {
			sid := req.Service.ID
			hourBucket := host.Now().UTC().Format("2006010215")
			_, err := host.JobEnqueue(jobKindSingleScan,
				map[string]any{"service_id": sid},
				sid,
				"migrate:"+sid+":"+hourBucket,
				120, 2, 60)
			if err != nil {
				host.Log("warn", "enqueue migrate scan failed: "+err.Error())
			}
		}

	case sdk.EventServiceSuspended:
		if req.Service != nil && req.Service.ID != "" {
			sid := req.Service.ID
			if rep, ok, _ := LoadReport(sid); ok {
				rep.ServiceStatus = "suspended"
				_ = SaveReport(rep)
			} else if sm, ok, _ := LoadSummary(sid); ok {
				sm.ServiceStatus = "suspended"
				_ = SaveSummary(sm)
			}
		}

	case sdk.EventServiceUnsuspended:
		if req.Service != nil && req.Service.ID != "" {
			sid := req.Service.ID
			if rep, ok, _ := LoadReport(sid); ok {
				rep.ServiceStatus = "active"
				_ = SaveReport(rep)
			} else if sm, ok, _ := LoadSummary(sid); ok {
				sm.ServiceStatus = "active"
				_ = SaveSummary(sm)
			}
			if cfg.InScope(req.Service) {
				hourBucket := host.Now().UTC().Format("2006010215")
				_, err := host.JobEnqueue(jobKindSingleScan,
					map[string]any{"service_id": sid},
					sid,
					"unsuspend:"+sid+":"+hourBucket,
					180, 2, 60)
				if err != nil {
					host.Log("warn", "enqueue unsuspend scan failed: "+err.Error())
				}
			}
		}

	case sdk.EventServiceTerminated:
		if req.Service != nil && req.Service.ID != "" {
			DeleteServiceRecords(req.Service.ID)
		}

	case sdk.EventJobFailed:
		jid, _ := req.Event.Payload["job_id"].(string)
		jkind, _ := req.Event.Payload["kind"].(string)
		errMsg, _ := req.Event.Payload["error"].(string)
		if jkind == jobKindFleetScan {
			st := LoadFleetStats()
			if st.ActiveJobID == jid || st.LastJobID == jid {
				st.ActiveJobID = ""
				st.LastStatus = "failed"
				st.LastError = clipRunes(errMsg, 300)
				_ = SaveFleetStats(st)
			}
			_ = AppendIncident(IncidentRecord{
				Kind:     "scan_summary",
				Severity: SevHigh,
				Actor:    "system",
				Title:    "批量巡检任务失败",
				Detail:   clipRunes(errMsg, 260),
			})
		}
	}
	return &sdk.Response{}
}

func handleAdminAPI(req *sdk.Request, cfg Settings) *sdk.Response {
	if !strings.EqualFold(req.Actor.Type, "staff") {
		return &sdk.Response{StatusCode: 403, Error: "staff only", Data: map[string]any{"error": "staff only"}}
	}
	switch req.Endpoint {
	case "overview":
		services, _ := listAllLiveServices()
		allSums, _ := LoadAllSummaries()
		sums := FilterSummariesInScope(allSums, services, cfg)
		inScope := 0
		for i := range services {
			if cfg.InScope(&services[i]) {
				inScope++
			}
		}
		crit, high, med, nested, miner := 0, 0, 0, 0, 0
		for _, sm := range sums {
			switch sm.Severity {
			case SevCritical:
				crit++
			case SevHigh:
				high++
			case SevMedium:
				med++
			}
			if containsString(sm.Categories, CatNestedVirt) {
				nested++
			}
			if containsString(sm.Categories, CatCryptoMining) || containsString(sm.Categories, CatNetworkAbuse) {
				miner++
			}
		}
		return &sdk.Response{
			StatusCode: 200,
			Data: map[string]any{
				"in_scope_total": inScope,
				"audited_total":  len(sums),
				"critical":       crit,
				"high":           high,
				"medium":         med,
				"nested_virt":    nested,
				"miner_or_abuse": miner,
				"fleet_stats":    LoadFleetStats(),
			},
		}

	case "findings":
		services, _ := listAllLiveServices()
		allSums, _ := LoadAllSummaries()
		sums := FilterSummariesInScope(allSums, services, cfg)
		minLevel := firstNonEmpty(req.Input["min_level"], "low")
		cat := strings.TrimSpace(req.Input["category"])
		nodeID := strings.TrimSpace(req.Input["node_id"])
		out := make([]AuditSummary, 0, len(sums))
		for _, sm := range sums {
			if severityRank(sm.Severity) < severityRank(minLevel) {
				continue
			}
			if cat != "" && !containsString(sm.Categories, cat) {
				continue
			}
			if nodeID != "" && sm.NodeID != nodeID {
				continue
			}
			out = append(out, sm)
		}
		return &sdk.Response{
			StatusCode: 200,
			Data: map[string]any{
				"findings": out,
				"total":    len(out),
			},
		}

	case "report":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{StatusCode: 400, UserError: "service_id is required", Data: map[string]any{"error": "service_id is required"}}
		}
		rep, ok, err := LoadReport(sid)
		if err != nil {
			return &sdk.Response{StatusCode: 500, Error: err.Error(), Data: map[string]any{"error": err.Error()}}
		}
		if !ok {
			return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": "no audit report for service"}}
		}
		return &sdk.Response{StatusCode: 200, Data: map[string]any{"report": rep}}

	case "scan":
		sid := strings.TrimSpace(req.Input["service_id"])
		actorLabel := "api:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "staff")
		if sid != "" {
			svc, err := host.GetService(sid)
			if err != nil || svc == nil {
				return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": "service not found"}}
			}
			rep, alerted, serr := ScanSingleService(svc, loadTemplateOSMap(), cfg, actorLabel)
			if serr != nil {
				return &sdk.Response{StatusCode: 500, Error: serr.Error(), Data: map[string]any{"error": serr.Error()}}
			}
			return &sdk.Response{
				StatusCode: 200,
				Data: map[string]any{
					"report":     rep,
					"alert_sent": alerted,
				},
			}
		}
		mode := req.Input["mode"]
		if mode != "risky" {
			mode = "all"
		}
		jobID, reused, err := EnqueueFleetScan(mode, actorLabel)
		if err != nil {
			return &sdk.Response{StatusCode: 500, Error: err.Error(), Data: map[string]any{"error": err.Error()}}
		}
		return &sdk.Response{
			StatusCode: 202,
			Data: map[string]any{
				"job_id": jobID,
				"mode":   mode,
				"reused": reused,
			},
		}

	case "export":
		services, _ := listAllLiveServices()
		allSums, _ := LoadAllSummaries()
		sums := FilterSummariesInScope(allSums, services, cfg)
		minLevel := strings.TrimSpace(req.Input["min_level"])
		cat := strings.TrimSpace(req.Input["category"])
		nodeID := strings.TrimSpace(req.Input["node_id"])
		out := make([]AuditSummary, 0, len(sums))
		for _, sm := range sums {
			if minLevel != "" && severityRank(sm.Severity) < severityRank(minLevel) {
				continue
			}
			if cat != "" && !containsString(sm.Categories, cat) {
				continue
			}
			if nodeID != "" && sm.NodeID != nodeID {
				continue
			}
			out = append(out, sm)
		}
		return &sdk.Response{
			StatusCode: 200,
			Data: map[string]any{
				"csv":          buildAuditCSV(out),
				"total":        len(out),
				"generated_at": host.Now().UTC().Format("2006-01-02T15:04:05Z"),
			},
		}

	case "forensics":
		sid := strings.TrimSpace(req.Input["service_id"])
		if sid == "" {
			return &sdk.Response{StatusCode: 400, UserError: "service_id is required", Data: map[string]any{"error": "service_id is required"}}
		}
		svc, err := host.GetService(sid)
		if err != nil || svc == nil {
			return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": "service not found"}}
		}
		scope := NormalizeDeepScope(req.Input["scope"])
		actorLabel := "api:" + firstNonEmpty(req.Actor.Email, req.Actor.ID, "staff")
		rec, ferr := RunDeepForensics(svc, loadTemplateOSMap(), cfg, scope, actorLabel)
		if ferr != nil {
			return &sdk.Response{StatusCode: 500, UserError: ferr.Error(), Error: ferr.Error(), Data: map[string]any{"error": ferr.Error()}}
		}
		return &sdk.Response{StatusCode: 200, Data: map[string]any{"forensics": rec}}

	default:
		return &sdk.Response{StatusCode: 404, Data: map[string]any{"error": fmt.Sprintf("unknown endpoint: %s", req.Endpoint)}}
	}
}
