package main

import (
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

// Settings holds sanitized runtime configuration parsed from Request.Config.
type Settings struct {
	ScopeNodes               map[string]bool
	ExcludePlans             map[string]bool
	AutoPatrolEnabled        bool
	PatrolCron               string
	PatrolTimezone           string
	ScanOnProvision          bool
	QGATimeoutSec            int
	CPUSustainedPct          float64
	NetOutSustainedMbps      float64
	DiskIOSustainedMBps      float64
	ContainerResellThreshold int
	FlagP2P                  bool
	FlagTor                  bool
	AlertChannel             string // "off" | "ops" | "admin"
	AlertMinLevel            string // "critical" | "high" | "medium"
	AlertCooldownHours       int
}

func parseSettings(raw map[string]string) Settings {
	s := Settings{
		ScopeNodes:               parseCSVSet(raw["scope_nodes"]),
		ExcludePlans:             parseCSVSet(raw["exclude_plans"]),
		AutoPatrolEnabled:        parseBool(raw["auto_patrol_enabled"], true),
		PatrolCron:               firstNonEmpty(strings.TrimSpace(raw["patrol_cron"]), "0 */4 * * *"),
		PatrolTimezone:           firstNonEmpty(strings.TrimSpace(raw["patrol_timezone"]), "Asia/Shanghai"),
		ScanOnProvision:          parseBool(raw["scan_on_provision"], true),
		QGATimeoutSec:            parseIntClamp(raw["qga_timeout_sec"], 5, 3, 15),
		CPUSustainedPct:          parseFloatClamp(raw["cpu_sustained_pct"], 85, 30, 100),
		NetOutSustainedMbps:      parseFloatClamp(raw["net_out_sustained_mbps"], 80, 5, 100000),
		DiskIOSustainedMBps:      parseFloatClamp(raw["disk_io_sustained_mbps"], 120, 10, 100000),
		ContainerResellThreshold: parseIntClamp(raw["container_resell_threshold"], 10, 3, 500),
		FlagP2P:                  parseBool(raw["flag_p2p"], true),
		FlagTor:                  parseBool(raw["flag_tor"], true),
		AlertChannel:             strings.ToLower(strings.TrimSpace(raw["alert_channel"])),
		AlertMinLevel:            strings.ToLower(strings.TrimSpace(raw["alert_min_level"])),
		AlertCooldownHours:       parseIntClamp(raw["alert_cooldown_hours"], 12, 1, 168),
	}
	switch s.AlertChannel {
	case "off", "ops", "admin":
	default:
		s.AlertChannel = "ops"
	}
	switch s.AlertMinLevel {
	case "critical", "high", "medium":
	default:
		s.AlertMinLevel = "high"
	}
	return s
}

// InScope reports whether a service belongs in automated audit scope.
func (s Settings) InScope(svc *sdk.Service) bool {
	if svc == nil || svc.ID == "" {
		return false
	}
	st := strings.ToLower(strings.TrimSpace(svc.Status))
	if st == "terminated" || st == "terminating" || st == "cancelled" {
		return false
	}
	if len(s.ScopeNodes) > 0 && !s.ScopeNodes[svc.Node.ID] {
		return false
	}
	if svc.PlanID != "" && s.ExcludePlans[svc.PlanID] {
		return false
	}
	return true
}

// SummaryInScope checks whether a persisted audit summary remains within the
// active node/plan scope (and still exists in liveByID when provided).
func (s Settings) SummaryInScope(sm AuditSummary, liveByID map[string]*sdk.Service) bool {
	if sm.ServiceID == "" {
		return false
	}
	if liveByID != nil {
		svc, ok := liveByID[sm.ServiceID]
		if !ok || !s.InScope(svc) {
			return false
		}
	}
	if len(s.ScopeNodes) > 0 && !s.ScopeNodes[sm.NodeID] {
		return false
	}
	if sm.PlanID != "" && s.ExcludePlans[sm.PlanID] {
		return false
	}
	return true
}

// FilterSummariesInScope drops summaries belonging to terminated, missing, or
// currently excluded nodes/plans so dashboard KPIs and APIs stay consistent.
func FilterSummariesInScope(summaries []AuditSummary, services []sdk.Service, cfg Settings) []AuditSummary {
	var liveByID map[string]*sdk.Service
	if services != nil {
		liveByID = make(map[string]*sdk.Service, len(services))
		for i := range services {
			liveByID[services[i].ID] = &services[i]
		}
	}
	out := make([]AuditSummary, 0, len(summaries))
	for _, sm := range summaries {
		if cfg.SummaryInScope(sm, liveByID) {
			out = append(out, sm)
		}
	}
	return out
}

func parseCSVSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		v := strings.TrimSpace(part)
		if v != "" {
			out[v] = true
		}
	}
	return out
}

func parseBool(raw string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return def
	}
}

func parseIntClamp(raw string, def, lo, hi int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	n := int(f)
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func parseFloatClamp(raw string, def, lo, hi float64) float64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	if f < lo {
		return lo
	}
	if f > hi {
		return hi
	}
	return f
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
