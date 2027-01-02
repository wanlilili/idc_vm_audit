package main

import sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"

// Risk categories & severity tiers.
const (
	CatNestedVirt    = "nested_virt"
	CatCryptoMining  = "crypto_mining"
	CatNetworkAbuse  = "network_abuse"
	CatResourceAbuse = "resource_abuse"
	CatQGAEvasion    = "qga_evasion"
	CatInfo          = "info"

	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevClean    = "clean"
	SevInfo     = "info"

	CurrentEngineVer = 2
)

func severityRank(sev string) int {
	switch sev {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}

func severityFromScore(score int) string {
	switch {
	case score >= 80:
		return SevCritical
	case score >= 60:
		return SevHigh
	case score >= 35:
		return SevMedium
	case score >= 15:
		return SevLow
	default:
		return SevClean
	}
}

func severityLabelZH(sev string) string {
	switch sev {
	case SevCritical:
		return "严重"
	case SevHigh:
		return "高危"
	case SevMedium:
		return "中危"
	case SevLow:
		return "低危"
	case SevInfo:
		return "提示"
	default:
		return "正常"
	}
}

func severityTone(sev string) string {
	switch sev {
	case SevCritical, SevHigh:
		return "danger"
	case SevMedium:
		return "warning"
	case SevLow:
		return "info"
	case SevInfo:
		return "neutral"
	default:
		return "success"
	}
}

func categoryLabelZH(cat string) string {
	switch cat {
	case CatNestedVirt:
		return "二次虚拟化"
	case CatCryptoMining:
		return "恶意挖矿"
	case CatNetworkAbuse:
		return "网络滥用"
	case CatResourceAbuse:
		return "资源异常"
	case CatQGAEvasion:
		return "QGA/对抗"
	case CatInfo:
		return "环境提示"
	default:
		return cat
	}
}

// AuditFinding represents one matched security or compliance rule.
type AuditFinding struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
	Exempted bool   `json:"exempted,omitempty"`
}

// RRDStats summarizes 1-hour PVE RRD performance samples.
type RRDStats struct {
	Samples          int     `json:"samples"`
	AvgCPUPct        float64 `json:"avg_cpu_pct"`
	MaxCPUPct        float64 `json:"max_cpu_pct"`
	CPUHighRatio     float64 `json:"cpu_high_ratio"`
	AvgMemBytes      float64 `json:"avg_mem_bytes"`
	AvgNetOutMbps    float64 `json:"avg_net_out_mbps"`
	MaxNetOutMbps    float64 `json:"max_net_out_mbps"`
	AvgNetInMbps     float64 `json:"avg_net_in_mbps"`
	MaxNetInMbps     float64 `json:"max_net_in_mbps"`
	NetInHighRatio   float64 `json:"net_in_high_ratio"`
	AvgDiskIOMbps    float64 `json:"avg_disk_io_mbps"`
	MaxDiskIOMbps    float64 `json:"max_disk_io_mbps"`
	NetOutHighRatio  float64 `json:"net_out_high_ratio"`
	DiskIOHighRatio  float64 `json:"disk_io_high_ratio"`
	LastTimestampSec int64   `json:"last_ts,omitempty"`
}

// ProcSample is a compact parsed process entry from the guest probe.
type ProcSample struct {
	PID  string  `json:"pid"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	Comm string  `json:"comm"`
	Args string  `json:"args"`
}

// NSGuestProc identifies an init/sshd process inside a non-root PID namespace.
type NSGuestProc struct {
	PID  string `json:"pid"`
	NS   string `json:"ns"`
	Comm string `json:"comm"`
}

// InterfaceIP captures one guest IPv4 address bound to a network interface.
type InterfaceIP struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

// GuestProbeSnapshot is the parsed result of the read-only POSIX QGA probe.
type GuestProbeSnapshot struct {
	Uname              string         `json:"uname,omitempty"`
	UptimeSec          float64        `json:"uptime_sec,omitempty"`
	Load1              float64        `json:"load1,omitempty"`
	Load5              float64        `json:"load5,omitempty"`
	Load15             float64        `json:"load15,omitempty"`
	CPUCores           int            `json:"cpu_cores,omitempty"`
	ProcCount          int            `json:"proc_count,omitempty"`
	ExtraUID0Users     []string       `json:"extra_uid0_users,omitempty"`
	LDPreloadNonEmpty  bool           `json:"ld_preload_non_empty,omitempty"`
	LDPreloadContent   string         `json:"ld_preload_content,omitempty"`
	HasDevKVM          bool           `json:"has_dev_kvm,omitempty"`
	HasDevVbox         bool           `json:"has_dev_vbox,omitempty"`
	HasDevTun          bool           `json:"has_dev_tun,omitempty"`
	CPUFlagVirtCount   int            `json:"cpu_flag_virt_count,omitempty"`
	DetectVirt         string         `json:"detect_virt,omitempty"`
	LoadedVirtModules  []string       `json:"loaded_virt_modules,omitempty"`
	PanelMarkers       []string       `json:"panel_markers,omitempty"`
	GuestRootfsCounts  map[string]int `json:"guest_rootfs_counts,omitempty"`
	ChildPIDNSCount    int            `json:"child_pid_ns_count,omitempty"`
	ChildPIDNSInitProcs []NSGuestProc `json:"child_pid_ns_init_procs,omitempty"`
	ContainerCLIHint   map[string]int `json:"container_cli_hint,omitempty"`
	TopProcs           []ProcSample   `json:"top_procs,omitempty"`
	SuspectProcs       []string       `json:"suspect_procs,omitempty"`
	FakeKthreads       []string       `json:"fake_kthreads,omitempty"`
	SuspiciousExes     []string       `json:"suspicious_exes,omitempty"`
	TorProcSeen        bool           `json:"tor_proc_seen,omitempty"`
	VisibleCPUSum      float64        `json:"visible_cpu_sum,omitempty"`
	NetDevCounts       map[string]int `json:"net_dev_counts,omitempty"`
	InterfaceIPv4s     []InterfaceIP  `json:"interface_ipv4s,omitempty"`
	IPForward          bool           `json:"ip_forward,omitempty"`
	DNATCount          int            `json:"dnat_count,omitempty"`
	DNATSSHCount       int            `json:"dnat_ssh_count,omitempty"`
	DNATRangeCount     int            `json:"dnat_range_count,omitempty"`
	MasqCount          int            `json:"masq_count,omitempty"`
	NATSampleLines     []string       `json:"nat_sample_lines,omitempty"`
	TCPInUse           int            `json:"tcp_in_use,omitempty"`
	TCPOrphan          int            `json:"tcp_orphan,omitempty"`
	TCPTW              int            `json:"tcp_tw,omitempty"`
	UDPInUse           int            `json:"udp_in_use,omitempty"`
	ConntrackCount     int            `json:"conntrack_count,omitempty"`
	SYNSentCount       int            `json:"syn_sent_count,omitempty"`
	OutSMTP25Targets   int            `json:"out_smtp25_targets,omitempty"`
	OutSMTP25Conns     int            `json:"out_smtp25_conns,omitempty"`
	OutBruteTargets    int            `json:"out_brute_targets,omitempty"`
	OutBruteConns      int            `json:"out_brute_conns,omitempty"`
	StratumConns       []string       `json:"stratum_conns,omitempty"`
	PanelListenPorts   []int          `json:"panel_listen_ports,omitempty"`
	TorListenPorts     []int          `json:"tor_listen_ports,omitempty"`
}

// AuditSummary is the compact per-VM summary stored at KV key sum:<service_id>.
type AuditSummary struct {
	ServiceID      string   `json:"service_id"`
	Hostname       string   `json:"hostname"`
	UserEmail      string   `json:"user_email,omitempty"`
	NodeID         string   `json:"node_id,omitempty"`
	NodeName       string   `json:"node_name,omitempty"`
	VMID           int32    `json:"vmid,omitempty"`
	IPv4           string   `json:"ipv4,omitempty"`
	PlanID         string   `json:"plan_id,omitempty"`
	PlanName       string   `json:"plan_name,omitempty"`
	VirtType       string   `json:"virt_type,omitempty"`
	ServiceStatus  string   `json:"service_status,omitempty"`
	PowerState     string   `json:"power_state,omitempty"`
	RiskScore      int      `json:"risk_score"`
	Severity       string   `json:"severity"`
	Categories     []string `json:"categories,omitempty"`
	TopRuleTitle   string   `json:"top_rule_title,omitempty"`
	FindingCount   int      `json:"finding_count"`
	QGAStatus      string   `json:"qga_status"` // ok | offline | exec_blocked | skipped_windows | skipped_stopped | skipped_lxc | skipped_host_gate | error
	AvgCPUPct      float64  `json:"avg_cpu_pct"`
	AvgNetOutMbps  float64  `json:"avg_net_out_mbps"`
	AvgDiskIOMbps  float64  `json:"avg_disk_io_mbps"`
	Whitelisted    bool     `json:"whitelisted,omitempty"`
	WhitelistScope string   `json:"whitelist_scope,omitempty"`
	Acknowledged   bool     `json:"acknowledged,omitempty"`
	AckBy          string   `json:"ack_by,omitempty"`
	AckAt          string   `json:"ack_at,omitempty"`
	EngineVer      int      `json:"engine_ver,omitempty"`
	ScannedAt      string   `json:"scanned_at"`
}

// AuditReport is the full forensic record stored at KV key report:<service_id>.
type AuditReport struct {
	AuditSummary
	QGAError      string              `json:"qga_error,omitempty"`
	OSFamily      string              `json:"os_family,omitempty"`
	RRD           RRDStats            `json:"rrd"`
	RRDSeries     *sdk.MetricsResult  `json:"rrd_series,omitempty"`
	Findings      []AuditFinding      `json:"findings,omitempty"`
	ProbeSummary     string              `json:"probe_summary,omitempty"`
	CustomerNotice   string              `json:"customer_notice,omitempty"`
	PlainExplanation []string            `json:"plain_explanation,omitempty"`
	ProbeSnapshot    *GuestProbeSnapshot `json:"probe_snapshot,omitempty"`
}

// DeepForensicsSection stores one readable read-only section captured on demand.
type DeepForensicsSection struct {
	Key     string `json:"key"`
	Title   string `json:"title"`
	Content string `json:"content"`
}

// DeepForensicsRecord holds the latest on-demand live QGA deep-forensics capture.
type DeepForensicsRecord struct {
	ServiceID  string                 `json:"service_id"`
	Hostname   string                 `json:"hostname"`
	VMID       int32                  `json:"vmid,omitempty"`
	NodeName   string                 `json:"node_name,omitempty"`
	IPv4       string                 `json:"ipv4,omitempty"`
	Scope      string                 `json:"scope"`
	CapturedAt string                 `json:"captured_at"`
	CapturedBy string                 `json:"captured_by"`
	NATDecoded []string               `json:"nat_decoded,omitempty"`
	Sections   []DeepForensicsSection `json:"sections"`
}

// DeepForensicsDiagnosis classifies live QGA deep-forensics errors into
// clear operator-facing Chinese root causes (explicitly separating mother-node
// reverse-agent connectivity from guest-internal qemu-ga issues).
type DeepForensicsDiagnosis struct {
	Kind                string `json:"kind"` // guest_qga_not_running | guest_qga_timeout | guest_qga_exec_disabled | pve_permission | guest_stopped | guest_windows | node_unreachable
	MotherNodeReachable bool   `json:"mother_node_reachable"`
	SuspectedEvasion    bool   `json:"suspected_evasion"`
	Scope               string `json:"scope"`
	ShortNotice         string `json:"short_notice"`
	Title               string `json:"title"`
	Detail              string `json:"detail"`
	RawError            string `json:"raw_error"`
	OccurredAt          string `json:"occurred_at"`
}

// WhitelistEntry exempts a service from selected or all risk categories.
type WhitelistEntry struct {
	ServiceID string `json:"service_id"`
	Hostname  string `json:"hostname,omitempty"`
	Scope     string `json:"scope"` // "all" | "nested_virt" | "containers" | "resource_abuse"
	Reason    string `json:"reason"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

// IncidentRecord is one entry in the capped incidents:recent ring buffer.
type IncidentRecord struct {
	ID         string `json:"id"`
	Time       string `json:"time"`
	Kind       string `json:"kind"` // alert | power_shutdown | power_stop | whitelist | ack | scan_summary
	Severity   string `json:"severity,omitempty"`
	ServiceID  string `json:"service_id,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	Actor      string `json:"actor,omitempty"`
	Title      string `json:"title"`
	Detail     string `json:"detail,omitempty"`
	AlertSent  bool   `json:"alert_sent,omitempty"`
	AlertError string `json:"alert_error,omitempty"`
}

// FleetStats tracks the latest fleet patrol state stored at stats:latest.
type FleetStats struct {
	ActiveJobID    string `json:"active_job_id,omitempty"`
	LastJobID      string `json:"last_job_id,omitempty"`
	LastMode       string `json:"last_mode,omitempty"`
	LastActor      string `json:"last_actor,omitempty"`
	LastStartedAt  string `json:"last_started_at,omitempty"`
	LastFinishedAt string `json:"last_finished_at,omitempty"`
	LastStatus     string `json:"last_status,omitempty"` // running | succeeded | failed
	LastScanned    int    `json:"last_scanned"`
	LastCritical   int    `json:"last_critical"`
	LastHigh       int    `json:"last_high"`
	LastMedium     int    `json:"last_medium"`
	LastQGAOffline int    `json:"last_qga_offline"`
	LastError      string `json:"last_error,omitempty"`
}

// FleetScanState persists multi-stage RequeueAfter cursor state in job_state:<id>.
type FleetScanState struct {
	JobID      string   `json:"job_id"`
	Mode       string   `json:"mode"` // "all" | "risky"
	Actor      string   `json:"actor"`
	StartedAt  string   `json:"started_at"`
	TargetIDs  []string `json:"target_ids"`
	Cursor     int      `json:"cursor"`
	Scanned    int      `json:"scanned"`
	Critical   int      `json:"critical"`
	High       int      `json:"high"`
	Medium     int      `json:"medium"`
	QGAOffline int      `json:"qga_offline"`
	AlertsSent int      `json:"alerts_sent"`
	Errors     int      `json:"errors"`
}
