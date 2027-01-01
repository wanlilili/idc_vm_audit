package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

// ComputeRRDStats calculates 1-hour average/peak/sustained-ratio metrics.
func ComputeRRDStats(m *sdk.MetricsResult, cfg Settings, svc *sdk.Service) RRDStats {
	st := RRDStats{}
	if m == nil {
		return st
	}
	// CPU
	var cpuSum, cpuMax float64
	cpuCnt, cpuHigh := 0, 0
	for _, p := range m.CPUPercent {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		v := p.Value
		if v > 100 {
			v = 100
		}
		cpuCnt++
		cpuSum += v
		if v > cpuMax {
			cpuMax = v
		}
		if v >= cfg.CPUSustainedPct {
			cpuHigh++
		}
		if p.Ts > st.LastTimestampSec {
			st.LastTimestampSec = p.Ts
		}
	}
	if cpuCnt > 0 {
		st.Samples = cpuCnt
		st.AvgCPUPct = cpuSum / float64(cpuCnt)
		st.MaxCPUPct = cpuMax
		st.CPUHighRatio = float64(cpuHigh) / float64(cpuCnt)
	}

	// Memory
	var memSum float64
	memCnt := 0
	for _, p := range m.MemoryBytes {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		memCnt++
		memSum += p.Value
	}
	if memCnt > 0 {
		st.AvgMemBytes = memSum / float64(memCnt)
	}

	// NetOut (bytes/sec -> Mbps = bytes * 8 / 1e6)
	netThr := cfg.NetOutSustainedMbps
	if svc != nil && svc.BandwidthMbps >= 20 {
		planThr := float64(svc.BandwidthMbps) * 0.85
		if planThr < netThr {
			netThr = planThr
		}
	}
	var outSum, outMax float64
	outCnt, outHigh := 0, 0
	for _, p := range m.NetOutBytes {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		mbps := p.Value * 8.0 / 1_000_000.0
		outCnt++
		outSum += mbps
		if mbps > outMax {
			outMax = mbps
		}
		if mbps >= netThr {
			outHigh++
		}
	}
	if outCnt > 0 {
		st.AvgNetOutMbps = outSum / float64(outCnt)
		st.MaxNetOutMbps = outMax
		st.NetOutHighRatio = float64(outHigh) / float64(outCnt)
		if outCnt > st.Samples {
			st.Samples = outCnt
		}
	}

	// NetIn
	var inSum float64
	inCnt := 0
	for _, p := range m.NetInBytes {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		inCnt++
		inSum += p.Value * 8.0 / 1_000_000.0
	}
	if inCnt > 0 {
		st.AvgNetInMbps = inSum / float64(inCnt)
	}

	// Disk IO (bytes/sec -> MB/s = bytes / 1 MiB)
	var diskSum, diskMax float64
	diskCnt, diskHigh := 0, 0
	for _, p := range m.DiskIOBytes {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		mbps := p.Value / (1024.0 * 1024.0)
		diskCnt++
		diskSum += mbps
		if mbps > diskMax {
			diskMax = mbps
		}
		if mbps >= cfg.DiskIOSustainedMBps {
			diskHigh++
		}
	}
	if diskCnt > 0 {
		st.AvgDiskIOMbps = diskSum / float64(diskCnt)
		st.MaxDiskIOMbps = diskMax
		st.DiskIOHighRatio = float64(diskHigh) / float64(diskCnt)
	}
	return st
}

// isWindowsService checks template OS family and slug/hostname heuristics.
func isWindowsService(svc *sdk.Service, osFamily string) bool {
	fam := strings.ToLower(strings.TrimSpace(osFamily))
	if strings.Contains(fam, "win") {
		return true
	}
	if svc != nil {
		slug := strings.ToLower(svc.TemplateSlug)
		if strings.Contains(slug, "win") || strings.Contains(slug, "windows") {
			return true
		}
	}
	return false
}

// AnalyzeService runs all 5 detection categories and applies whitelist rules.
func AnalyzeService(
	svc *sdk.Service,
	osFamily string,
	probe *GuestProbeSnapshot,
	qgaErr error,
	metrics *sdk.MetricsResult,
	wl *WhitelistEntry,
	cfg Settings,
	now time.Time,
) *AuditReport {
	rrd := ComputeRRDStats(metrics, cfg, svc)
	rep := &AuditReport{
		AuditSummary: AuditSummary{
			ServiceID:     svc.ID,
			Hostname:      svc.Hostname,
			UserEmail:     svc.UserEmail,
			NodeID:        svc.Node.ID,
			NodeName:      svc.Node.Name,
			VMID:          svc.VMID,
			PlanID:        svc.PlanID,
			PlanName:      svc.PlanName,
			VirtType:      svc.VirtType,
			PowerState:    svc.PowerState,
			AvgCPUPct:     round1(rrd.AvgCPUPct),
			AvgNetOutMbps: round1(rrd.AvgNetOutMbps),
			AvgDiskIOMbps: round1(rrd.AvgDiskIOMbps),
			EngineVer:     CurrentEngineVer,
			ScannedAt:     now.UTC().Format(time.RFC3339),
		},
		OSFamily:      osFamily,
		RRD:           rrd,
		RRDSeries:     trimMetricsSeries(metrics, 120),
		ProbeSnapshot: probe,
	}
	if len(svc.IPv4) > 0 {
		rep.IPv4 = svc.IPv4[0]
	}
	if wl != nil {
		rep.Whitelisted = true
		rep.WhitelistScope = firstNonEmpty(wl.Scope, "all")
	}

	var findings []AuditFinding
	add := func(ruleID, cat, sev string, score int, title, evidence string) {
		f := AuditFinding{
			RuleID:   ruleID,
			Category: cat,
			Severity: sev,
			Score:    score,
			Title:    title,
			Evidence: clipRunes(evidence, 320),
		}
		if isExempted(wl, f) {
			f.Exempted = true
		}
		findings = append(findings, f)
	}

	// Determine QGA status.
	isLXC := strings.EqualFold(svc.VirtType, "lxc")
	isStopped := svc.PowerState != "" && !strings.EqualFold(svc.PowerState, "running")
	isWin := isWindowsService(svc, osFamily)
	switch {
	case isStopped:
		rep.QGAStatus = "skipped_stopped"
	case isWin:
		rep.QGAStatus = "skipped_windows"
	case isLXC && probe == nil && qgaErr != nil:
		rep.QGAStatus = "skipped_lxc"
		rep.QGAError = clipRunes(qgaErr.Error(), 240)
	case probe != nil:
		rep.QGAStatus = "ok"
	default:
		rep.QGAStatus = "offline"
		if qgaErr != nil {
			rep.QGAError = clipRunes(qgaErr.Error(), 240)
		}
	}

	// --- In-guest checks (only when QGA probe succeeded) ---
	if probe != nil {
		bins, argCorpus := extractProcTargets(probe)
		// 1. Nested virtualization & reselling
		if matched := matchExec(bins, hypervisorBinSigs(), hypervisorPrefixSigs()); len(matched) > 0 {
			add("NESTED_KVM_ACTIVE", CatNestedVirt, SevCritical, 90,
				"检测到活跃的嵌套虚拟化 Hypervisor 进程",
				"命中进程: "+strings.Join(matched, ", "))
		}

		// Panels & guest rootfs (never trigger on a bare port or arbitrary cmdline arg alone)
		panelHits := append([]string(nil), probe.PanelMarkers...)
		for _, p := range matchExec(bins, panelBinSigs(), nil) {
			panelHits = append(panelHits, "proc:"+p)
		}
		rootfsTotal := 0
		var rootfsEvidence []string
		for dir, cnt := range probe.GuestRootfsCounts {
			if cnt > 0 {
				rootfsTotal += cnt
				rootfsEvidence = append(rootfsEvidence, fmt.Sprintf("%s=%d", dir, cnt))
			}
		}
		sort.Strings(rootfsEvidence)
		if len(panelHits) > 0 || rootfsTotal > 0 {
			evParts := panelHits
			for _, port := range probe.PanelListenPorts {
				evParts = append(evParts, fmt.Sprintf("listen:%d", port))
			}
			if len(rootfsEvidence) > 0 {
				evParts = append(evParts, "客机目录: "+strings.Join(rootfsEvidence, ", "))
			}
			add("RESELL_PANEL_DETECTED", CatNestedVirt, SevCritical, 95,
				"检测到二次虚拟化/开小鸡售卖面板或客机目录",
				strings.Join(evParts, " | "))
		}

		// Container NAT reselling signature (distinguishes real reselling vs normal Docker app stacks!)
		initNS := map[string]bool{}
		var initComms []string
		for _, ip := range probe.ChildPIDNSInitProcs {
			initNS[ip.NS] = true
			if len(initComms) < 6 {
				initComms = append(initComms, ip.Comm)
			}
		}
		vethCount := probe.NetDevCounts["veth"]
		bridgeCount := probe.NetDevCounts["vmbr"] + probe.NetDevCounts["virbr"] +
			probe.NetDevCounts["lxcbr"] + probe.NetDevCounts["lxdbr"] + probe.NetDevCounts["incusbr"]
		switch {
		case len(initNS) >= 2:
			add("CONTAINER_NAT_RESELLING", CatNestedVirt, SevCritical, 85,
				"检测到多个独立 init/sshd 容器命名空间（疑似批量切分小鸡）",
				fmt.Sprintf("子 PID 命名空间=%d, 含 init/sshd 命名空间=%d (%s), DNAT=%d (SSH=%d), veth=%d",
					probe.ChildPIDNSCount, len(initNS), strings.Join(initComms, ","), probe.DNATCount, probe.DNATSSHCount, vethCount))
		case len(initNS) >= 1 && probe.DNATCount >= 3:
			add("CONTAINER_NAT_RESELLING", CatNestedVirt, SevHigh, 75,
				"检测到独立 init/sshd 容器并配合多条 DNAT 转发（疑似 NAT 小鸡）",
				fmt.Sprintf("含 init/sshd 命名空间=%d (%s), DNAT=%d (SSH=%d), veth=%d",
					len(initNS), strings.Join(initComms, ","), probe.DNATCount, probe.DNATSSHCount, vethCount))
		case probe.IPForward && (probe.DNATCount >= 8 || probe.DNATSSHCount >= 2) && (vethCount > 0 || bridgeCount > 0):
			add("CONTAINER_NAT_RESELLING", CatNestedVirt, SevHigh, 75,
				"检测到内核转发与批量 DNAT/SSH 端口映射（疑似 NAT 售卖节点）",
				fmt.Sprintf("ip_forward=1, DNAT=%d (SSH=%d, 范围=%d), veth=%d, bridge=%d",
					probe.DNATCount, probe.DNATSSHCount, probe.DNATRangeCount, vethCount, bridgeCount))
		case probe.ChildPIDNSCount >= cfg.ContainerResellThreshold:
			add("HIGH_CONTAINER_DENSITY", CatNestedVirt, SevMedium, 45,
				fmt.Sprintf("运行容器命名空间数量达到切分阈值（%d ≥ %d）", probe.ChildPIDNSCount, cfg.ContainerResellThreshold),
				fmt.Sprintf("child_pid_ns=%d, veth=%d, DNAT=%d (无 init/sshd 显著特征)", probe.ChildPIDNSCount, vethCount, probe.DNATCount))
		case probe.ChildPIDNSCount > 0:
			add("NORMAL_CONTAINERS_OBSERVED", CatInfo, SevInfo, 0,
				fmt.Sprintf("检测到 %d 个普通应用容器命名空间（未触发违规）", probe.ChildPIDNSCount),
				fmt.Sprintf("child_pid_ns=%d, init_ns=%d, DNAT=%d", probe.ChildPIDNSCount, len(initNS), probe.DNATCount))
		}

		// Libvirt daemon running inside guest without an active VM process yet
		if !hasRule(findings, "NESTED_KVM_ACTIVE") && !hasRule(findings, "RESELL_PANEL_DETECTED") {
			if matched := matchExec(bins, libvirtBinSigs(), nil); len(matched) > 0 {
				add("LIBVIRT_DAEMON_ACTIVE", CatNestedVirt, SevMedium, 45,
					"检测到虚拟化管理守护进程运行",
					"命中进程: "+strings.Join(matched, ", "))
			}
		}

		// Exposed /dev/kvm without active nested hypervisor (informational only: PVE cpu:host exposes this cleanly)
		hasKVMMod := false
		for _, mod := range probe.LoadedVirtModules {
			if mod == "kvm_intel" || mod == "kvm_amd" || mod == "kvm" {
				hasKVMMod = true
				break
			}
		}
		if probe.HasDevKVM && hasKVMMod &&
			!hasRule(findings, "NESTED_KVM_ACTIVE") &&
			!hasRule(findings, "RESELL_PANEL_DETECTED") &&
			!hasRule(findings, "LIBVIRT_DAEMON_ACTIVE") {
			add("KVM_DEV_EXPOSED", CatInfo, SevInfo, 0,
				"宿主机透传了 /dev/kvm 硬件虚拟化能力（当前未运行嵌套虚拟化进程）",
				"存在 /dev/kvm 且已加载模块: "+strings.Join(probe.LoadedVirtModules, ", "))
		}

		// 2. Crypto mining
		minerHits := matchExec(bins, minerBinSigs(), nil)
		minerHits = appendUnique(minerHits, matchAny(argCorpus, minerArgSigs())...)
		if len(minerHits) > 0 {
			add("MINER_PROCESS_DETECTED", CatCryptoMining, SevCritical, 92,
				"检测到疑似恶意挖矿程序或矿池连接参数",
				"命中特征: "+strings.Join(minerHits, ", "))
		}
		if len(probe.StratumConns) > 0 && (rrd.AvgCPUPct >= 50 || rrd.MaxCPUPct >= 70 || probe.VisibleCPUSum >= 50) {
			add("MINER_STRATUM_CONN", CatCryptoMining, SevHigh, 68,
				"检测到矿池常用端口外连且伴随高 CPU 占用",
				fmt.Sprintf("外连目标: %s | 1h平均CPU=%.1f%%", strings.Join(probe.StratumConns, ", "), rrd.AvgCPUPct))
		}

		// 3. Network abuse & scanning
		if matched := matchExec(bins, scannerBinSigs(), nil); len(matched) > 0 {
			add("SCAN_ATTACK_TOOL_ACTIVE", CatNetworkAbuse, SevCritical, 85,
				"检测到活跃的端口扫描或爆破发包工具",
				"命中进程: "+strings.Join(matched, ", "))
		}
		if probe.SYNSentCount >= 150 || probe.ConntrackCount >= 15000 || probe.TCPInUse >= 15000 {
			add("SYN_FLOOD_OR_BRUTEFORCE", CatNetworkAbuse, SevHigh, 70,
				"检测到异常并发连接或大量半开 SYN_SENT 发包特征",
				fmt.Sprintf("SYN_SENT=%d, TCP_inuse=%d, conntrack=%d", probe.SYNSentCount, probe.TCPInUse, probe.ConntrackCount))
		}
		if cfg.FlagP2P {
			matched := matchExec(bins, p2pBinSigs(), nil)
			ariaBT := bins["aria2c"] && (strings.Contains(argCorpus, "--bt-") || strings.Contains(argCorpus, "magnet:") || strings.Contains(argCorpus, "torrent"))
			if len(matched) > 0 || ariaBT {
				hits := matched
				if ariaBT {
					hits = append(hits, "aria2c(bt)")
				}
				add("P2P_TORRENT_ACTIVE", CatNetworkAbuse, SevMedium, 40,
					"检测到 BT/PT P2P 下载客户端运行",
					"命中进程: "+strings.Join(hits, ", "))
			}
		}

		// 5a. Rootkit / process hiding signals
		if probe.LDPreloadNonEmpty {
			add("PROCESS_HIDING_SUSPECTED", CatQGAEvasion, SevHigh, 75,
				"检测到 /etc/ld.so.preload 非空（疑似进程隐藏/Rootkit 注入）",
				"内容: "+firstNonEmpty(probe.LDPreloadContent, "(non-empty)"))
		} else {
			cores := probe.CPUCores
			if cores <= 0 {
				cores = int(svc.CPUCores)
			}
			if cores <= 0 {
				cores = 1
			}
			loadThr := math.Max(2.0, float64(cores)*0.8)
			if probe.Load1 >= loadThr && rrd.AvgCPUPct >= 75 && probe.VisibleCPUSum < 15 {
				add("PROCESS_HIDING_SUSPECTED", CatQGAEvasion, SevHigh, 75,
					"客机高负载与 RRD 高 CPU 但 ps 可见进程极低（疑似隐藏挖矿/Rootkit）",
					fmt.Sprintf("load1=%.2f (核数=%d), 1h平均CPU=%.1f%%, ps可见CPU总和=%.1f%%", probe.Load1, cores, rrd.AvgCPUPct, probe.VisibleCPUSum))
			}
		}
	}

	// --- 4. Sustained PVE RRD resource abuse (runs regardless of QGA!) ---
	if rrd.Samples >= 3 {
		if rrd.AvgCPUPct >= cfg.CPUSustainedPct {
			sev, score := SevMedium, 45
			if rrd.AvgCPUPct >= cfg.CPUSustainedPct+10 || rrd.CPUHighRatio >= 0.85 {
				sev, score = SevHigh, 65
			}
			add("CPU_SUSTAINED_HIGH", CatResourceAbuse, sev, score,
				fmt.Sprintf("1h 持续 CPU 占用异常（平均 %.1f%%）", rrd.AvgCPUPct),
				fmt.Sprintf("avg=%.1f%%, max=%.1f%%, 超阈值占比=%.0f%% (阈值 %.0f%%)",
					rrd.AvgCPUPct, rrd.MaxCPUPct, rrd.CPUHighRatio*100, cfg.CPUSustainedPct))
		}

		netThr := cfg.NetOutSustainedMbps
		if svc.BandwidthMbps >= 20 {
			planThr := float64(svc.BandwidthMbps) * 0.85
			if planThr < netThr {
				netThr = planThr
			}
		}
		if rrd.AvgNetOutMbps >= netThr {
			sev, score := SevMedium, 45
			if rrd.AvgNetOutMbps >= netThr*1.2 || rrd.NetOutHighRatio >= 0.85 {
				sev, score = SevHigh, 65
			}
			add("NET_OUT_SUSTAINED_HIGH", CatResourceAbuse, sev, score,
				fmt.Sprintf("1h 持续出向带宽异常（平均 %.1f Mbps）", rrd.AvgNetOutMbps),
				fmt.Sprintf("avg=%.1f Mbps, max=%.1f Mbps, 阈值=%.1f Mbps",
					rrd.AvgNetOutMbps, rrd.MaxNetOutMbps, netThr))
		}

		if rrd.AvgDiskIOMbps >= cfg.DiskIOSustainedMBps {
			sev, score := SevMedium, 42
			if rrd.AvgDiskIOMbps >= cfg.DiskIOSustainedMBps*1.25 || rrd.DiskIOHighRatio >= 0.85 {
				sev, score = SevHigh, 60
			}
			add("DISK_IO_SUSTAINED_HIGH", CatResourceAbuse, sev, score,
				fmt.Sprintf("1h 持续磁盘 IO 异常（平均 %.1f MB/s）", rrd.AvgDiskIOMbps),
				fmt.Sprintf("avg=%.1f MB/s, max=%.1f MB/s, 阈值=%.1f MB/s",
					rrd.AvgDiskIOMbps, rrd.MaxDiskIOMbps, cfg.DiskIOSustainedMBps))
		}
	}

	// --- 5b. QGA offline / evasion check ---
	if rep.QGAStatus == "offline" {
		if rrd.AvgCPUPct >= 60 || rrd.MaxCPUPct >= 85 || rrd.AvgNetOutMbps >= 30 {
			add("QGA_OFFLINE_HIGH_LOAD", CatQGAEvasion, SevHigh, 72,
				"运行中虚拟机 QGA 失联且伴随高资源占用（疑似恶意关停 Agent 逃避审计）",
				fmt.Sprintf("1h平均CPU=%.1f%%, 峰值CPU=%.1f%%, 平均出向=%.1f Mbps | QGA=%s",
					rrd.AvgCPUPct, rrd.MaxCPUPct, rrd.AvgNetOutMbps, firstNonEmpty(rep.QGAError, "timeout")))
		} else {
			add("QGA_UNREACHABLE", CatQGAEvasion, SevLow, 18,
				"运行中虚拟机 QGA 暂不可达（已完成 RRD 指标审计）",
				firstNonEmpty(rep.QGAError, "qemu-guest-agent timeout or disabled"))
		}
	}

	// Aggregate score, active categories, and top finding.
	rep.Findings = findings
	ReapplyWhitelistToReport(rep, wl)
	return rep
}

// ReapplyWhitelistToReport losslessly re-evaluates exemption flags, score,
// severity, categories, top rule, and formatted summary over existing findings
// without losing template OS family, plan bandwidth, or slimmed probe state.
func ReapplyWhitelistToReport(rep *AuditReport, wl *WhitelistEntry) {
	if rep == nil {
		return
	}
	if wl != nil {
		rep.Whitelisted = true
		rep.WhitelistScope = firstNonEmpty(wl.Scope, "all")
	} else {
		rep.Whitelisted = false
		rep.WhitelistScope = ""
	}
	score := 0
	catSet := map[string]bool{}
	topScore := -1
	topTitle := ""
	activeCount := 0
	for i := range rep.Findings {
		f := &rep.Findings[i]
		f.Exempted = isExempted(wl, *f)
		if f.Score > 0 && !f.Exempted {
			score += f.Score
			catSet[f.Category] = true
			activeCount++
			if f.Score > topScore {
				topScore = f.Score
				topTitle = f.Title
			}
		}
	}
	if score > 100 {
		score = 100
	}
	var cats []string
	for c := range catSet {
		cats = append(cats, c)
	}
	sort.Strings(cats)

	rep.RiskScore = score
	rep.Severity = severityFromScore(score)
	rep.Categories = cats
	rep.TopRuleTitle = topTitle
	rep.FindingCount = activeCount
	rep.ProbeSummary = FormatProbeSummary(rep)
}

func isExempted(wl *WhitelistEntry, f AuditFinding) bool {
	if wl == nil || f.Score <= 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(wl.Scope)) {
	case "all", "":
		return true
	case "nested_virt":
		return f.Category == CatNestedVirt
	case "containers":
		return f.RuleID == "HIGH_CONTAINER_DENSITY" || f.RuleID == "CONTAINER_NAT_RESELLING"
	case "resource_abuse":
		return f.Category == CatResourceAbuse
	default:
		return false
	}
}

func extractProcTargets(p *GuestProbeSnapshot) (map[string]bool, string) {
	bins := map[string]bool{}
	var argsBuf strings.Builder
	addLine := func(cmdline string) {
		low := strings.ToLower(strings.TrimSpace(cmdline))
		if low == "" {
			return
		}
		argsBuf.WriteString(low)
		argsBuf.WriteByte('\n')
		collectExecTokens(bins, strings.Fields(low))
	}
	for _, pr := range p.TopProcs {
		if b := cleanBinToken(pr.Comm); b != "" {
			bins[b] = true
		}
		addLine(pr.Args)
	}
	for _, s := range p.SuspectProcs {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		// Strip leading "<pid> " emitted by the probe script.
		if sp := strings.IndexByte(t, ' '); sp > 0 && isAllDigits(t[:sp]) {
			t = strings.TrimSpace(t[sp+1:])
		}
		addLine(t)
	}
	return bins, argsBuf.String()
}

func collectExecTokens(bins map[string]bool, tokens []string) {
	wrappers := map[string]bool{
		"sudo": true, "nohup": true, "nice": true, "ionice": true,
		"setsid": true, "env": true, "timeout": true, "strace": true, "exec": true,
	}
	shells := map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true}
	for i := 0; i < len(tokens); i++ {
		tok := strings.Trim(tokens[i], `"'();&|`)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// For timeout/nice/etc., continue scanning for the actual executable.
			continue
		}
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, ".") {
			continue
		}
		base := cleanBinToken(tok)
		if base == "" {
			continue
		}
		if wrappers[base] {
			continue
		}
		if shells[base] {
			// Handle "sh -c '<inner command>'"
			if i+2 < len(tokens) && tokens[i+1] == "-c" {
				inner := strings.Join(tokens[i+2:], " ")
				inner = strings.Trim(inner, `"'`)
				collectExecTokens(bins, strings.Fields(inner))
			}
			return
		}
		bins[base] = true
		return
	}
}

func cleanBinToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, `"'()[]{}.,:;`)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimRight(s, ":")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func matchExec(bins map[string]bool, exact, prefixes []string) []string {
	var hits []string
	seen := map[string]bool{}
	for _, name := range exact {
		ln := strings.ToLower(name)
		if bins[ln] && !seen[ln] {
			seen[ln] = true
			hits = append(hits, name)
		}
	}
	for _, pfx := range prefixes {
		lp := strings.ToLower(pfx)
		for b := range bins {
			if strings.HasPrefix(b, lp) && !seen[b] {
				seen[b] = true
				hits = append(hits, b)
			}
		}
	}
	sort.Strings(hits)
	return hits
}

func appendUnique(dst []string, more ...string) []string {
	seen := make(map[string]bool, len(dst)+len(more))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range more {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func matchAny(corpus string, needles []string) []string {
	var hits []string
	seen := map[string]bool{}
	for _, n := range needles {
		ln := strings.ToLower(n)
		if !seen[ln] && strings.Contains(corpus, ln) {
			seen[ln] = true
			hits = append(hits, n)
		}
	}
	return hits
}

func hasRule(list []AuditFinding, id string) bool {
	for _, f := range list {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func trimMetricsSeries(m *sdk.MetricsResult, maxPts int) *sdk.MetricsResult {
	if m == nil {
		return nil
	}
	trim := func(pts []sdk.ChartPoint) []sdk.ChartPoint {
		if len(pts) <= maxPts {
			return pts
		}
		return pts[len(pts)-maxPts:]
	}
	return &sdk.MetricsResult{
		CPUPercent:  trim(m.CPUPercent),
		MemoryBytes: trim(m.MemoryBytes),
		DiskIOBytes: trim(m.DiskIOBytes),
		NetInBytes:  trim(m.NetInBytes),
		NetOutBytes: trim(m.NetOutBytes),
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
