package main

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

func netOutThreshold(cfg Settings, svc *sdk.Service) float64 {
	thr := cfg.NetOutSustainedMbps
	if svc != nil && svc.BandwidthMbps >= 20 {
		if planThr := float64(svc.BandwidthMbps) * 0.85; planThr < thr {
			thr = planThr
		}
	}
	return thr
}

func netInThreshold(cfg Settings, svc *sdk.Service) float64 {
	thr := math.Max(netOutThreshold(cfg, svc)*1.25, 50.0)
	if svc != nil && svc.BandwidthMbps >= 20 {
		if planThr := float64(svc.BandwidthMbps) * 0.90; planThr < thr {
			thr = planThr
		}
	}
	return thr
}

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
	netThr := netOutThreshold(cfg, svc)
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

	// NetIn (bytes/sec -> Mbps)
	netInThr := netInThreshold(cfg, svc)
	var inSum, inMax float64
	inCnt, inHigh := 0, 0
	for _, p := range m.NetInBytes {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) || p.Value < 0 {
			continue
		}
		mbps := p.Value * 8.0 / 1_000_000.0
		inCnt++
		inSum += mbps
		if mbps > inMax {
			inMax = mbps
		}
		if mbps >= netInThr {
			inHigh++
		}
	}
	if inCnt > 0 {
		st.AvgNetInMbps = inSum / float64(inCnt)
		st.MaxNetInMbps = inMax
		st.NetInHighRatio = float64(inHigh) / float64(inCnt)
		if inCnt > st.Samples {
			st.Samples = inCnt
		}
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
			ServiceStatus: svc.Status,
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
		if qgaErr != nil {
			rep.QGAError = clipRunes(qgaErr.Error(), 240)
		}
		switch classifyQGAError(qgaErr) {
		case "stopped":
			rep.QGAStatus = "skipped_stopped"
		case "exec_blocked":
			rep.QGAStatus = "exec_blocked"
		case "host_gate":
			rep.QGAStatus = "skipped_host_gate"
		default:
			rep.QGAStatus = "offline"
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

		// Libvirt daemon or nested system-container runtime (e.g. sysbox) without active VM process yet
		if !hasRule(findings, "NESTED_KVM_ACTIVE") && !hasRule(findings, "RESELL_PANEL_DETECTED") {
			if matched := matchExec(bins, libvirtBinSigs(), nil); len(matched) > 0 {
				add("LIBVIRT_DAEMON_ACTIVE", CatNestedVirt, SevMedium, 45,
					"检测到虚拟化管理守护进程运行",
					"命中进程: "+strings.Join(matched, ", "))
			}
			if matched := matchExec(bins, sysboxBinSigs(), nil); len(matched) > 0 {
				add("NESTED_SYSTEM_CONTAINER_RUNTIME", CatNestedVirt, SevHigh, 65,
					"检测到嵌套系统容器运行时（疑似 VPS-in-Docker 二次切分环境）",
					"命中进程: "+strings.Join(matched, ", "))
			}
		}

		// Exposed /dev/kvm without active nested hypervisor (informational only: PVE cpu:host exposes this cleanly)
		var virtMods []string
		hasKVMMod := false
		for _, mod := range probe.LoadedVirtModules {
			switch mod {
			case "kvm_intel", "kvm_amd", "kvm":
				hasKVMMod = true
				virtMods = append(virtMods, mod)
			case "vboxdrv", "vboxnetflt", "vmmon", "xen", "vfio", "vhost_net", "vhost_vsock":
				virtMods = append(virtMods, mod)
			}
		}
		if probe.HasDevKVM && hasKVMMod &&
			!hasRule(findings, "NESTED_KVM_ACTIVE") &&
			!hasRule(findings, "RESELL_PANEL_DETECTED") &&
			!hasRule(findings, "LIBVIRT_DAEMON_ACTIVE") {
			add("KVM_DEV_EXPOSED", CatInfo, SevInfo, 0,
				"宿主机透传了 /dev/kvm 硬件虚拟化能力（当前未运行嵌套虚拟化进程）",
				"存在 /dev/kvm 且已加载模块: "+strings.Join(virtMods, ", "))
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

		// 3. Network abuse, L2 IP hijacking, ARP spoofing, DDoS, SMTP spam, brute-force, Tor & scanning
		if hijack, other := checkUnauthorizedInterfaceIPs(svc.IPv4, probe.InterfaceIPv4s); len(hijack) > 0 {
			add("UNAUTHORIZED_IP_HIJACK", CatNetworkAbuse, SevCritical, 96,
				"检测到同网段未授权公网 IPv4 绑定（疑似偷 IP / 二层劫持）",
				strings.Join(hijack, ", "))
		} else if len(other) > 0 {
			add("UNAUTHORIZED_IP_BINDING", CatNetworkAbuse, SevHigh, 72,
				"检测到客机网卡绑定了未登记的公网 IPv4 地址",
				strings.Join(other, ", "))
		}
		if matched := matchExec(bins, arpSpoofBinSigs(), nil); len(matched) > 0 {
			add("ARP_SPOOF_TOOL_ACTIVE", CatNetworkAbuse, SevCritical, 95,
				"检测到活跃的 ARP 欺骗 / 二层中间人攻击工具",
				"命中进程: "+strings.Join(matched, ", "))
		}
		if matched := matchExec(bins, ddosBinSigs(), nil); len(matched) > 0 {
			add("DDOS_TOOL_ACTIVE", CatNetworkAbuse, SevCritical, 90,
				"检测到活跃的 DDoS / 压力发包攻击工具",
				"命中进程: "+strings.Join(matched, ", "))
		}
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
		if probe.OutBruteTargets >= 18 {
			sev, score := SevHigh, 78
			if probe.OutBruteTargets >= 40 {
				sev, score = SevCritical, 88
			}
			add("OUTBOUND_BRUTEFORCE_ACTIVE", CatNetworkAbuse, sev, score,
				"检测到大量出向 SSH/Telnet/SMB/RDP/VNC 爆破连接",
				fmt.Sprintf("目标IP数=%d, 活跃连接数=%d", probe.OutBruteTargets, probe.OutBruteConns))
		}
		if probe.OutSMTP25Targets >= 8 || probe.OutSMTP25Conns >= 15 {
			add("SMTP_SPAM_SUSPECTED", CatNetworkAbuse, SevHigh, 76,
				"检测到大量出向 25 端口 SMTP 直连发信（疑似垃圾邮件滥用）",
				fmt.Sprintf("目标MX数=%d, 活跃连接数=%d", probe.OutSMTP25Targets, probe.OutSMTP25Conns))
		}
		if probe.UDPInUse >= 2500 && rrd.AvgNetOutMbps >= 50 {
			add("UDP_FLOOD_SUSPECTED", CatNetworkAbuse, SevHigh, 74,
				"检测到高 UDP 套接字并发并伴随持续高出向流量（疑似 UDP 洪水）",
				fmt.Sprintf("UDP_inuse=%d, 1h平均出向=%.1f Mbps", probe.UDPInUse, rrd.AvgNetOutMbps))
		}
		if cfg.FlagTor && (bins["tor"] || probe.TorProcSeen) && (len(probe.TorListenPorts) > 0 || probe.TCPInUse >= 80) {
			ev := fmt.Sprintf("TCP_inuse=%d", probe.TCPInUse)
			if len(probe.TorListenPorts) > 0 {
				ev = fmt.Sprintf("监听端口=%v, %s", probe.TorListenPorts, ev)
			}
			add("TOR_RELAY_ACTIVE", CatNetworkAbuse, SevMedium, 50,
				"检测到 Tor 中继/出口节点运行特征", ev)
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

		// 3b. Chronic guest overload / fork-bomb thrashing
		coresForLoad := probe.CPUCores
		if coresForLoad <= 0 {
			coresForLoad = int(svc.CPUCores)
		}
		if coresForLoad <= 0 {
			coresForLoad = 1
		}
		load5Thr := math.Max(12.0, float64(coresForLoad)*4.0)
		load15Thr := math.Max(10.0, float64(coresForLoad)*3.0)
		if (probe.Load5 >= load5Thr && probe.Load15 >= load15Thr) || probe.ProcCount >= 2500 {
			sev, score := SevMedium, 45
			if probe.ProcCount >= 4000 || (probe.Load15 >= load15Thr*2.0 && probe.Load5 >= load5Thr*2.0) {
				sev, score = SevHigh, 65
			}
			add("GUEST_OVERLOAD_THRASHING", CatResourceAbuse, sev, score,
				"客机长期高负载或进程数异常膨胀（疑似失控/Fork炸弹）",
				fmt.Sprintf("load=%.2f/%.2f/%.2f (核数=%d), 进程数=%d", probe.Load1, probe.Load5, probe.Load15, coresForLoad, probe.ProcCount))
		}

		// 5a. Rootkit / masquerade / fileless / UID-0 backdoor / process hiding signals
		if rkHits := matchModuleNames(probe.LoadedVirtModules, rootkitModSigs()); len(rkHits) > 0 {
			add("LKM_ROOTKIT_DETECTED", CatQGAEvasion, SevCritical, 98,
				"检测到已知内核级 Rootkit 模块加载",
				"命中模块: "+strings.Join(rkHits, ", "))
		}
		if len(probe.FakeKthreads) > 0 {
			add("KERNEL_THREAD_MASQUERADE", CatQGAEvasion, SevCritical, 92,
				"检测到用户态可执行程序伪装成 Linux 内核线程",
				strings.Join(probe.FakeKthreads, "; "))
		}
		if len(probe.SuspiciousExes) > 0 {
			sev, score := SevHigh, 78
			if rrd.AvgCPUPct >= 50 || probe.Load1 >= 2.0 {
				sev, score = SevCritical, 88
			}
			add("FILELESS_OR_SHM_EXEC", CatQGAEvasion, sev, score,
				"检测到从 /dev/shm、隐藏临时目录或已删除路径运行的木马进程",
				strings.Join(probe.SuspiciousExes, "; "))
		}
		if len(probe.ExtraUID0Users) > 0 {
			add("EXTRA_UID0_ACCOUNT", CatQGAEvasion, SevHigh, 68,
				"检测到除 root/toor 外的异常 UID=0 特权后门账号",
				"账号: "+strings.Join(probe.ExtraUID0Users, ", "))
		}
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

		netThr := netOutThreshold(cfg, svc)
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

		netInThr := netInThreshold(cfg, svc)
		if rrd.AvgNetInMbps >= netInThr {
			sev, score := SevMedium, 42
			if rrd.AvgNetInMbps >= netInThr*1.2 || rrd.NetInHighRatio >= 0.85 {
				sev, score = SevHigh, 60
			}
			add("NET_IN_SUSTAINED_HIGH", CatResourceAbuse, sev, score,
				fmt.Sprintf("1h 持续入向带宽异常（平均 %.1f Mbps）", rrd.AvgNetInMbps),
				fmt.Sprintf("avg=%.1f Mbps, max=%.1f Mbps, 阈值=%.1f Mbps",
					rrd.AvgNetInMbps, rrd.MaxNetInMbps, netInThr))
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

	// --- 5b. QGA exec-blocked / offline / evasion check ---
	if rep.QGAStatus == "exec_blocked" {
		add("QGA_EXEC_BLOCKED", CatQGAEvasion, SevHigh, 70,
			"检测到客机 QGA 在线但显式封禁了 guest-exec 指令（疑似人为屏蔽安全审计）",
			firstNonEmpty(rep.QGAError, "guest-exec rpc disabled"))
	} else if rep.QGAStatus == "offline" {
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
	_, bullets, _ := ExplainReportPlainly(rep)
	rep.PlainExplanation = bullets
	rep.CustomerNotice = FormatCustomerNotice(rep)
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
	case "network_abuse":
		return f.Category == CatNetworkAbuse &&
			f.RuleID != "UNAUTHORIZED_IP_HIJACK" &&
			f.RuleID != "ARP_SPOOF_TOOL_ACTIVE" &&
			f.RuleID != "DDOS_TOOL_ACTIVE"
	default:
		return false
	}
}

func classifyQGAError(err error) string {
	if err == nil {
		return "offline"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "is not running"):
		return "stopped"
	case strings.Contains(msg, "guest agent exec disabled") || strings.Contains(msg, "has been disabled"):
		return "exec_blocked"
	case strings.Contains(msg, "second pair of hands"),
		strings.Contains(msg, "dual approval"),
		strings.Contains(msg, "during a migration"),
		strings.Contains(msg, "held by staff"),
		strings.Contains(msg, "permission denied"),
		strings.Contains(msg, "permission check failed"),
		strings.Contains(msg, "no hypervisor id"),
		strings.Contains(msg, "no guest"),
		strings.Contains(msg, "qemu-only"):
		return "host_gate"
	default:
		return "offline"
	}
}

func isPublicGlobalIPv4(raw string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	// Exclude CGNAT (100.64.0.0/10), Clash/benchmarking fake-IP (198.18.0.0/15),
	// unspecified/this-network (0.0.0.0/8), IETF protocol assignments (192.0.0.0/24),
	// and reserved (240.0.0.0/4).
	b := a.As4()
	if b[0] == 0 || b[0] >= 240 {
		return netip.Addr{}, false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return netip.Addr{}, false
	}
	if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
		return netip.Addr{}, false
	}
	if b[0] == 192 && b[1] == 0 && b[2] == 0 {
		return netip.Addr{}, false
	}
	return a, true
}

func isPrimaryEthernetName(name string) bool {
	return strings.HasPrefix(name, "eth") ||
		strings.HasPrefix(name, "ens") ||
		strings.HasPrefix(name, "enp") ||
		strings.HasPrefix(name, "eno")
}

func checkUnauthorizedInterfaceIPs(assigned []string, ifaces []InterfaceIP) (sameSlash24, other []string) {
	var allowed []netip.Addr
	allowedSet := map[netip.Addr]bool{}
	for _, s := range assigned {
		if a, ok := isPublicGlobalIPv4(s); ok {
			allowed = append(allowed, a)
			allowedSet[a] = true
		}
	}
	if len(allowed) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, ifa := range ifaces {
		if !isPrimaryEthernetName(ifa.Name) {
			continue
		}
		a, ok := isPublicGlobalIPv4(ifa.IP)
		if !ok || allowedSet[a] {
			continue
		}
		label := ifa.Name + ":" + a.String()
		if seen[label] {
			continue
		}
		seen[label] = true
		ab := a.As4()
		matched24 := false
		for _, al := range allowed {
			alb := al.As4()
			if ab[0] == alb[0] && ab[1] == alb[1] && ab[2] == alb[2] {
				matched24 = true
				break
			}
		}
		if matched24 {
			sameSlash24 = append(sameSlash24, label)
		} else {
			other = append(other, label)
		}
	}
	sort.Strings(sameSlash24)
	sort.Strings(other)
	return sameSlash24, other
}

func matchModuleNames(loaded, sigs []string) []string {
	set := make(map[string]bool, len(loaded))
	for _, m := range loaded {
		set[strings.ToLower(strings.TrimSpace(m))] = true
	}
	var hits []string
	for _, sig := range sigs {
		ls := strings.ToLower(sig)
		if set[ls] {
			hits = append(hits, sig)
		}
	}
	sort.Strings(hits)
	return hits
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
