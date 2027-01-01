package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// BuildGuestProbeScript returns a single read-only POSIX /bin/sh command (<4 KiB)
// that collects hypervisor/nesting, reselling panel, PID-namespace guest init/sshd,
// process/miner/scanner, network/DNAT, and socket/conntrack telemetry in one QGA call.
func BuildGuestProbeScript() string {
	preload := ldPreloadPath()
	suspectRe := probeSuspectRegex()
	script := fmt.Sprintf(`LC_ALL=C
SELF_PID=$$
echo "===SEC:META==="
uname -srm 2>/dev/null
cat /proc/uptime 2>/dev/null
cat /proc/loadavg 2>/dev/null
echo "NPROC=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
if [ -s %s ]; then
  echo "LDPRELOAD=NONEMPTY"
  head -n 5 %s 2>/dev/null
else
  echo "LDPRELOAD=EMPTY"
fi
echo "===SEC:VIRT==="
[ -e /dev/kvm ] && echo "DEV_KVM=1" || echo "DEV_KVM=0"
[ -e /dev/vboxdrv ] && echo "DEV_VBOX=1" || echo "DEV_VBOX=0"
[ -e /dev/net/tun ] && echo "DEV_TUN=1" || echo "DEV_TUN=0"
echo "CPU_VIRT=$(grep -cE '(vmx|svm)' /proc/cpuinfo 2>/dev/null || echo 0)"
echo "DETECT_VIRT=$(systemd-detect-virt 2>/dev/null || echo unknown)"
echo "===SEC:MODS==="
grep -E '^(kvm|kvm_intel|kvm_amd|vboxdrv|vboxnetflt|vmmon|xen|vfio|vhost_net|vhost_vsock)([[:space:]]|$)' /proc/modules 2>/dev/null | head -n 30
echo "===SEC:PANELS==="
for p in /etc/pve /usr/local/virtualizor /usr/local/solusvm /opt/virtfusion /home/nokvm /root/oneclickvirt /etc/oneclickvirt; do
  [ -e "$p" ] && echo "PANEL=$p"
done
for d in /var/lib/lxc /var/lib/incus/containers /var/snap/lxd/common/lxd/containers /var/lib/lxd/containers /var/lib/libvirt/images; do
  if [ -d "$d" ]; then
    c=$(ls -1 "$d" 2>/dev/null | grep -v '^lost+found$' | wc -l)
    echo "ROOTFS=$d:$c"
  fi
done
echo "===SEC:NS_GUESTS==="
rns=$(readlink /proc/1/ns/pid 2>/dev/null)
if [ -n "$rns" ]; then
  nslist=""
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    ns=$(readlink "$p/ns/pid" 2>/dev/null) || continue
    [ -n "$ns" ] && [ "$ns" != "$rns" ] || continue
    nslist="$nslist
$ns"
    comm=$(cat "$p/comm" 2>/dev/null)
    case "$comm" in
      systemd|init|sshd|sshd-*|dropbear) echo "NSINIT=$pid|$ns|$comm" ;;
    esac
  done
  nsc=$(printf '%%s\n' "$nslist" | sed '/^$/d' | sort -u | wc -l)
  echo "CHILD_NS_COUNT=$nsc"
fi
[ -d /var/lib/docker/containers ] && echo "CLIDIR=docker:$(ls -1A /var/lib/docker/containers 2>/dev/null | wc -l)"
[ -d /var/lib/containers/storage/overlay-containers ] && echo "CLIDIR=podman:$(ls -1A /var/lib/containers/storage/overlay-containers 2>/dev/null | wc -l)"
[ -d /var/lib/containerd/io.containerd.runtime.v2.task ] && echo "CLIDIR=containerd:$(ls -1A /var/lib/containerd/io.containerd.runtime.v2.task 2>/dev/null | wc -l)"
echo "===SEC:PROCS==="
ps_out=$(ps -eo pid,ppid,pcpu,pmem,comm,args --sort=-pcpu 2>/dev/null || ps -eo pid,ppid,pcpu,pmem,comm,args 2>/dev/null)
if [ -n "$ps_out" ]; then
  printf '%%s\n' "$ps_out" | awk -v sp="$SELF_PID" 'NR>1 && $1!=sp && $2!=sp && index($0,"===SEC:")==0 && index($0,"LDPRELOAD=")==0 { pid=$1; pcpu=$3; pmem=$4; comm=$5; $1=""; $2=""; $3=""; $4=""; $5=""; sub(/^[[:space:]]+/, ""); print pid, pcpu, pmem, comm, $0 }' | head -n 35 | cut -c1-240
else
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    [ "$pid" = "$SELF_PID" ] && continue
    comm=$(cat "$p/comm" 2>/dev/null) || continue
    args=$(tr '\0\r\n' '   ' 2>/dev/null < "$p/cmdline" | cut -c1-180)
    case "$args" in *"===SEC:"*|*"LDPRELOAD="*) continue ;; esac
    echo "$pid 0.0 0.0 $comm $args"
  done | head -n 40
fi
echo "---SUSPECT---"
for p in /proc/[0-9]*; do
  pid=${p#/proc/}
  [ "$pid" = "$SELF_PID" ] && continue
  args=$(tr '\0\r\n' '   ' 2>/dev/null < "$p/cmdline" | cut -c1-260)
  [ -n "$args" ] || continue
  case "$args" in *"===SEC:"*|*"LDPRELOAD="*) continue ;; esac
  printf '%%s\n' "$args" | grep -iqE '%s' && echo "$pid $args"
done | head -n 30
echo "===SEC:NETDEV==="
for d in /sys/class/net/*; do
  [ -e "$d" ] && basename "$d"
done 2>/dev/null | head -n 200
echo "===SEC:NAT==="
echo "IPFWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
if command -v iptables >/dev/null 2>&1; then
  iptables -t nat -S PREROUTING 2>/dev/null | head -n 80
  iptables -t nat -S POSTROUTING 2>/dev/null | grep -i MASQUERADE | head -n 30
fi
if command -v nft >/dev/null 2>&1; then
  nft list ruleset 2>/dev/null | grep -iE 'dnat|masq' | head -n 80
fi
echo "===SEC:SOCK==="
cat /proc/net/sockstat 2>/dev/null | head -n 10
echo "CONNTRACK=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)"
echo "SYNSENT=$(awk 'NR>1 && $4=="02"{c++} END{print c+0}' /proc/net/tcp /proc/net/tcp6 2>/dev/null)"
awk 'NR>1 && $4=="01"{split($3,a,":"); p=toupper(a[2]); if(p=="0D05"||p=="115C"||p=="15B3"||p=="1E61"||p=="386C"||p=="3861") print "STRATUM=" $3}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -n 20
awk 'NR>1 && $4=="0A"{split($2,a,":"); p=toupper(a[2]); if(p=="1F46"||p=="0FD2"||p=="0FD3"||p=="0FD4"||p=="0FD5"||p=="0FF2"||p=="0FF3"||p=="0FF4"||p=="0FF5") print "PANELPORT=" p}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort -u | head -n 20
echo "===SEC:END==="`, preload, preload, suspectRe)
	return strings.ReplaceAll(script, "\r\n", "\n")
}

// ParseGuestProbe parses the structured text emitted by BuildGuestProbeScript.
func ParseGuestProbe(stdout string) (*GuestProbeSnapshot, error) {
	if strings.TrimSpace(stdout) == "" {
		return nil, errors.New("empty guest probe output")
	}
	sections := map[string][]string{}
	cur := ""
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.HasPrefix(line, "===SEC:") && strings.HasSuffix(line, "===") {
			name := strings.TrimSuffix(strings.TrimPrefix(line, "===SEC:"), "===")
			cur = name
			if _, ok := sections[cur]; !ok {
				sections[cur] = nil
			}
			continue
		}
		if cur == "" || cur == "END" {
			continue
		}
		sections[cur] = append(sections[cur], line)
	}
	if len(sections) == 0 {
		return nil, errors.New("missing probe section markers")
	}
	snap := &GuestProbeSnapshot{
		GuestRootfsCounts: map[string]int{},
		ContainerCLIHint:  map[string]int{},
		NetDevCounts:      map[string]int{},
	}

	// META
	var preloadLines []string
	for _, line := range sections["META"] {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		switch {
		case strings.HasPrefix(t, "NPROC="):
			if n, err := strconv.Atoi(strings.TrimPrefix(t, "NPROC=")); err == nil && n > 0 {
				snap.CPUCores = n
			}
		case t == "LDPRELOAD=NONEMPTY":
			snap.LDPreloadNonEmpty = true
		case t == "LDPRELOAD=EMPTY":
			snap.LDPreloadNonEmpty = false
		case snap.LDPreloadNonEmpty:
			preloadLines = append(preloadLines, t)
		case snap.Uname == "" && (strings.Contains(t, "Linux") || strings.Contains(t, "x86_64") || strings.Contains(t, "aarch64")):
			snap.Uname = t
		case snap.UptimeSec == 0 && len(strings.Fields(t)) == 2:
			if v, err := strconv.ParseFloat(strings.Fields(t)[0], 64); err == nil {
				snap.UptimeSec = v
			}
		case snap.Load1 == 0 && len(strings.Fields(t)) >= 3 && strings.Contains(t, "/"):
			fs := strings.Fields(t)
			snap.Load1, _ = strconv.ParseFloat(fs[0], 64)
			snap.Load5, _ = strconv.ParseFloat(fs[1], 64)
			snap.Load15, _ = strconv.ParseFloat(fs[2], 64)
		}
	}
	if len(preloadLines) > 0 {
		snap.LDPreloadContent = strings.Join(preloadLines, "; ")
	}

	// VIRT
	for _, line := range sections["VIRT"] {
		t := strings.TrimSpace(line)
		switch {
		case t == "DEV_KVM=1":
			snap.HasDevKVM = true
		case t == "DEV_VBOX=1":
			snap.HasDevVbox = true
		case t == "DEV_TUN=1":
			snap.HasDevTun = true
		case strings.HasPrefix(t, "CPU_VIRT="):
			snap.CPUFlagVirtCount, _ = strconv.Atoi(strings.TrimPrefix(t, "CPU_VIRT="))
		case strings.HasPrefix(t, "DETECT_VIRT="):
			snap.DetectVirt = strings.TrimPrefix(t, "DETECT_VIRT=")
		}
	}

	// MODS
	for _, line := range sections["MODS"] {
		fs := strings.Fields(line)
		if len(fs) > 0 {
			snap.LoadedVirtModules = append(snap.LoadedVirtModules, fs[0])
		}
	}

	// PANELS
	for _, line := range sections["PANELS"] {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "PANEL="):
			snap.PanelMarkers = append(snap.PanelMarkers, strings.TrimPrefix(t, "PANEL="))
		case strings.HasPrefix(t, "ROOTFS="):
			kv := strings.SplitN(strings.TrimPrefix(t, "ROOTFS="), ":", 2)
			if len(kv) == 2 {
				n, _ := strconv.Atoi(strings.TrimSpace(kv[1]))
				if n > 0 {
					snap.GuestRootfsCounts[kv[0]] = n
				}
			}
		}
	}

	// NS_GUESTS
	nsSeen := map[string]bool{}
	for _, line := range sections["NS_GUESTS"] {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "NSINIT="):
			parts := strings.SplitN(strings.TrimPrefix(t, "NSINIT="), "|", 3)
			if len(parts) == 3 && len(snap.ChildPIDNSInitProcs) < 50 {
				snap.ChildPIDNSInitProcs = append(snap.ChildPIDNSInitProcs, NSGuestProc{
					PID: parts[0], NS: parts[1], Comm: parts[2],
				})
				nsSeen[parts[1]] = true
			}
		case strings.HasPrefix(t, "CHILD_NS_COUNT="):
			snap.ChildPIDNSCount, _ = strconv.Atoi(strings.TrimPrefix(t, "CHILD_NS_COUNT="))
		case strings.HasPrefix(t, "CLIDIR="):
			kv := strings.SplitN(strings.TrimPrefix(t, "CLIDIR="), ":", 2)
			if len(kv) == 2 {
				n, _ := strconv.Atoi(strings.TrimSpace(kv[1]))
				if n > 0 {
					snap.ContainerCLIHint[kv[0]] = n
				}
			}
		}
	}
	if len(nsSeen) > snap.ChildPIDNSCount {
		snap.ChildPIDNSCount = len(nsSeen)
	}

	// PROCS
	inSuspect := false
	for _, line := range sections["PROCS"] {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if isProbeSelfArtifact(t) {
			continue
		}
		if t == "---SUSPECT---" {
			inSuspect = true
			continue
		}
		if inSuspect {
			sp := strings.IndexByte(t, ' ')
			if sp <= 0 || !isAllDigits(t[:sp]) {
				continue
			}
			if len(snap.SuspectProcs) < 30 {
				snap.SuspectProcs = append(snap.SuspectProcs, clipRunes(t, 220))
			}
			continue
		}
		fs := strings.Fields(t)
		if len(fs) < 4 || !isAllDigits(fs[0]) {
			continue
		}
		cpu, _ := strconv.ParseFloat(fs[1], 64)
		mem, _ := strconv.ParseFloat(fs[2], 64)
		args := strings.Join(fs[4:], " ")
		if args == "" {
			args = fs[3]
		}
		snap.VisibleCPUSum += cpu
		if len(snap.TopProcs) < 25 {
			snap.TopProcs = append(snap.TopProcs, ProcSample{
				PID:  fs[0],
				CPU:  cpu,
				Mem:  mem,
				Comm: fs[3],
				Args: clipRunes(args, 200),
			})
		}
	}

	// NETDEV
	netPrefixes := []string{"veth", "tap", "tun", "vmbr", "virbr", "lxcbr", "lxdbr", "incusbr", "docker", "cni", "flannel"}
	for _, line := range sections["NETDEV"] {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		for _, pfx := range netPrefixes {
			if strings.HasPrefix(name, pfx) {
				snap.NetDevCounts[pfx]++
				break
			}
		}
	}

	// NAT
	for _, line := range sections["NAT"] {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "IPFWD=") {
			snap.IPForward = strings.TrimPrefix(t, "IPFWD=") == "1"
			continue
		}
		low := strings.ToLower(t)
		if strings.Contains(low, "dnat") {
			snap.DNATCount++
			if strings.Contains(low, ":22") || strings.Contains(low, "dnat to ") && strings.HasSuffix(low, ":22") {
				snap.DNATSSHCount++
			}
			if strings.Contains(low, "dports ") && (strings.Contains(low, ":") || strings.Contains(low, "-")) {
				snap.DNATRangeCount++
			}
			if len(snap.NATSampleLines) < 12 {
				snap.NATSampleLines = append(snap.NATSampleLines, clipRunes(t, 180))
			}
		}
		if strings.Contains(low, "masquerade") || strings.Contains(low, "masq") {
			snap.MasqCount++
		}
	}

	// SOCK
	for _, line := range sections["SOCK"] {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "TCP:"):
			fs := strings.Fields(t)
			for i := 1; i+1 < len(fs); i += 2 {
				val, _ := strconv.Atoi(fs[i+1])
				switch fs[i] {
				case "inuse":
					snap.TCPInUse = val
				case "orphan":
					snap.TCPOrphan = val
				case "tw":
					snap.TCPTW = val
				}
			}
		case strings.HasPrefix(t, "UDP:"):
			fs := strings.Fields(t)
			for i := 1; i+1 < len(fs); i += 2 {
				if fs[i] == "inuse" {
					snap.UDPInUse, _ = strconv.Atoi(fs[i+1])
				}
			}
		case strings.HasPrefix(t, "CONNTRACK="):
			snap.ConntrackCount, _ = strconv.Atoi(strings.TrimPrefix(t, "CONNTRACK="))
		case strings.HasPrefix(t, "SYNSENT="):
			snap.SYNSentCount, _ = strconv.Atoi(strings.TrimPrefix(t, "SYNSENT="))
		case strings.HasPrefix(t, "STRATUM="):
			if len(snap.StratumConns) < 15 {
				snap.StratumConns = append(snap.StratumConns, strings.TrimPrefix(t, "STRATUM="))
			}
		case strings.HasPrefix(t, "PANELPORT="):
			hexPort := strings.TrimPrefix(t, "PANELPORT=")
			if p, err := strconv.ParseInt(hexPort, 16, 32); err == nil {
				snap.PanelListenPorts = append(snap.PanelListenPorts, int(p))
			}
		}
	}
	return snap, nil
}

// FormatProbeSummary builds a concise human-readable forensic snippet for
// 1-click copy into tickets or abuse notices.
func FormatProbeSummary(rep *AuditReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[idc_vm_audit] %s (VMID=%d, Node=%s, IP=%s)\n", rep.Hostname, rep.VMID, rep.NodeName, rep.IPv4)
	fmt.Fprintf(&b, "Time: %s | Risk: %d (%s) | QGA: %s\n", rep.ScannedAt, rep.RiskScore, severityLabelZH(rep.Severity), rep.QGAStatus)
	if rep.RRD.Samples > 0 {
		fmt.Fprintf(&b, "RRD(1h,%dpts): CPU avg=%.1f%% max=%.1f%% | NetOut avg=%.1f max=%.1f Mbps | DiskIO avg=%.1f max=%.1f MB/s\n",
			rep.RRD.Samples, rep.RRD.AvgCPUPct, rep.RRD.MaxCPUPct,
			rep.RRD.AvgNetOutMbps, rep.RRD.MaxNetOutMbps,
			rep.RRD.AvgDiskIOMbps, rep.RRD.MaxDiskIOMbps)
	}
	if rep.QGAError != "" {
		fmt.Fprintf(&b, "QGA Error: %s\n", rep.QGAError)
	}
	if s := rep.ProbeSnapshot; s != nil {
		fmt.Fprintf(&b, "Guest: %s | Load=%.2f/%.2f/%.2f | Cores=%d | Virt=%s | /dev/kvm=%v | IPFWD=%v\n",
			firstNonEmpty(s.Uname, "linux"), s.Load1, s.Load5, s.Load15, s.CPUCores, s.DetectVirt, s.HasDevKVM, s.IPForward)
		fmt.Fprintf(&b, "Isolation: child_pid_ns=%d | ns_init_procs=%d | dnat=%d (ssh=%d) | syn_sent=%d | tcp_inuse=%d | conntrack=%d\n",
			s.ChildPIDNSCount, len(s.ChildPIDNSInitProcs), s.DNATCount, s.DNATSSHCount, s.SYNSentCount, s.TCPInUse, s.ConntrackCount)
		if len(s.PanelMarkers) > 0 {
			fmt.Fprintf(&b, "Panels: %s\n", strings.Join(s.PanelMarkers, ", "))
		}
		if len(s.SuspectProcs) > 0 {
			b.WriteString("Suspect Processes:\n")
			for i, p := range s.SuspectProcs {
				if i >= 10 {
					break
				}
				fmt.Fprintf(&b, "  - %s\n", p)
			}
		}
		if len(s.NATSampleLines) > 0 {
			b.WriteString("NAT Samples:\n")
			for i, l := range s.NATSampleLines {
				if i >= 6 {
					break
				}
				fmt.Fprintf(&b, "  - %s\n", l)
			}
		}
	}
	if len(rep.Findings) > 0 {
		b.WriteString("Findings:\n")
		for _, f := range rep.Findings {
			tag := ""
			if f.Exempted {
				tag = " [EXEMPTED]"
			}
			fmt.Fprintf(&b, "  - [%s/%s +%d]%s %s | %s\n", f.Severity, f.RuleID, f.Score, tag, f.Title, f.Evidence)
		}
	}
	return clipRunes(b.String(), 8000)
}

func isProbeSelfArtifact(s string) bool {
	return strings.Contains(s, "===SEC:") ||
		strings.Contains(s, "LDPRELOAD=") ||
		strings.Contains(s, "SELF_PID=") ||
		strings.Contains(s, "CHILD_NS_COUNT=") ||
		strings.Contains(s, "PANELPORT=") ||
		(strings.Contains(s, "sh -c") && strings.HasSuffix(strings.TrimSpace(s), "-c LC_ALL=C"))
}

func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}
