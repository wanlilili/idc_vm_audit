package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// BuildGuestProbeScript returns a single read-only POSIX /bin/sh command (<8 KiB)
// that collects hypervisor/nesting, reselling panel, PID-namespace guest init/sshd,
// process/miner/scanner/ddos/arp-spoof, /proc/<pid>/exe fileless & fake-kthread,
// interface IPv4s, NAT/DNAT, and socket/outbound-port telemetry in one QGA call.
func BuildGuestProbeScript() string {
	preload := ldPreloadPath()
	suspectRe := probeSuspectRegex()
	script := fmt.Sprintf(`LC_ALL=C
exec </dev/null
SELF_PID=$$
TMO=""
command -v timeout >/dev/null 2>&1 && { timeout 1 true 2>/dev/null && TMO="timeout 2" || { timeout -t 1 true 2>/dev/null && TMO="timeout -t 2"; }; }
echo "===SEC:META==="
uname -srm 2>/dev/null
cat /proc/uptime 2>/dev/null
cat /proc/loadavg 2>/dev/null
echo "NPROC=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1)"
p_cnt=0; for _p in /proc/[0-9]*; do [ -d "$_p" ] && p_cnt=$((p_cnt+1)); done
echo "PROCCNT=$p_cnt"
awk -F: '$3==0 && $1!="root" && $1!="toor"{print "UID0=" $1}' /etc/passwd 2>/dev/null | head -n 5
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
echo "DETECT_VIRT=$($TMO systemd-detect-virt 2>/dev/null || echo unknown)"
echo "===SEC:MODS==="
awk '{print $1}' /proc/modules 2>/dev/null | head -n 160
echo "===SEC:PANELS==="
for p in /etc/pve /usr/local/virtualizor /usr/local/solusvm /opt/virtfusion /home/nokvm /root/oneclickvirt /etc/oneclickvirt /home/zjmf /usr/local/zjmf /etc/zjmf /srv/webvirtcloud /var/www/webvirtcloud /etc/nova/nova.conf /usr/local/zstack; do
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
case "$comm" in systemd|init|sshd|sshd-*|dropbear) echo "NSINIT=$pid|$ns|$comm";; esac
done
nsc=$(printf '%%s\n' "$nslist" | sed '/^$/d' | sort -u | wc -l)
echo "CHILD_NS_COUNT=$nsc"
fi
[ -d /var/lib/docker/containers ] && echo "CLIDIR=docker:$(ls -1A /var/lib/docker/containers 2>/dev/null | wc -l)"
[ -d /var/lib/containers/storage/overlay-containers ] && echo "CLIDIR=podman:$(ls -1A /var/lib/containers/storage/overlay-containers 2>/dev/null | wc -l)"
[ -d /var/lib/containerd/io.containerd.runtime.v2.task ] && echo "CLIDIR=containerd:$(ls -1A /var/lib/containerd/io.containerd.runtime.v2.task 2>/dev/null | wc -l)"
echo "===SEC:EXE==="
for p in /proc/[0-9]*; do
pid=${p#/proc/}
[ "$pid" = "$SELF_PID" ] && continue
comm=$(cat "$p/comm" 2>/dev/null) || continue
[ "$comm" = "tor" ] && echo "TORPROC=$pid"
exe=$(readlink "$p/exe" 2>/dev/null) || continue
[ -n "$exe" ] || continue
case "$comm" in "[kworker"*|"[ksoftirqd"*|"[kswapd"*|"[migration"*|"[rcu_"*|kthreadd*|kdevtmpfs*) echo "KFAKE=$pid|$comm|$exe";; esac
case "$exe" in
/tmp/*" (deleted)"|/var/tmp/*" (deleted)"|/dev/shm/*" (deleted)"|/run/*" (deleted)"|/root/*" (deleted)"|/home/*" (deleted)") echo "DELEXE=$pid|$comm|$exe";;
/dev/shm/*|/run/shm/*|/tmp/.*|/var/tmp/.*) echo "SHMEXE=$pid|$comm|$exe";;
esac
done | head -n 40
echo "===SEC:PROCS==="
ps_out=$(ps -eo pid,ppid,pcpu,pmem,comm,args --sort=-pcpu 2>/dev/null || ps -eo pid,ppid,pcpu,pmem,comm,args 2>/dev/null)
if [ -n "$ps_out" ]; then
printf '%%s\n' "$ps_out" | awk -v sp="$SELF_PID" 'NR>1&&$1!=sp&&$2!=sp&&index($0,"===SEC:")==0&&index($0,"LDPRELOAD=")==0{p=$1;c=$3;m=$4;k=$5;$1=$2=$3=$4=$5="";sub(/^[[:space:]]+/,"");print p,c,m,k,$0}' | head -n 35 | cut -c1-240
else
for p in /proc/[0-9]*; do
pid=${p#/proc/}
[ "$pid" = "$SELF_PID" ] && continue
comm=$(cat "$p/comm" 2>/dev/null) || continue
args=$(tr '\0\r\n' '   ' 2>/dev/null < "$p/cmdline" | cut -c1-180)
case "$args" in *"===SEC:"*|*"LDPRELOAD="*) continue;; esac
echo "$pid 0.0 0.0 $comm $args"
done | head -n 40
fi
echo "---SUSPECT---"
for p in /proc/[0-9]*; do
pid=${p#/proc/}
[ "$pid" = "$SELF_PID" ] && continue
args=$(tr '\0\r\n' '   ' 2>/dev/null < "$p/cmdline" | cut -c1-260)
[ -n "$args" ] || continue
case "$args" in *"===SEC:"*|*"LDPRELOAD="*) continue;; esac
printf '%%s\n' "$args" | grep -iqE '%s' && echo "$pid $args"
done | head -n 30
echo "===SEC:NETDEV==="
for d in /sys/class/net/*; do [ -e "$d" ] && basename "$d"; done 2>/dev/null | head -n 200
ip_cmd=$(command -v ip 2>/dev/null || ([ -x /sbin/ip ] && echo /sbin/ip) || true)
[ -n "$ip_cmd" ] && $TMO "$ip_cmd" -4 -o addr show 2>/dev/null | awk '{sub(/@.*/,"",$2);split($4,a,"/");if(a[1]!="")print "IFADDR="$2"|"a[1]}' | head -n 40
echo "===SEC:NAT==="
echo "IPFWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)"
command -v iptables >/dev/null 2>&1 && { $TMO iptables -w 1 -t nat -S PREROUTING 2>/dev/null | head -n 80; $TMO iptables -w 1 -t nat -S POSTROUTING 2>/dev/null | grep -i MASQUERADE | head -n 30; }
command -v nft >/dev/null 2>&1 && ($TMO nft -nn list ruleset 2>/dev/null || $TMO nft list ruleset 2>/dev/null) | grep -iE 'dnat|masq' | head -n 80
echo "===SEC:SOCK==="
cat /proc/net/sockstat 2>/dev/null | head -n 10
echo "CONNTRACK=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)"
awk 'NR==1{next}
$4=="0A"{split($2,la,":");lp=toupper(la[2]);listen[lp]=1;if(lp=="1F46"||lp=="0FD2"||lp=="0FD3"||lp=="0FD4"||lp=="0FD5"||lp=="0FF2"||lp=="0FF3"||lp=="0FF4"||lp=="0FF5")pp[lp]=1;if(lp=="2329"||lp=="2346")tp[lp]=1;next}
$4=="01"||$4=="02"{if($4=="02")syn++;split($2,la,":");split($3,ra,":");lp=toupper(la[2]);rip=toupper(ra[1]);rp=toupper(ra[2]);if(rip=="0100007F"||rip=="00000000"||rip=="00000000000000000000000001000000")next;n++;slp[n]=lp;srip[n]=rip;srp[n]=rp}
END{print "SYNSENT=" syn+0;for(p in pp)print "PANELPORT=" p;for(p in tp)print "TORPORT=" p;sc=0;smc=0;brc=0;for(i=1;i<=n;i++){if(slp[i] in listen)continue;rp=srp[i];rip=srip[i];if((rp=="0D05"||rp=="115C"||rp=="15B3"||rp=="1E61"||rp=="386C"||rp=="3861")&&sc<15){print "STRATUM=" rip ":" rp;sc++}if(rp=="0019"){smc++;smip[rip]=1}if(rp=="0016"||rp=="0017"||rp=="01BD"||rp=="0D3D"||rp=="170D"){brc++;brip[rip]=1}}smi=0;for(k in smip)smi++;bri=0;for(k in brip)bri++;if(smc>0)print "OUT_SMTP25=" smi "|" smc;if(brc>0)print "OUT_BRUTE=" bri "|" brc}' /proc/net/tcp /proc/net/tcp6 2>/dev/null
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
		case strings.HasPrefix(t, "PROCCNT="):
			if n, err := strconv.Atoi(strings.TrimPrefix(t, "PROCCNT=")); err == nil && n >= 0 {
				snap.ProcCount = n
			}
		case strings.HasPrefix(t, "UID0="):
			u := strings.TrimSpace(strings.TrimPrefix(t, "UID0="))
			if u != "" && u != "root" && u != "toor" && len(snap.ExtraUID0Users) < 10 {
				snap.ExtraUID0Users = append(snap.ExtraUID0Users, u)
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

	// EXE (fileless /dev/shm, unlinked temp exe, fake kernel threads, tor daemon)
	for _, line := range sections["EXE"] {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "TORPROC="):
			snap.TorProcSeen = true
		case strings.HasPrefix(t, "KFAKE="):
			if len(snap.FakeKthreads) < 15 {
				snap.FakeKthreads = append(snap.FakeKthreads, clipRunes(strings.TrimPrefix(t, "KFAKE="), 180))
			}
		case strings.HasPrefix(t, "SHMEXE="):
			if len(snap.SuspiciousExes) < 20 {
				snap.SuspiciousExes = append(snap.SuspiciousExes, clipRunes("shm:"+strings.TrimPrefix(t, "SHMEXE="), 180))
			}
		case strings.HasPrefix(t, "DELEXE="):
			if len(snap.SuspiciousExes) < 20 {
				snap.SuspiciousExes = append(snap.SuspiciousExes, clipRunes("del:"+strings.TrimPrefix(t, "DELEXE="), 180))
			}
		}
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
		if strings.HasPrefix(name, "IFADDR=") {
			parts := strings.SplitN(strings.TrimPrefix(name, "IFADDR="), "|", 2)
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" && len(snap.InterfaceIPv4s) < 40 {
				snap.InterfaceIPv4s = append(snap.InterfaceIPv4s, InterfaceIP{
					Name: strings.TrimSpace(parts[0]),
					IP:   strings.TrimSpace(parts[1]),
				})
			}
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
		case strings.HasPrefix(t, "TORPORT="):
			hexPort := strings.TrimPrefix(t, "TORPORT=")
			if p, err := strconv.ParseInt(hexPort, 16, 32); err == nil {
				snap.TorListenPorts = append(snap.TorListenPorts, int(p))
			}
		case strings.HasPrefix(t, "OUT_SMTP25="):
			parts := strings.SplitN(strings.TrimPrefix(t, "OUT_SMTP25="), "|", 2)
			if len(parts) == 2 {
				snap.OutSMTP25Targets, _ = strconv.Atoi(parts[0])
				snap.OutSMTP25Conns, _ = strconv.Atoi(parts[1])
			}
		case strings.HasPrefix(t, "OUT_BRUTE="):
			parts := strings.SplitN(strings.TrimPrefix(t, "OUT_BRUTE="), "|", 2)
			if len(parts) == 2 {
				snap.OutBruteTargets, _ = strconv.Atoi(parts[0])
				snap.OutBruteConns, _ = strconv.Atoi(parts[1])
			}
		}
	}
	return snap, nil
}

// FormatProbeSummary builds a clear Chinese-annotated technical forensic report
// for 1-click copy into tickets or internal investigations.
func FormatProbeSummary(rep *AuditReport) string {
	var b strings.Builder
	b.WriteString("【实例概览】\n")
	fmt.Fprintf(&b, "实例：%s（VMID=%d · 节点=%s · IP=%s）\n", rep.Hostname, rep.VMID, rep.NodeName, firstNonEmpty(rep.IPv4, "-"))
	fmt.Fprintf(&b, "时间：%s | 风险评分：%d（%s） | QGA：%s\n", rep.ScannedAt, rep.RiskScore, severityLabelZH(rep.Severity), qgaStatusLabel(rep.QGAStatus))
	if rep.RRD.Samples > 0 {
		b.WriteString("\n【1h PVE 资源指标】\n")
		fmt.Fprintf(&b, "采样点数：%d | CPU 均值=%.1f%%（峰值 %.1f%%） | 出向均值=%.1f（峰值 %.1f）Mbps | 磁盘IO均值=%.1f（峰值 %.1f）MB/s\n",
			rep.RRD.Samples, rep.RRD.AvgCPUPct, rep.RRD.MaxCPUPct,
			rep.RRD.AvgNetOutMbps, rep.RRD.MaxNetOutMbps,
			rep.RRD.AvgDiskIOMbps, rep.RRD.MaxDiskIOMbps)
	}
	if rep.QGAError != "" {
		fmt.Fprintf(&b, "QGA 错误：%s\n", rep.QGAError)
	}
	if s := rep.ProbeSnapshot; s != nil {
		b.WriteString("\n【客机环境与隔离统计（中文释义）】\n")
		fmt.Fprintf(&b, "系统：%s | 负载(1/5/15m)=%.2f/%.2f/%.2f | CPU核数=%d | 进程总数=%d | 虚拟化=%s\n",
			firstNonEmpty(s.Uname, "linux"), s.Load1, s.Load5, s.Load15, s.CPUCores, s.ProcCount, firstNonEmpty(s.DetectVirt, "unknown"))
		kvmText := "否"
		if s.HasDevKVM {
			kvmText = "是（仅透传设备时为0分提示）"
		}
		ipfwdText := "关闭"
		if s.IPForward {
			ipfwdText = "开启（可转发流量给内部容器/子机）"
		}
		fmt.Fprintf(&b, "透传/dev/kvm：%s | 内核IP转发：%s\n", kvmText, ipfwdText)
		fmt.Fprintf(&b, "隔离统计：独立子系统(PID命名空间)=%d 个 | 含init/sshd进程=%d 个 | NAT转发规则=%d 条（映射SSH:22=%d 条）\n",
			s.ChildPIDNSCount, len(s.ChildPIDNSInitProcs), s.DNATCount, s.DNATSSHCount)
		fmt.Fprintf(&b, "网络统计：半开SYN_SENT=%d | 出向25端口=%d目标/%d连接 | 出向爆破端口=%d目标/%d连接 | TCP并发=%d | UDP并发=%d | 连接追踪=%d\n",
			s.SYNSentCount, s.OutSMTP25Targets, s.OutSMTP25Conns, s.OutBruteTargets, s.OutBruteConns,
			s.TCPInUse, s.UDPInUse, s.ConntrackCount)
		if len(s.ExtraUID0Users) > 0 {
			fmt.Fprintf(&b, "异常UID=0账号：%s\n", strings.Join(s.ExtraUID0Users, ", "))
		}
		if len(s.FakeKthreads) > 0 {
			fmt.Fprintf(&b, "伪装内核线程：%s\n", strings.Join(s.FakeKthreads, "; "))
		}
		if len(s.SuspiciousExes) > 0 {
			fmt.Fprintf(&b, "无文件/隐藏临时目录进程：%s\n", strings.Join(s.SuspiciousExes, "; "))
		}
		if len(s.PanelMarkers) > 0 {
			fmt.Fprintf(&b, "管理面板标记：%s\n", strings.Join(s.PanelMarkers, ", "))
		}
		if len(s.NATSampleLines) > 0 {
			b.WriteString("\n【NAT 端口转发解读与抽样】\n")
			decoded := DecodeUniqueNATRules(s.NATSampleLines, 8)
			if len(decoded) > 0 {
				for _, d := range decoded {
					fmt.Fprintf(&b, "  • %s\n", d)
				}
			}
			b.WriteString("  原始规则抽样：\n")
			for i, l := range s.NATSampleLines {
				if i >= 6 {
					break
				}
				fmt.Fprintf(&b, "    - %s\n", l)
			}
		}
		if len(s.TopProcs) > 0 {
			b.WriteString("\n【高占用/主要进程快照（Top 8）】\n")
			for i, pr := range s.TopProcs {
				if i >= 8 {
					break
				}
				fmt.Fprintf(&b, "  - PID=%s CPU=%.1f%% MEM=%.1f%% %s | %s\n", pr.PID, pr.CPU, pr.Mem, pr.Comm, pr.Args)
			}
		}
		if len(s.SuspectProcs) > 0 {
			b.WriteString("\n【命中特征的可疑进程】\n")
			for i, p := range s.SuspectProcs {
				if i >= 10 {
					break
				}
				fmt.Fprintf(&b, "  - %s\n", p)
			}
		}
	}
	if len(rep.Findings) > 0 {
		b.WriteString("\n【命中规则明细】\n")
		for _, f := range rep.Findings {
			tag := ""
			if f.Exempted {
				tag = " [已豁免]"
			}
			fmt.Fprintf(&b, "  - [%s/%s +%d分]%s %s | 证据：%s\n", severityLabelZH(f.Severity), f.RuleID, f.Score, tag, f.Title, f.Evidence)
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
