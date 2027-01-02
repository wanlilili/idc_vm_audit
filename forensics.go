package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

var rePVEAPIURL = regexp.MustCompile(`(https?://)?(?:\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3}|[a-zA-Z0-9.-]+):8006`)

// scrubNodeAPIURL masks internal/dedicated-line PVE API endpoints in operator-facing diagnostics.
func scrubNodeAPIURL(raw string) string {
	return rePVEAPIURL.ReplaceAllStringFunc(raw, func(m string) string {
		if strings.HasPrefix(strings.ToLower(m), "http") {
			return "https://<节点PVE专线API>:8006"
		}
		return "<节点PVE专线API>:8006"
	})
}

// fixPVELatin1UTF8 reverses Proxmox VE 9.x Perl exec-status double-encoding
// where raw UTF-8 stdout bytes are emitted as Latin-1 runes (U+0080..U+00FF).
func fixPVELatin1UTF8(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	changed := false
	for i, line := range lines {
		hasHigh := false
		hasWide := false
		for _, r := range line {
			if r > 0xFF {
				hasWide = true
				break
			}
			if r >= 0x80 {
				hasHigh = true
			}
		}
		if !hasHigh || hasWide {
			continue
		}
		buf := make([]byte, 0, len(line))
		for _, r := range line {
			buf = append(buf, byte(r))
		}
		if utf8.Valid(buf) {
			lines[i] = string(buf)
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(lines, "\n")
}

// NormalizeDeepScope restricts on-demand live forensics to 5 fixed read-only scopes.
func NormalizeDeepScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "procs", "virt", "net", "persist":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

// BuildDeepForensicsScript returns a pure 7-bit ASCII, read-only, sub-second
// POSIX /bin/sh script (<7.5 KiB) so PVE 9.x Perl QMPClient never hits the
// wide-character syswrite timeout. All Chinese labels are rendered in Go.
func BuildDeepForensicsScript(scope string) string {
	sc := NormalizeDeepScope(scope)
	var b strings.Builder
	b.WriteString(`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/incus/bin
LC_ALL=C
HOME=/root
export LC_ALL PATH HOME
exec </dev/null
SELF_PID=$$
TMO=""
if command -v timeout >/dev/null 2>&1; then
  if timeout 1 true >/dev/null 2>&1; then TMO="timeout 2"
  elif timeout -t 1 true >/dev/null 2>&1; then TMO="timeout -t 2"
  fi
fi
`)

	if sc == "all" || sc == "procs" {
		b.WriteString(`echo "===DEEP:PROCS==="
echo "@@HDR:TOP_PROCS@@"
($TMO ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args --sort=-pcpu 2>/dev/null || $TMO ps -eo pid,ppid,user,comm,args 2>/dev/null) | awk -v sp="$SELF_PID" 'NR==1||($1!=sp&&$2!=sp&&index($0,"===DEEP:")==0)' | head -n 36 | cut -c1-220
echo ""
echo "@@HDR:PROC_TREE@@"
($TMO ps -eo pid,ppid,user,comm,args --forest 2>/dev/null || $TMO ps -ef 2>/dev/null) | awk -v sp="$SELF_PID" 'NR==1||($1!=sp&&$2!=sp&&index($0,"===DEEP:")==0)' | head -n 65 | cut -c1-200
echo ""
echo "@@HDR:PROC_EXE@@"
$TMO ls -l /proc/[0-9]*/exe 2>/dev/null | awk -v sp="$SELF_PID" '
{
  idx=index($0," -> "); if(idx==0) next
  left=substr($0,1,idx-1); tgt=substr($0,idx+4)
  m=split(left,b,"/"); pid=b[m-1]
  if(pid==""||pid==sp||tgt=="") next
  if(tgt~/\(deleted\)|^\/(tmp|var\/tmp|dev\/shm|run|root|home|opt)\//){if(pc<25)pri[++pc]=pid " -> " tgt}
  else if(nc<15){norm[++nc]=pid " -> " tgt}
}
END{for(i=1;i<=pc;i++)print "[KEY] " pri[i];for(i=1;i<=nc;i++)print norm[i]}'
`)
	}

	if sc == "all" || sc == "virt" {
		b.WriteString(`echo "===DEEP:VIRT==="
if ( [ -S /var/lib/incus/unix.socket ] || [ -S /run/incus/unix.socket ] ) && command -v incus >/dev/null 2>&1; then
  echo "[incus list -f compact]"
  $TMO incus list -f compact 2>/dev/null | head -n 35
  echo ""
fi
lxd_bin=$(command -v lxc 2>/dev/null || ( [ -x /snap/bin/lxc ] && echo /snap/bin/lxc ) || true)
if [ -n "$lxd_bin" ] && ( [ -S /var/snap/lxd/common/lxd/unix.socket ] || [ -S /var/lib/lxd/unix.socket ] ) && ( [ -d /var/snap/lxd/common/lxd/containers ] || [ -d /var/lib/lxd/containers ] ); then
  echo "[lxc list -f compact]"
  $TMO "$lxd_bin" list -f compact 2>/dev/null | head -n 35
  echo ""
fi
if [ -d /var/lib/lxc ] && command -v lxc-ls >/dev/null 2>&1; then
  echo "[lxc-ls -f]"
  $TMO lxc-ls -f 2>/dev/null | head -n 35
  echo ""
fi
if ( [ -S /run/libvirt/libvirt-sock-ro ] || [ -S /var/run/libvirt/libvirt-sock-ro ] || [ -S /run/libvirt/libvirt-sock ] ) && command -v virsh >/dev/null 2>&1; then
  echo "[virsh -r list --all]"
  $TMO virsh -r list --all 2>/dev/null | head -n 35
  echo ""
fi
if [ -d /etc/pve ]; then
  command -v qm >/dev/null 2>&1 && { echo "[qm list]"; $TMO qm list 2>/dev/null | head -n 35; }
  command -v pct >/dev/null 2>&1 && { echo "[pct list]"; $TMO pct list 2>/dev/null | head -n 35; }
fi
if ( [ -S /run/docker.sock ] || [ -S /var/run/docker.sock ] ) && command -v docker >/dev/null 2>&1; then
  echo "[docker ps -a]"
  $TMO docker ps -a 2>/dev/null | head -n 35
  echo ""
fi
if [ -d /var/lib/containers/storage/overlay-containers ] && command -v podman >/dev/null 2>&1; then
  echo "[podman ps -a]"
  $TMO podman ps -a 2>/dev/null | head -n 35
  echo ""
fi
echo "@@HDR:NS_GUESTS@@"
rns=$(readlink /proc/1/ns/pid 2>/dev/null || ls -l /proc/1/ns/pid 2>/dev/null | sed 's/.* -> //')
if [ -n "$rns" ]; then
  { $TMO ls -l /proc/[0-9]*/ns/pid 2>/dev/null; echo "---PS---"; ($TMO ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args 2>/dev/null || $TMO ps -ef 2>/dev/null); } | awk -v rns="$rns" -v sp="$SELF_PID" '
  $0=="---PS---"{inps=1;next}
  !inps{
    idx=index($0," -> "); if(idx==0) next
    left=substr($0,1,idx-1); ns=substr($0,idx+4)
    if(ns==""||ns==rns) next
    m=split(left,b,"/"); pid=b[m-2]
    if(pid~/^[0-9]+$/&&pid!=sp){p2n[pid]=ns;if(!(ns in seen)){seen[ns]=1;ord[++nsc]=ns};cnt[ns]++}
    next
  }
  inps==1{inps=2;if($1=="UID"&&$2=="PID")pc=2;else pc=1;next}
  {
    pid=$pc
    if(pid in p2n){ns=p2n[pid];if(scnt[ns]<10){scnt[ns]++;sl[ns,scnt[ns]]=substr($0,1,150)}}
  }
  END{
    if(nsc==0){print "@@NS_NONE@@";exit}
    lim=(nsc>20?20:nsc)
    print "@@NS_SUMMARY@@|" nsc "|" lim
    for(i=1;i<=lim;i++){
      ns=ord[i]
      print "@@NS_BOX@@|" i "|" ns "|" cnt[ns]
      for(j=1;j<=scnt[ns];j++) print "  " sl[ns,j]
    }
  }'
fi
echo ""
echo "@@HDR:GUEST_DIRS@@"
for d in /var/lib/incus/containers /var/lib/lxc /var/snap/lxd/common/lxd/containers /var/lib/lxd/containers /var/lib/libvirt/images; do
  if [ -d "$d" ]; then
    echo "@@DIR@@|$d"
    $TMO ls -lh "$d" 2>/dev/null | head -n 25
  fi
done
`)
	}

	if sc == "all" || sc == "net" {
		b.WriteString(`echo "===DEEP:NET==="
echo "@@HDR:NET_IF@@"
(command -v ip >/dev/null 2>&1 && ($TMO ip -br addr 2>/dev/null || $TMO ip addr 2>/dev/null)) || $TMO ifconfig 2>/dev/null | head -n 45
echo ""
echo "@@HDR:NET_LISTEN@@"
($TMO ss -tulnp 2>/dev/null || $TMO netstat -tulnp 2>/dev/null) | head -n 55 | cut -c1-200
echo ""
echo "@@HDR:NET_CONN@@"
($TMO ss -tn state established state syn-sent 2>/dev/null || $TMO netstat -tn 2>/dev/null) | head -n 35
echo ""
echo "@@HDR:NET_NAT@@"
command -v iptables >/dev/null 2>&1 && { echo "--- iptables -t nat -S ---"; ($TMO iptables -w 1 -t nat -S 2>/dev/null || $TMO iptables -t nat -S 2>/dev/null) | head -n 70; }
command -v nft >/dev/null 2>&1 && { echo "--- nft list ruleset (dnat/masq) ---"; ($TMO nft -nn list ruleset 2>/dev/null || $TMO nft list ruleset 2>/dev/null) | grep -iE 'table|chain|dnat|masq|forward' | head -n 80; }
echo "--- incus/lxd forkproxy ---"
($TMO ps -eo args 2>/dev/null || $TMO ps -ef 2>/dev/null) | grep '[f]orkproxy' | head -n 45
`)
	}

	if sc == "all" || sc == "persist" {
		b.WriteString(`echo "===DEEP:PERSIST==="
echo "@@HDR:SERVICES@@"
if command -v systemctl >/dev/null 2>&1; then
  $TMO systemctl list-units --type=service --state=running --no-pager --no-legend --plain 2>/dev/null | head -n 45
elif command -v rc-status >/dev/null 2>&1; then
  $TMO rc-status 2>/dev/null | head -n 40
fi
echo ""
echo "@@HDR:CRON@@"
grep -hvE '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null | head -n 35
echo ""
echo "@@HDR:LOGINS@@"
($TMO w -i 2>/dev/null || $TMO w 2>/dev/null) | head -n 15
echo "---"
($TMO last -n 15 -i 2>/dev/null || $TMO last -n 15 2>/dev/null) | head -n 20
`)
	}

	b.WriteString("echo \"===DEEP:END===\"\n")
	return strings.ReplaceAll(b.String(), "\r\n", "\n")
}

func deepForensicsTimeoutSec(cfg Settings) int {
	timeout := cfg.QGATimeoutSec
	if timeout <= 6 {
		return 6
	}
	if timeout > 8 {
		return 8
	}
	return timeout
}

// DiagnoseDeepForensicsError translates PVE/QGA errors into precise Chinese
// root-cause diagnoses, explicitly distinguishing mother-node reverse-agent
// health from guest-internal qemu-ga failures.
func DiagnoseDeepForensicsError(svc *sdk.Service, prev *AuditReport, scope string, err error, now time.Time) *DeepForensicsDiagnosis {
	raw := ""
	if err != nil {
		raw = strings.TrimSpace(err.Error())
	}
	low := strings.ToLower(raw)
	sc := NormalizeDeepScope(scope)
	vmLabel := "目标虚拟机"
	vmid := int32(0)
	if svc != nil {
		vmLabel = firstNonEmpty(svc.Hostname, svc.ID, vmLabel)
		vmid = svc.VMID
	}
	scrubbed := scrubNodeAPIURL(raw)
	diag := &DeepForensicsDiagnosis{
		Scope:      sc,
		RawError:   clipRunes(scrubbed, 280),
		OccurredAt: now.UTC().Format("2006-01-02T15:04:05Z"),
	}

	switch {
	case strings.Contains(low, "关机") || strings.Contains(low, "stopped") ||
		(strings.Contains(low, "not running") && !strings.Contains(low, "agent") && !strings.Contains(low, "qga") && !strings.Contains(low, "guest")):
		diag.Kind = "guest_stopped"
		diag.MotherNodeReachable = true
		diag.ShortNotice = fmt.Sprintf("%s 当前处于关机状态，无法执行实时深入取证（已保留历史证据）。", vmLabel)
		diag.Title = "无法执行实时深入取证：虚拟机当前未开机"
		diag.Detail = "实时取证需要客机处于运行态且内部 qemu-guest-agent 在线；下方历史巡检报告不受影响。"

	case strings.Contains(low, "windows"):
		diag.Kind = "guest_windows"
		diag.MotherNodeReachable = true
		diag.ShortNotice = fmt.Sprintf("%s 为 Windows 实例，暂不支持 Linux 实时深入取证脚本。", vmLabel)
		diag.Title = "暂不支持 Windows 客机深入取证"
		diag.Detail = "当前实时深入取证脚本基于 POSIX /bin/sh 编写，仅适用于 Linux 客机；可继续依赖 PVE RRD 流量/CPU 指标审计。"

	case strings.Contains(low, "permission check failed") || strings.Contains(low, "permission denied") || strings.Contains(low, " 403 "):
		diag.Kind = "pve_permission"
		diag.MotherNodeReachable = true
		diag.ShortNotice = "母鸡 API 在线，但当前 PVE Token 缺少 QGA 执行权限（VM.GuestAgent.Unrestricted）。"
		diag.Title = "PVE API Token 权限不足（母鸡反向 Agent 在线）"
		diag.Detail = "✅ 母鸡反向 Agent / PVE API 通信正常，但 Proxmox 拒绝了 guest-exec 调用。\n请检查母鸡对应 API Token 是否已授予 VM.GuestAgent.Unrestricted（以及 VM.Monitor/VM.Audit）。"

	case strings.Contains(low, "has been disabled") || strings.Contains(low, "exec disabled") ||
		(strings.Contains(low, "guest-exec") && strings.Contains(low, "disabled")):
		diag.Kind = "guest_qga_exec_disabled"
		diag.MotherNodeReachable = true
		diag.SuspectedEvasion = true
		diag.ShortNotice = fmt.Sprintf("母鸡在线，但 %s 客机内 qemu-ga 已显式禁用 guest-exec（疑似规避审计）。", vmLabel)
		diag.Title = "客机内部 qemu-ga 已禁用 guest-exec（疑似规避审计）"
		diag.Detail = "✅ 母鸡反向 Agent / PVE API 通信正常；但客机内部 qemu-guest-agent 通过 --block-rpcs=guest-exec 屏蔽了只读取证命令。\n这本身属于高风险对抗信号，建议结合下方已固化的巡检证据及母鸡监控直接核查处置。"

	case (strings.Contains(low, "guest-exec") && strings.Contains(low, "timeout")) ||
		(strings.Contains(low, "qmp command 'guest-") && strings.Contains(low, "timeout")) ||
		(strings.Contains(low, "qga command") && strings.Contains(low, "timeout")) ||
		(strings.Contains(low, "/agent/exec") && (strings.Contains(low, "context deadline exceeded") || strings.Contains(low, "timeout")) &&
			!strings.Contains(low, "dial tcp") && !strings.Contains(low, "connection refused") && !strings.Contains(low, "no route") && !strings.Contains(low, "tls:")) ||
		strings.Contains(low, "未返回取证输出") || strings.Contains(low, "客机探针执行异常"):
		diag.Kind = "guest_qga_timeout"
		diag.MotherNodeReachable = true
		diag.ShortNotice = fmt.Sprintf("母鸡反向 Agent 在线，但客机 %s 内部 qemu-ga 响应超时（已保留上次巡检证据）。", vmLabel)
		diag.Title = "母鸡反向 Agent 正常，客机内部 qemu-ga 响应超时"
		diag.Detail = fmt.Sprintf(
			"✅ 母鸡反向 Agent / PVE API 通信正常（proxmox: 500 ... 由母鸡 PVE 返回，并非母鸡掉线）；阻塞点在母鸡 QEMU 与客机 VM %d 内部 qemu-ga 串口之间。\n"+
				"常见原因：单核客机负载打满、容器密集运行导致 virtio-serial 队列拥堵，或上一条 QGA 指令尚未释放。\n"+
				"建议：等待 5–10 秒后先点单个轻量模块（如「📦 查小鸡/容器」或「📋 查进程树」）；若持续超时，可在母鸡终端执行 `qm guest cmd %d ping` 复核。下方已保留上次成功抓取的巡检证据。",
			vmid, vmid,
		)

	case strings.Contains(low, "qemu guest agent is not running") ||
		strings.Contains(low, "guest agent not available") ||
		strings.Contains(low, "no qmp socket") ||
		strings.Contains(low, "no qemu guest agent") ||
		(strings.Contains(low, "agent") && strings.Contains(low, "not running")):
		diag.Kind = "guest_qga_not_running"
		diag.MotherNodeReachable = true
		base := fmt.Sprintf(
			"✅ 母鸡反向 Agent / PVE API 通信正常（proxmox: 500 ... 由母鸡 PVE 返回）；这里的 guest agent 指的是客机 %s（VM %d）操作系统内部的 qemu-ga，不是母鸡反向 idc-agent。\n"+
				"母鸡当前探测不到客机内的 qemu-ga 串口响应：可能是客户在虚拟机内执行了 systemctl stop qemu-guest-agent，或客机单核负载过高导致 qemu-ga 暂未响应 QMP。",
			vmLabel, vmid,
		)
		if prev != nil && prev.QGAStatus == "ok" && prev.RiskScore >= 60 {
			diag.SuspectedEvasion = true
			diag.ShortNotice = fmt.Sprintf("母鸡在线，但高危实例 %s 客机内 qemu-ga 已停止/失联（此前为在线，高度疑似规避审计）。", vmLabel)
			diag.Title = "母鸡在线，但高危客机内部 qemu-ga 已停止/失联（疑似规避审计）"
			diag.Detail = base + fmt.Sprintf(
				"\n⚠️ 重点异常：该实例上次巡检时 QGA 状态为「在线」且已命中高风险（%d 分 · %s）。高危机器事后停掉 qemu-ga 本身属于强规避佐证；下方已固化的巡检铁证仍然有效，可直接用于工单核查或断电止损。",
				prev.RiskScore, severityLabelZH(prev.Severity),
			)
		} else {
			diag.ShortNotice = fmt.Sprintf("母鸡反向 Agent 在线，但客机 %s 内部 qemu-ga 当前未运行/未响应。", vmLabel)
			diag.Title = "母鸡反向 Agent 正常，客机内部 qemu-ga 未运行/未响应"
			diag.Detail = base + fmt.Sprintf("\n可在母鸡终端执行 `qm guest cmd %d ping` 验证客机内 QGA 状态；下方已保留上次巡检结果。", vmid)
		}

	default:
		diag.Kind = "node_unreachable"
		diag.MotherNodeReachable = false
		diag.ShortNotice = fmt.Sprintf("未能连接到节点或执行前置校验失败（%s）。", clipRunes(scrubbed, 120))
		diag.Title = "节点或 API 前置调用异常"
		diag.Detail = "本次错误未携带母鸡 PVE 返回的 QGA 状态码，可能是节点链路抖动、熔断器打开或服务状态变更。请稍后重试或检查节点在线状态。"
	}
	return diag
}

func deepSectionTitle(key string) string {
	switch key {
	case "PROCS":
		return "📋 实时进程、进程树与真实路径 (/proc/*/exe)"
	case "VIRT":
		return "📦 小鸡/容器/虚拟机实锤清单（含子命名空间内核直读）"
	case "NET":
		return "🌐 网卡 IP、监听端口、外连与 NAT 转发全表"
	case "PERSIST":
		return "🔐 运行中服务、定时任务与 SSH 登录记录"
	default:
		return key
	}
}

func translateDeepForensicsLine(line string) string {
	switch line {
	case "@@HDR:TOP_PROCS@@":
		return "[高占用进程 TOP 35]"
	case "@@HDR:PROC_TREE@@":
		return "[进程树]"
	case "@@HDR:PROC_EXE@@":
		return "[真实可执行文件路径 /proc/*/exe]"
	case "@@HDR:NS_GUESTS@@":
		return "[子命名空间客机直读（不可伪造）]"
	case "@@NS_NONE@@":
		return "（未发现独立子 PID 命名空间）"
	case "@@HDR:GUEST_DIRS@@":
		return "[客机目录清单]"
	case "@@HDR:NET_IF@@":
		return "[网卡与IP]"
	case "@@HDR:NET_LISTEN@@":
		return "[监听端口与归属进程]"
	case "@@HDR:NET_CONN@@":
		return "[活跃外连连接抽样]"
	case "@@HDR:NET_NAT@@":
		return "[完整 NAT 转发规则（含 iptables / nftables / Incus forkproxy）]"
	case "@@HDR:SERVICES@@":
		return "[运行中系统服务]"
	case "@@HDR:CRON@@":
		return "[定时任务 /etc/crontab 与 /etc/cron.d]"
	case "@@HDR:LOGINS@@":
		return "[当前登录与最近 SSH 登录记录]"
	}
	if strings.HasPrefix(line, "[KEY] ") {
		return "[重点] " + strings.TrimPrefix(line, "[KEY] ")
	}
	if strings.HasPrefix(line, "@@NS_SUMMARY@@|") {
		parts := strings.SplitN(strings.TrimPrefix(line, "@@NS_SUMMARY@@|"), "|", 2)
		if len(parts) == 2 {
			return fmt.Sprintf("共发现 %s 个独立子 PID 命名空间（显示前 %s 个）：", parts[0], parts[1])
		}
	}
	if strings.HasPrefix(line, "@@NS_BOX@@|") {
		parts := strings.SplitN(strings.TrimPrefix(line, "@@NS_BOX@@|"), "|", 3)
		if len(parts) == 3 {
			return fmt.Sprintf("小鸡/容器 #%s | 命名空间=%s | 进程数=%s", parts[0], parts[1], parts[2])
		}
	}
	if strings.HasPrefix(line, "@@DIR@@|") {
		return "目录 " + strings.TrimPrefix(line, "@@DIR@@|") + ":"
	}
	return line
}

// ParseDeepForensics parses structured ===DEEP:<KEY>=== output into a record.
func ParseDeepForensics(svc *sdk.Service, scope, actor, stdout string, now time.Time) *DeepForensicsRecord {
	stdout = fixPVELatin1UTF8(stdout)
	rec := &DeepForensicsRecord{
		ServiceID:  svc.ID,
		Hostname:   svc.Hostname,
		VMID:       svc.VMID,
		NodeName:   svc.Node.Name,
		Scope:      NormalizeDeepScope(scope),
		CapturedAt: now.UTC().Format("2006-01-02T15:04:05Z"),
		CapturedBy: actor,
	}
	if len(svc.IPv4) > 0 {
		rec.IPv4 = svc.IPv4[0]
	}

	var order []string
	bufs := map[string][]string{}
	cur := ""
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.HasPrefix(line, "===DEEP:") && strings.HasSuffix(line, "===") {
			key := strings.TrimSuffix(strings.TrimPrefix(line, "===DEEP:"), "===")
			if key == "END" {
				cur = ""
				continue
			}
			cur = key
			if _, ok := bufs[cur]; !ok {
				bufs[cur] = nil
				order = append(order, cur)
			}
			continue
		}
		if cur == "" {
			continue
		}
		if strings.Contains(line, "===DEEP:") {
			continue
		}
		bufs[cur] = append(bufs[cur], translateDeepForensicsLine(line))
	}

	for _, key := range order {
		content := strings.TrimSpace(strings.Join(bufs[key], "\n"))
		if content == "" {
			content = "（无输出或该系统未安装对应工具）"
		}
		rec.Sections = append(rec.Sections, DeepForensicsSection{
			Key:     key,
			Title:   deepSectionTitle(key),
			Content: clipRunes(content, 12000),
		})
		if key == "NET" {
			rec.NATDecoded = DecodeUniqueNATRules(bufs[key], 30)
		}
	}
	return rec
}

// RunDeepForensics executes a read-only live QGA forensic snapshot on demand.
func RunDeepForensics(svc *sdk.Service, osMap map[string]string, cfg Settings, scope, actor string) (*DeepForensicsRecord, error) {
	if svc == nil || svc.ID == "" {
		return nil, fmt.Errorf("未找到目标虚拟机")
	}
	if svc.PowerState != "" && !strings.EqualFold(svc.PowerState, "running") {
		return nil, fmt.Errorf("该实例当前处于关机状态，无法执行实时客机深入取证")
	}
	osFamily := resolveOSFamily(svc, osMap)
	if isWindowsService(svc, osFamily) {
		return nil, fmt.Errorf("该实例为 Windows 系统，暂不支持 Linux QGA 深入取证脚本")
	}
	sc := NormalizeDeepScope(scope)
	timeout := deepForensicsTimeoutSec(cfg)
	res, err := host.GuestExec(svc.ID, BuildDeepForensicsScript(sc), timeout)
	if err != nil {
		return nil, fmt.Errorf("QGA 实时取证失败：%s", err.Error())
	}
	if res.Exited && res.ExitCode != 0 && strings.TrimSpace(res.Stdout) == "" {
		return nil, fmt.Errorf("客机探针执行异常（exit %d）：%s", res.ExitCode, clipRunes(strings.TrimSpace(res.Stderr), 180))
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, fmt.Errorf("客机未返回取证输出，请确认 qemu-guest-agent 正常")
	}
	rec := ParseDeepForensics(svc, sc, actor, res.Stdout, host.Now())
	if err := SaveDeepForensics(rec); err != nil {
		return rec, err
	}
	_ = AppendIncident(IncidentRecord{
		Kind:      "forensics",
		Severity:  SevInfo,
		ServiceID: svc.ID,
		Hostname:  svc.Hostname,
		Actor:     actor,
		Title:     "执行实时深入取证：" + deepScopeLabelZH(sc),
		Detail:    fmt.Sprintf("采集模块=%d，去重NAT规则=%d", len(rec.Sections), len(rec.NATDecoded)),
	})
	_ = host.AuditWrite("vm_audit.deep_forensics", "service", svc.ID,
		fmt.Sprintf("scope=%s sections=%d nat_decoded=%d", sc, len(rec.Sections), len(rec.NATDecoded)), "ok")
	return rec, nil
}

func deepScopeLabelZH(scope string) string {
	switch NormalizeDeepScope(scope) {
	case "virt":
		return "小鸡/容器/虚拟机清单"
	case "procs":
		return "完整进程与进程树"
	case "net":
		return "监听端口与 NAT 全表"
	case "persist":
		return "服务·定时任务·登录记录"
	default:
		return "全套深入取证"
	}
}
