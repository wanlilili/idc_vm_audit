package main

import (
	"fmt"
	"strings"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

// NormalizeDeepScope restricts on-demand live forensics to 5 fixed read-only scopes.
func NormalizeDeepScope(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "procs", "virt", "net", "persist":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

// BuildDeepForensicsScript returns a pure read-only POSIX /bin/sh script (<7 KiB)
// with zero arbitrary user input interpolation. Never reads /etc/shadow, /proc/*/environ, or ~/.ssh.
func BuildDeepForensicsScript(scope string) string {
	sc := NormalizeDeepScope(scope)
	var b strings.Builder
	b.WriteString("LC_ALL=C\nSELF_PID=$$\n")

	if sc == "all" || sc == "procs" {
		b.WriteString(`echo "===DEEP:PROCS==="
echo "[高占用进程 TOP 35]"
ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args --sort=-pcpu 2>/dev/null | awk -v sp="$SELF_PID" 'NR==1||($1!=sp&&$2!=sp&&index($0,"===DEEP:")==0)' | head -n 36 | cut -c1-220
echo ""
echo "[进程树]"
(ps -eo pid,ppid,user,comm,args --forest 2>/dev/null || ps -ef 2>/dev/null) | awk -v sp="$SELF_PID" 'NR==1||($1!=sp&&$2!=sp&&index($0,"===DEEP:")==0)' | head -n 65 | cut -c1-200
echo ""
echo "[真实可执行文件路径 /proc/*/exe]"
for p in /proc/[0-9]*; do
pid=${p#/proc/}; [ "$pid" = "$SELF_PID" ] && continue
exe=$(readlink "$p/exe" 2>/dev/null) || continue
[ -n "$exe" ] || continue
comm=$(cat "$p/comm" 2>/dev/null)
echo "$pid $comm -> $exe"
done | head -n 35
`)
	}

	if sc == "all" || sc == "virt" {
		b.WriteString(`echo "===DEEP:VIRT==="
for cmd in "incus list -f compact" "lxc list -f compact" "lxc-ls -f" "virsh list --all" "qm list" "pct list" "docker ps -a" "podman ps -a"; do
bin=${cmd%% *}
if command -v "$bin" >/dev/null 2>&1; then
echo "[$cmd]"
sh -c "$cmd" 2>/dev/null | head -n 35
echo ""
fi
done
echo "[子命名空间客机直读（不可伪造）]"
rns=$(readlink /proc/1/ns/pid 2>/dev/null)
if [ -n "$rns" ]; then
seen=""
for p in /proc/[0-9]*; do
pid=${p#/proc/}; [ "$pid" = "$SELF_PID" ] && continue
ns=$(readlink "$p/ns/pid" 2>/dev/null) || continue
[ -n "$ns" ] && [ "$ns" != "$rns" ] || continue
case " $seen " in *" $ns "*) continue;; esac
seen="$seen $ns"
hn=$(cat "$p/root/etc/hostname" 2>/dev/null | tr -d '\r\n')
osn=$(grep '^PRETTY_NAME=' "$p/root/etc/os-release" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '"')
echo "容器命名空间 $ns | 主机名=${hn:-未知} | 系统=${osn:-未知}"
for q in /proc/[0-9]*; do
qp=${q#/proc/}; [ "$qp" = "$SELF_PID" ] && continue
qns=$(readlink "$q/ns/pid" 2>/dev/null) || continue
[ "$qns" = "$ns" ] || continue
qc=$(cat "$q/comm" 2>/dev/null)
qa=$(tr '\0\r\n' '   ' 2>/dev/null < "$q/cmdline" | cut -c1-120)
echo "  PID=$qp $qc $qa"
done | head -n 8
done | head -n 60
fi
echo ""
echo "[客机目录清单]"
for d in /var/lib/incus/containers /var/lib/lxc /var/snap/lxd/common/lxd/containers /var/lib/lxd/containers /var/lib/libvirt/images; do
if [ -d "$d" ]; then
echo "目录 $d:"
ls -lh "$d" 2>/dev/null | head -n 25
fi
done
`)
	}

	if sc == "all" || sc == "net" {
		b.WriteString(`echo "===DEEP:NET==="
echo "[网卡与IP]"
(command -v ip >/dev/null 2>&1 && (ip -br addr 2>/dev/null || ip addr 2>/dev/null)) || ifconfig 2>/dev/null | head -n 45
echo ""
echo "[监听端口与归属进程]"
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | head -n 55 | cut -c1-200
echo ""
echo "[活跃外连连接抽样]"
(ss -tn state established state syn-sent 2>/dev/null || netstat -tn 2>/dev/null) | head -n 35
echo ""
echo "[完整 NAT 转发规则]"
command -v iptables >/dev/null 2>&1 && { echo "--- iptables -t nat -S ---"; iptables -t nat -S 2>/dev/null | head -n 70; }
command -v nft >/dev/null 2>&1 && { echo "--- nft list ruleset (dnat/masq) ---"; nft list ruleset 2>/dev/null | grep -iE 'table|chain|dnat|masq|forward' | head -n 80; }
`)
	}

	if sc == "all" || sc == "persist" {
		b.WriteString(`echo "===DEEP:PERSIST==="
echo "[运行中系统服务]"
if command -v systemctl >/dev/null 2>&1; then
systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | head -n 45
elif command -v rc-status >/dev/null 2>&1; then
rc-status 2>/dev/null | head -n 40
fi
echo ""
echo "[定时任务 /etc/crontab 与 /etc/cron.d]"
grep -hvE '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null | head -n 35
echo ""
echo "[当前登录与最近 SSH 登录记录]"
w 2>/dev/null | head -n 15
echo "---"
last -n 15 -a 2>/dev/null | head -n 20
`)
	}

	b.WriteString("echo \"===DEEP:END===\"\n")
	return strings.ReplaceAll(b.String(), "\r\n", "\n")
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

// ParseDeepForensics parses structured ===DEEP:<KEY>=== output into a record.
func ParseDeepForensics(svc *sdk.Service, scope, actor, stdout string, now time.Time) *DeepForensicsRecord {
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
		bufs[cur] = append(bufs[cur], line)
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
	timeout := cfg.QGATimeoutSec
	if timeout < 12 {
		timeout = 12
	}
	if timeout > 20 {
		timeout = 20
	}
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
