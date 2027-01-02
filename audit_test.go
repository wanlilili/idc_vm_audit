package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

// fakeHost provides an in-memory HostBridge for deterministic tests.
type fakeHost struct {
	mu          sync.Mutex
	now         time.Time
	kv          map[string]string
	kvTTL       map[string]int
	services    map[string]*sdk.Service
	templates   []sdk.Template
	guestOut    map[string]GuestExecReply
	guestErr    map[string]error
	metrics     map[string]*sdk.MetricsResult
	jobs        map[string]*sdk.Job
	jobIdem     map[string]string
	schedules   map[string]*sdk.Schedule
	alerts      []string
	audits      []string
	powerCalls  []string
	jobSeq      int
	failAlerts  bool
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		now:       time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
		kv:        map[string]string{},
		kvTTL:     map[string]int{},
		services:  map[string]*sdk.Service{},
		guestOut:  map[string]GuestExecReply{},
		guestErr:  map[string]error{},
		metrics:   map[string]*sdk.MetricsResult{},
		jobs:      map[string]*sdk.Job{},
		jobIdem:   map[string]string{},
		schedules: map[string]*sdk.Schedule{},
	}
}

func (f *fakeHost) KVGet(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.kv[key]
	return v, ok, nil
}
func (f *fakeHost) KVSetTTL(key, value string, ttlSec int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv[key] = value
	f.kvTTL[key] = ttlSec
	return nil
}
func (f *fakeHost) KVDelete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.kv, key)
	delete(f.kvTTL, key)
	return nil
}
func (f *fakeHost) KVListPage(prefix, cursor string, limit int) ([]string, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for k := range f.kv {
		if strings.HasPrefix(k, prefix) && (cursor == "" || k > cursor) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if limit <= 0 {
		limit = 200
	}
	if len(keys) > limit {
		return keys[:limit], keys[limit-1], true, nil
	}
	return keys, "", false, nil
}
func (f *fakeHost) KVBatchGet(keys []string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for _, k := range keys {
		if v, ok := f.kv[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}
func (f *fakeHost) LockAcquire(string, int) (bool, string, int64, error) { return true, "tok", 1, nil }
func (f *fakeHost) LockRelease(string, string) (bool, error)             { return true, nil }
func (f *fakeHost) GetService(id string) (*sdk.Service, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.services[id]
	if !ok {
		return nil, errors.New("no such service")
	}
	cp := *s
	return &cp, nil
}
func (f *fakeHost) ListServices(status, query string, limit, offset int) ([]sdk.Service, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sdk.Service
	for _, s := range f.services {
		if status != "" && s.Status != status {
			continue
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	total := len(out)
	if offset >= len(out) {
		return nil, total, nil
	}
	end := offset + limit
	if limit <= 0 || end > len(out) {
		end = len(out)
	}
	return out[offset:end], total, nil
}
func (f *fakeHost) ListNodes() ([]sdk.Node, error)         { return []sdk.Node{{ID: "node-1", Name: "pve-hk-1"}}, nil }
func (f *fakeHost) ListTemplates() ([]sdk.Template, error) { return f.templates, nil }
func (f *fakeHost) GuestExec(serviceID, _ string, _ int) (GuestExecReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.guestErr[serviceID]; ok {
		return GuestExecReply{}, err
	}
	if r, ok := f.guestOut[serviceID]; ok {
		return r, nil
	}
	return GuestExecReply{Stdout: cleanLinuxProbeOutput(), Exited: true, ExitCode: 0}, nil
}
func (f *fakeHost) ServiceMetrics(serviceID string) (*sdk.MetricsResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.metrics[serviceID]; ok {
		return m, nil
	}
	return &sdk.MetricsResult{
		CPUPercent:  []sdk.ChartPoint{{Ts: 1, Value: 10}, {Ts: 2, Value: 12}, {Ts: 3, Value: 11}, {Ts: 4, Value: 10}},
		NetOutBytes: []sdk.ChartPoint{{Ts: 1, Value: 1e5}, {Ts: 2, Value: 1e5}, {Ts: 3, Value: 1e5}, {Ts: 4, Value: 1e5}},
		DiskIOBytes: []sdk.ChartPoint{{Ts: 1, Value: 1e6}, {Ts: 2, Value: 1e6}, {Ts: 3, Value: 1e6}, {Ts: 4, Value: 1e6}},
	}, nil
}
func (f *fakeHost) ServicePower(serviceID, command string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.powerCalls = append(f.powerCalls, serviceID+":"+command)
	return nil
}
func (f *fakeHost) JobEnqueue(kind string, payload map[string]any, serviceID, idempotencyKey string, _, _, _ int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if idempotencyKey != "" {
		if existing, ok := f.jobIdem[idempotencyKey]; ok {
			return existing, nil
		}
	}
	f.jobSeq++
	id := fmt.Sprintf("job-%d", f.jobSeq)
	f.jobs[id] = &sdk.Job{ID: id, Kind: kind, Status: "queued", ServiceID: serviceID}
	if idempotencyKey != "" {
		f.jobIdem[idempotencyKey] = id
	}
	_ = payload
	return id, nil
}
func (f *fakeHost) JobGet(id string) (*sdk.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	if !ok {
		return nil, errors.New("no such job")
	}
	cp := *j
	return &cp, nil
}
func (f *fakeHost) JobList(string, int, int) ([]sdk.Job, int, error) { return nil, 0, nil }
func (f *fakeHost) JobProgress(percent int, stage, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, j := range f.jobs {
		if j.Status == "running" {
			j.Progress = percent
			j.Stage = stage
		}
	}
	return nil
}
func (f *fakeHost) JobCancel(string) (bool, error) { return true, nil }
func (f *fakeHost) ScheduleUpsert(key, cron, timezone, serviceID string, payload map[string]any, enabled bool) (*sdk.Schedule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sc := &sdk.Schedule{ID: "sc-" + key, ScheduleKey: key, Cron: cron, Timezone: timezone, ServiceID: serviceID, Payload: payload, Enabled: enabled, NextRunAt: "2027-01-01T16:00:00Z"}
	f.schedules[key] = sc
	return sc, nil
}
func (f *fakeHost) ScheduleDelete(key string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.schedules[key]
	delete(f.schedules, key)
	return ok, nil
}
func (f *fakeHost) ScheduleList(int, int) ([]sdk.Schedule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sdk.Schedule
	for _, sc := range f.schedules {
		out = append(out, *sc)
	}
	return out, nil
}
func (f *fakeHost) NotifyStaffAlert(channel, title, body, _ string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAlerts {
		return nil, errors.New("bot offline")
	}
	f.alerts = append(f.alerts, channel+"|"+title+"|"+body)
	return map[string]any{"delivered": true}, nil
}
func (f *fakeHost) NotifyStaffAlertStatus() (map[string]any, error) {
	return map[string]any{"ops_ready": true, "admin_ready": true}, nil
}
func (f *fakeHost) AuditWrite(action, targetType, targetID, detail, result string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, fmt.Sprintf("%s:%s:%s:%s:%s", action, targetType, targetID, result, detail))
	return nil
}
func (f *fakeHost) Log(string, string) {}
func (f *fakeHost) Now() time.Time     { return f.now }

func withFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	prev := host
	fh := newFakeHost()
	host = fh
	t.Cleanup(func() { host = prev })
	return fh
}

func cleanLinuxProbeOutput() string {
	return `===SEC:META===
Linux 6.1.0-20-amd64 x86_64
86400.00 172000.00
0.15 0.12 0.10 1/120 1234
NPROC=2
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
DEV_VBOX=0
DEV_TUN=1
CPU_VIRT=0
DETECT_VIRT=kvm
===SEC:MODS===
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
1 0.1 0.3 systemd /sbin/init
501 1.2 2.4 nginx nginx: master process
---SUSPECT---
===SEC:NETDEV===
lo
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 12 orphan 0 tw 2 alloc 15 mem 1
UDP: inuse 3 mem 0
CONNTRACK=18
SYNSENT=0
===SEC:END===`
}

func sampleService(id, hostname string) *sdk.Service {
	return &sdk.Service{
		ID:            id,
		UserID:        "user-1",
		UserEmail:     "customer@example.com",
		Hostname:      hostname,
		Status:        "active",
		PlanID:        "plan-std",
		PlanName:      "标准 KVM 2C4G",
		IPv4:          []string{"198.51.100.10"},
		Node:          sdk.Node{ID: "node-1", Name: "pve-hk-1"},
		VMID:          101,
		VirtType:      "kvm",
		CPUCores:      2,
		MemoryMB:      4096,
		DiskGB:        40,
		BandwidthMbps: 100,
		PowerState:    "running",
		TemplateSlug:  "debian-12",
	}
}

func TestAdminOnlyGuard(t *testing.T) {
	withFakeHost(t)
	cases := []struct {
		name string
		req  *sdk.Request
	}{
		{"customer_admin_page", &sdk.Request{Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "customer"}}},
		{"customer_api", &sdk.Request{Kind: sdk.KindAPI, Endpoint: "overview", Actor: sdk.Actor{Type: "customer"}}},
		{"client_panel", &sdk.Request{Kind: sdk.KindClientPanel, Actor: sdk.Actor{Type: "staff"}}},
		{"client_page", &sdk.Request{Kind: sdk.KindClientPage, Actor: sdk.Actor{Type: "staff"}}},
		{"checkout_hook", &sdk.Request{Kind: sdk.KindCheckoutHook, Actor: sdk.Actor{Type: "system"}}},
		{"webhook", &sdk.Request{Kind: sdk.KindWebhook, Actor: sdk.Actor{Type: "system"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handle(tc.req)
			if !resp.Hidden || resp.Error == "" {
				t.Fatalf("expected hidden refusal for %s, got %+v", tc.name, resp)
			}
		})
	}
}

func TestNestedVirtAndNATResellingDetection(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// Case 1: active nested KVM hypervisor
	kvmOut := `===SEC:META===
Linux 6.1.0 x86_64
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=1
CPU_VIRT=4
===SEC:MODS===
kvm_intel 368640 1 - Live 0x0
kvm 1126400 1 kvm_intel, Live 0x0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
900 40.0 30.0 qemu-system-x86_64 /usr/bin/qemu-system-x86_64 -enable-kvm -m 2048
---SUSPECT---
900 /usr/bin/qemu-system-x86_64 -enable-kvm -m 2048
===SEC:NETDEV===
eth0
tap0
===SEC:NAT===
IPFWD=1
===SEC:SOCK===
TCP: inuse 10 orphan 0 tw 0
SYNSENT=0
===SEC:END===`
	snap, err := ParseGuestProbe(kvmOut)
	if err != nil {
		t.Fatalf("parse kvm probe: %v", err)
	}
	rep := AnalyzeService(sampleService("s1", "vm-nested"), "debian", snap, nil, nil, nil, cfg, now)
	if rep.Severity != SevCritical || !containsString(rep.Categories, CatNestedVirt) || !hasRule(rep.Findings, "NESTED_KVM_ACTIVE") {
		t.Fatalf("expected critical NESTED_KVM_ACTIVE, got score=%d sev=%s findings=%+v", rep.RiskScore, rep.Severity, rep.Findings)
	}

	// Case 2: Virtualizor/OneClickVirt panel + LXC guest dirs
	panelOut := `===SEC:META===
Linux 6.1.0 x86_64
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
PANEL=/usr/local/virtualizor
ROOTFS=/var/lib/lxc:5
===SEC:NS_GUESTS===
CHILD_NS_COUNT=5
NSINIT=2001|pid:[4026532200]|init
NSINIT=2010|pid:[4026532200]|sshd
NSINIT=3001|pid:[4026532300]|systemd
NSINIT=3010|pid:[4026532300]|sshd
===SEC:PROCS===
---SUSPECT---
===SEC:NETDEV===
veth1
veth2
lxcbr0
===SEC:NAT===
IPFWD=1
-A PREROUTING -p tcp --dport 2201 -j DNAT --to-destination 10.0.3.10:22
-A PREROUTING -p tcp --dport 2202 -j DNAT --to-destination 10.0.3.11:22
-A PREROUTING -p tcp --dport 2203 -j DNAT --to-destination 10.0.3.12:22
===SEC:SOCK===
PANELPORT=0FD5
===SEC:END===`
	psnap, err := ParseGuestProbe(panelOut)
	if err != nil {
		t.Fatalf("parse panel probe: %v", err)
	}
	prep := AnalyzeService(sampleService("s2", "vm-resell"), "ubuntu", psnap, nil, nil, nil, cfg, now)
	if prep.Severity != SevCritical || !hasRule(prep.Findings, "RESELL_PANEL_DETECTED") || !hasRule(prep.Findings, "CONTAINER_NAT_RESELLING") {
		t.Fatalf("expected RESELL_PANEL_DETECTED + CONTAINER_NAT_RESELLING, got %+v", prep.Findings)
	}
}

func TestNormalDockerNoFalsePositive(t *testing.T) {
	cfg := parseSettings(nil)
	out := `===SEC:META===
Linux 6.1.0 x86_64
10000.0 20000.0
0.20 0.25 0.22 1/200 500
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:MODS===
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=4
CLIDIR=docker:4
===SEC:PROCS===
1000 1.2 4.0 nginx nginx: master process
1001 2.0 8.5 postgres postgres -D /var/lib/postgresql
1002 0.5 1.2 redis-server redis-server *:6379
1003 1.0 3.0 node node dist/server.js
---SUSPECT---
===SEC:NETDEV===
eth0
docker0
vethaaa1
vethaaa2
vethaaa3
vethaaa4
===SEC:NAT===
IPFWD=1
-A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 172.17.0.2:443
===SEC:SOCK===
TCP: inuse 20 orphan 0 tw 3
SYNSENT=1
===SEC:END===`
	snap, err := ParseGuestProbe(out)
	if err != nil {
		t.Fatalf("parse normal docker: %v", err)
	}
	rep := AnalyzeService(sampleService("s-dev", "dev-docker"), "debian", snap, nil, nil, nil, cfg, time.Now().UTC())
	if rep.RiskScore != 0 || rep.Severity != SevClean {
		t.Fatalf("expected normal docker stack to be clean (score=0), got score=%d sev=%s findings=%+v",
			rep.RiskScore, rep.Severity, rep.Findings)
	}
}

func TestMinerAndNetworkAbuseAndRootkitDetection(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// Miner + scan tool + SYN flood + ld.so.preload (tokens assembled at runtime to avoid host AV false positives)
	minerBin := sigJoin("xm", "rig")
	stratumProto := sigJoin("stratum+", "tcp")
	poolHost := sigJoin("c3", "pool")
	scanBin := sigJoin("mass", "can")
	scanNet := sigJoin("0.0.", "0.0/0")
	hideLib := sigJoin("libprocess", "hider.so")
	badOut := fmt.Sprintf(`===SEC:META===
Linux 6.1.0 x86_64
80000.0 1000.0
3.50 3.20 3.10 4/200 999
NPROC=2
LDPRELOAD=NONEMPTY
/usr/local/lib/%s
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
500 180.0 25.0 %s ./%s -o %s://pool.%s.org:13333
501 20.0 1.0 %s %s -p80 %s --rate=50000
---SUSPECT---
500 ./%s -o %s://pool.%s.org:13333
501 %s -p80 %s --rate=50000
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 16000 orphan 10 tw 200
CONNTRACK=18000
SYNSENT=420
STRATUM=01020304:0D05
===SEC:END===`, hideLib, minerBin, minerBin, stratumProto, poolHost, scanBin, scanBin, scanNet, minerBin, stratumProto, poolHost, scanBin, scanNet)
	snap, err := ParseGuestProbe(badOut)
	if err != nil {
		t.Fatalf("parse bad probe: %v", err)
	}
	metrics := &sdk.MetricsResult{
		CPUPercent: []sdk.ChartPoint{{Ts: 1, Value: 95}, {Ts: 2, Value: 96}, {Ts: 3, Value: 97}, {Ts: 4, Value: 98}},
	}
	rep := AnalyzeService(sampleService("s-bad", "vm-miner"), "debian", snap, nil, metrics, nil, cfg, now)
	for _, want := range []string{"MINER_PROCESS_DETECTED", "MINER_STRATUM_CONN", "SCAN_ATTACK_TOOL_ACTIVE", "SYN_FLOOD_OR_BRUTEFORCE", "PROCESS_HIDING_SUSPECTED", "CPU_SUSTAINED_HIGH"} {
		if !hasRule(rep.Findings, want) {
			t.Fatalf("missing expected rule %s in findings: %+v", want, rep.Findings)
		}
	}

	// QGA offline while RRD shows heavy load => QGA_OFFLINE_HIGH_LOAD (high evasion alert)
	evasion := AnalyzeService(sampleService("s-evade", "vm-no-qga"), "debian", nil, errors.New("guest agent timeout"), metrics, nil, cfg, now)
	if evasion.QGAStatus != "offline" || !hasRule(evasion.Findings, "QGA_OFFLINE_HIGH_LOAD") || evasion.Severity != SevCritical && evasion.Severity != SevHigh {
		t.Fatalf("expected QGA_OFFLINE_HIGH_LOAD, got status=%s sev=%s score=%d findings=%+v",
			evasion.QGAStatus, evasion.Severity, evasion.RiskScore, evasion.Findings)
	}
}

func TestSustainedRRDResourceAbuse(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()
	svc := sampleService("s-rrd", "vm-rrd")

	// Brief 1-sample spike must NOT trigger CPU_SUSTAINED_HIGH
	spike := &sdk.MetricsResult{
		CPUPercent: []sdk.ChartPoint{
			{Ts: 1, Value: 15}, {Ts: 2, Value: 20}, {Ts: 3, Value: 99},
			{Ts: 4, Value: 18}, {Ts: 5, Value: 15}, {Ts: 6, Value: 12},
		},
	}
	r1 := AnalyzeService(svc, "debian", nil, nil, spike, nil, cfg, now)
	if hasRule(r1.Findings, "CPU_SUSTAINED_HIGH") {
		t.Fatalf("brief spike should not trigger CPU_SUSTAINED_HIGH: %+v", r1.Findings)
	}

	// Sustained high CPU + bandwidth + disk IO must trigger all three resource rules
	sustained := &sdk.MetricsResult{
		CPUPercent:  []sdk.ChartPoint{{Ts: 1, Value: 92}, {Ts: 2, Value: 95}, {Ts: 3, Value: 96}, {Ts: 4, Value: 94}},
		NetOutBytes: []sdk.ChartPoint{{Ts: 1, Value: 12e6}, {Ts: 2, Value: 12.5e6}, {Ts: 3, Value: 13e6}, {Ts: 4, Value: 12e6}}, // ~96-104 Mbps
		DiskIOBytes: []sdk.ChartPoint{{Ts: 1, Value: 160 << 20}, {Ts: 2, Value: 170 << 20}, {Ts: 3, Value: 165 << 20}, {Ts: 4, Value: 160 << 20}},
	}
	r2 := AnalyzeService(svc, "debian", nil, nil, sustained, nil, cfg, now)
	for _, want := range []string{"CPU_SUSTAINED_HIGH", "NET_OUT_SUSTAINED_HIGH", "DISK_IO_SUSTAINED_HIGH"} {
		if !hasRule(r2.Findings, want) {
			t.Fatalf("expected %s for sustained load, got %+v", want, r2.Findings)
		}
	}
}

func TestWhitelistExemption(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()
	minerBin := sigJoin("xm", "rig")
	stratumProto := sigJoin("stratum+", "tcp")
	out := fmt.Sprintf(`===SEC:META===
Linux 6.1.0 x86_64
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=1
===SEC:PANELS===
PANEL=/etc/pve
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
900 10.0 10.0 qemu-system-x86_64 qemu-system-x86_64
901 180.0 5.0 %s %s -o %s://pool:3333
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`, minerBin, minerBin, stratumProto)
	snap, _ := ParseGuestProbe(out)

	// Partial whitelist (nested_virt only): miner MUST still trigger Critical!
	wlPartial := &WhitelistEntry{ServiceID: "s1", Scope: "nested_virt", Reason: "contracted test lab"}
	repPartial := AnalyzeService(sampleService("s1", "vm-lab"), "debian", snap, nil, nil, wlPartial, cfg, now)
	if !hasRule(repPartial.Findings, "MINER_PROCESS_DETECTED") || repPartial.Severity != SevCritical {
		t.Fatalf("partial whitelist must NOT hide miner! got sev=%s score=%d findings=%+v",
			repPartial.Severity, repPartial.RiskScore, repPartial.Findings)
	}
	for _, f := range repPartial.Findings {
		if f.Category == CatNestedVirt && !f.Exempted {
			t.Fatalf("nested_virt finding should be exempted: %+v", f)
		}
	}

	// Full whitelist: score drops to 0 while findings stay preserved for audit transparency.
	wlAll := &WhitelistEntry{ServiceID: "s1", Scope: "all", Reason: "internal benchmark"}
	repAll := AnalyzeService(sampleService("s1", "vm-lab"), "debian", snap, nil, nil, wlAll, cfg, now)
	if repAll.RiskScore != 0 || repAll.Severity != SevClean || len(repAll.Findings) == 0 {
		t.Fatalf("full whitelist should zero score while keeping evidence, got score=%d len=%d", repAll.RiskScore, len(repAll.Findings))
	}
}

func TestMultiStageFleetScanJob(t *testing.T) {
	fh := withFakeHost(t)
	cfgMap := map[string]string{
		"alert_channel":        "ops",
		"alert_min_level":      "high",
		"alert_cooldown_hours": "12",
	}
	for i := 1; i <= 15; i++ {
		id := fmt.Sprintf("svc-%02d", i)
		fh.services[id] = sampleService(id, fmt.Sprintf("vm-%02d", i))
	}
	// Make svc-03 a miner so alert fires once (and is deduplicated by cooldown on rescan).
	minerLine := fmt.Sprintf("---SUSPECT---\n999 ./%s -o %s://pool.xmr:3333", sigJoin("xm", "rig"), sigJoin("stratum+", "tcp"))
	fh.guestOut["svc-03"] = GuestExecReply{
		Exited: true,
		Stdout: strings.Replace(cleanLinuxProbeOutput(), "---SUSPECT---", minerLine, 1),
	}

	jobID, reused, err := EnqueueFleetScan("all", "staff:admin@example.com")
	if err != nil || reused || jobID == "" {
		t.Fatalf("enqueue fleet scan failed: id=%s reused=%v err=%v", jobID, reused, err)
	}
	fh.jobs[jobID].Status = "running"

	stages := 0
	for {
		stages++
		resp := handle(&sdk.Request{
			Kind:   sdk.KindJob,
			Config: cfgMap,
			Job:    &sdk.JobContext{ID: jobID, Kind: jobKindFleetScan, Payload: map[string]any{"mode": "all", "actor": "staff:admin@example.com"}},
		})
		if resp.Error != "" {
			t.Fatalf("stage %d failed: %s", stages, resp.Error)
		}
		if resp.RequeueAfter == 0 {
			if got, _ := resp.JobResult["scanned"].(int); got != 15 {
				t.Fatalf("expected 15 scanned, got %v", resp.JobResult)
			}
			break
		}
		if stages > 10 {
			t.Fatalf("too many stages: %d", stages)
		}
	}
	if stages != 3 {
		t.Fatalf("expected 15 VMs / 6 per stage = 3 stages, got %d", stages)
	}
	if len(fh.alerts) != 1 {
		t.Fatalf("expected 1 staff alert for miner vm, got %d: %v", len(fh.alerts), fh.alerts)
	}

	// Rescanning svc-03 immediately must respect alert cooldown and NOT send a second alert.
	svc3 := fh.services["svc-03"]
	_, alerted, err := ScanSingleService(svc3, nil, parseSettings(cfgMap), "manual")
	if err != nil || alerted || len(fh.alerts) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate alert, alerted=%v alerts=%d err=%v", alerted, len(fh.alerts), err)
	}

	// Terminating svc-03 cleans up sum/report/wl/cooldown keys.
	handle(&sdk.Request{
		Kind:    sdk.KindEvent,
		Config:  cfgMap,
		Service: svc3,
		Event:   &sdk.Event{Name: sdk.EventServiceTerminated},
	})
	for _, pfx := range []string{prefixSummary, prefixReport, prefixWhitelist, prefixCooldown} {
		if _, ok, _ := fh.KVGet(pfx + svc3.ID); ok {
			t.Fatalf("expected key %s%s to be deleted on service.terminated", pfx, svc3.ID)
		}
	}
}

func TestAdminPageAndServicePanelActions(t *testing.T) {
	fh := withFakeHost(t)
	svc := sampleService("svc-ui-1", "vm-ui-1")
	fh.services[svc.ID] = svc
	fh.guestOut[svc.ID] = GuestExecReply{
		Exited: true,
		Stdout: strings.Replace(cleanLinuxProbeOutput(), "---SUSPECT---", "---SUSPECT---\n777 qemu-system-x86_64 -enable-kvm", 1),
	}
	cfgMap := map[string]string{"alert_channel": "ops", "auto_patrol_enabled": "true"}

	// Scan via admin_page and check _ui_tab preservation.
	resp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Config: cfgMap,
		Action: "scan_one",
		Input:  map[string]string{"service_id": svc.ID, "_ui_tab": "all"},
		Actor:  sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if resp.Error != "" || resp.Notice == nil || resp.Audit == "" {
		t.Fatalf("scan_one failed: %+v", resp)
	}
	foundTabs := false
	for _, b := range resp.Blocks {
		if b.Type == "tabs" {
			foundTabs = true
			if b.ActiveTab != "all" {
				t.Fatalf("expected active tab preserved as 'all', got %q", b.ActiveTab)
			}
			if len(b.Tabs) != 4 {
				t.Fatalf("expected 4 tabs, got %d", len(b.Tabs))
			}
		}
	}
	if !foundTabs {
		t.Fatalf("missing tabs block on admin_page")
	}

	// Power stop from admin_service_panel records audit + calls ServicePower.
	stopResp := handle(&sdk.Request{
		Kind:    sdk.KindAdminServicePanel,
		Config:  cfgMap,
		Service: svc,
		Action:  "power_stop",
		Actor:   sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if stopResp.Error != "" || stopResp.Audit == "" {
		t.Fatalf("power_stop failed: %+v", stopResp)
	}
	if len(fh.powerCalls) != 1 || fh.powerCalls[0] != svc.ID+":stop" {
		t.Fatalf("unexpected power calls: %v", fh.powerCalls)
	}

	// Admin JSON API check
	apiResp := handle(&sdk.Request{
		Kind:     sdk.KindAPI,
		Endpoint: "overview",
		Config:   cfgMap,
		Actor:    sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if apiResp.StatusCode != 200 || apiResp.Data["nested_virt"] != 1 {
		t.Fatalf("unexpected api overview: %+v", apiResp)
	}

	// Event: plugin.enabled syncs cron schedule.
	handle(&sdk.Request{
		Kind:   sdk.KindEvent,
		Config: cfgMap,
		Event:  &sdk.Event{Name: sdk.EventPluginEnabled},
	})
	if _, ok := fh.schedules[patrolScheduleKey]; !ok {
		t.Fatalf("expected auto_patrol schedule to be registered on plugin.enabled")
	}
}

func TestNoFalsePositiveOnSubstringCollisions(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// Legitimate processes whose names/args contain substrings of gminer / hydra / zmap.
	benign := `===SEC:META===
Linux 6.1.0 x86_64
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
100 5.0 2.0 logminer /opt/oracle/bin/logminer --archive=/var/log/arch
101 12.0 8.0 python3 /usr/bin/python3 train.py hydra.run.dir=/data/runs/01
102 1.0 1.0 containerd-shim /usr/bin/containerd-shim -bundle /var/lib/docker/overlay2/9fzmap01/merged
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 10 orphan 0 tw 0
SYNSENT=0
===SEC:END===`
	bsnap, err := ParseGuestProbe(benign)
	if err != nil {
		t.Fatalf("parse benign probe: %v", err)
	}
	brep := AnalyzeService(sampleService("s-benign", "vm-oracle-ml"), "debian", bsnap, nil, nil, nil, cfg, now)
	if brep.RiskScore != 0 || brep.Severity != SevClean {
		t.Fatalf("expected clean score for benign substring collisions, got score=%d sev=%s findings=%+v",
			brep.RiskScore, brep.Severity, brep.Findings)
	}

	// Real executables hidden under /tmp or /usr/bin MUST still trigger Critical.
	gm := sigJoin("g", "miner")
	hy := sigJoin("hy", "dra")
	zm := sigJoin("z", "map")
	realBad := fmt.Sprintf(`===SEC:META===
Linux 6.1.0 x86_64
NPROC=4
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
---SUSPECT---
400 /tmp/.cache/%s --algo ethash
401 /usr/bin/%s -l root -P pass.txt ssh://192.0.2.1
402 %s -p 22 198.51.100.0/24
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`, gm, hy, zm)
	rsnap, err := ParseGuestProbe(realBad)
	if err != nil {
		t.Fatalf("parse realBad probe: %v", err)
	}
	rrep := AnalyzeService(sampleService("s-realbad", "vm-bad-bins"), "debian", rsnap, nil, nil, nil, cfg, now)
	if !hasRule(rrep.Findings, "MINER_PROCESS_DETECTED") || !hasRule(rrep.Findings, "SCAN_ATTACK_TOOL_ACTIVE") {
		t.Fatalf("expected real miner + scanner bins detected, got %+v", rrep.Findings)
	}
}

func TestWhitelistTogglePreservesWindowsAndPlanBandwidth(t *testing.T) {
	fh := withFakeHost(t)
	cfgMap := map[string]string{"net_out_sustained_mbps": "80", "alert_channel": "off"}
	winSvc := sampleService("svc-win", "vm-win-20")
	winSvc.TemplateSlug = "win2022-std"
	winSvc.BandwidthMbps = 20 // plan threshold = 17 Mbps (< global 80 Mbps)
	fh.services[winSvc.ID] = winSvc
	fh.metrics[winSvc.ID] = &sdk.MetricsResult{
		CPUPercent:  []sdk.ChartPoint{{Ts: 1, Value: 15}, {Ts: 2, Value: 18}, {Ts: 3, Value: 16}},
		NetOutBytes: []sdk.ChartPoint{{Ts: 1, Value: 2.25e6}, {Ts: 2, Value: 2.25e6}, {Ts: 3, Value: 2.25e6}}, // 18 Mbps
	}

	rep, _, err := ScanSingleService(winSvc, nil, parseSettings(cfgMap), "manual")
	if err != nil {
		t.Fatalf("initial scan failed: %v", err)
	}
	if rep.QGAStatus != "skipped_windows" || !hasRule(rep.Findings, "NET_OUT_SUSTAINED_HIGH") {
		t.Fatalf("expected skipped_windows + NET_OUT_SUSTAINED_HIGH, got qga=%s findings=%+v", rep.QGAStatus, rep.Findings)
	}

	// Add whitelist via admin_page then remove it; QGAStatus and plan-relative finding must stay intact.
	handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: cfgMap, Action: "whitelist_save",
		Input: map[string]string{"service_id": winSvc.ID, "scope": "resource_abuse", "reason": "burst allowed"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	afterWL, ok, _ := LoadReport(winSvc.ID)
	if !ok || afterWL.QGAStatus != "skipped_windows" || afterWL.RiskScore != 0 {
		t.Fatalf("after whitelist save expected skipped_windows & score=0, got %+v", afterWL)
	}

	handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: cfgMap, Action: "whitelist_remove",
		Input: map[string]string{"service_id": winSvc.ID},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	afterRM, ok, _ := LoadReport(winSvc.ID)
	if !ok || afterRM.QGAStatus != "skipped_windows" || !hasRule(afterRM.Findings, "NET_OUT_SUSTAINED_HIGH") || afterRM.RiskScore == 0 {
		t.Fatalf("after whitelist remove expected lossless restore, got qga=%s score=%d findings=%+v",
			afterRM.QGAStatus, afterRM.RiskScore, afterRM.Findings)
	}
}

func TestScopeFilterExcludesOutOfScopeSummaries(t *testing.T) {
	fh := withFakeHost(t)
	s1 := sampleService("svc-n1", "vm-n1")
	s1.Node = sdk.Node{ID: "node-1", Name: "pve-1"}
	s1.PlanID = "plan-a"
	s2 := sampleService("svc-n2", "vm-n2")
	s2.Node = sdk.Node{ID: "node-2", Name: "pve-2"}
	s2.PlanID = "plan-b"
	fh.services[s1.ID] = s1
	fh.services[s2.ID] = s2

	minerLine := fmt.Sprintf("---SUSPECT---\n999 ./%s -o %s://pool.xmr:3333", sigJoin("xm", "rig"), sigJoin("stratum+", "tcp"))
	fh.guestOut[s1.ID] = GuestExecReply{Exited: true, Stdout: strings.Replace(cleanLinuxProbeOutput(), "---SUSPECT---", minerLine, 1)}
	fh.guestOut[s2.ID] = GuestExecReply{Exited: true, Stdout: strings.Replace(cleanLinuxProbeOutput(), "---SUSPECT---", minerLine, 1)}

	allCfg := parseSettings(map[string]string{"alert_channel": "off"})
	_, _, _ = ScanSingleService(s1, nil, allCfg, "manual")
	_, _, _ = ScanSingleService(s2, nil, allCfg, "manual")

	scopedCfg := map[string]string{"scope_nodes": "node-1", "alert_channel": "off"}
	ov := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "overview", Config: scopedCfg,
		Actor: sdk.Actor{Type: "staff", ID: "admin-1"},
	})
	if ov.Data["in_scope_total"] != 1 || ov.Data["audited_total"] != 1 || ov.Data["critical"] != 1 {
		t.Fatalf("overview ignored scope_nodes filter: %+v", ov.Data)
	}
	fd := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "findings", Config: scopedCfg,
		Actor: sdk.Actor{Type: "staff", ID: "admin-1"},
	})
	if fd.Data["total"] != 1 {
		t.Fatalf("findings ignored scope_nodes filter: %+v", fd.Data)
	}
	pg := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: scopedCfg,
		Actor: sdk.Actor{Type: "staff", ID: "admin-1"},
	})
	for _, b := range pg.Blocks {
		if b.Type == "stats" {
			if b.Items[1].Value != "1 / 1" {
				t.Fatalf("expected stats coverage '1 / 1', got %q", b.Items[1].Value)
			}
		}
	}
}

func TestManualFleetRescanSameMinuteEnqueuesNewJob(t *testing.T) {
	fh := withFakeHost(t)
	j1, reused1, err := EnqueueFleetScan("all", "staff:admin@example.com")
	if err != nil || reused1 || j1 == "" {
		t.Fatalf("first manual enqueue failed: %s %v %v", j1, reused1, err)
	}
	fh.jobs[j1].Status = "succeeded"

	// Same UTC minute, manual trigger must enqueue a fresh job ID.
	j2, reused2, err := EnqueueFleetScan("all", "staff:admin@example.com")
	if err != nil || reused2 || j2 == j1 {
		t.Fatalf("expected new manual job in same minute, got j1=%s j2=%s reused=%v err=%v", j1, j2, reused2, err)
	}
	fh.jobs[j2].Status = "succeeded"

	// Scheduled triggers within the same minute must remain idempotent.
	s1, _, err := EnqueueFleetScan("risky", "schedule:auto_patrol")
	if err != nil {
		t.Fatalf("first schedule enqueue failed: %v", err)
	}
	fh.jobs[s1].Status = "succeeded"
	s2, _, err := EnqueueFleetScan("risky", "schedule:auto_patrol")
	if err != nil || s2 != s1 {
		t.Fatalf("expected schedule idempotency within same minute, got s1=%s s2=%s err=%v", s1, s2, err)
	}
}

func TestProbeScriptPureLFAndShellSyntax(t *testing.T) {
	script := BuildGuestProbeScript()
	if strings.Contains(script, "\r") {
		t.Fatalf("probe script must not contain CR characters")
	}
	if len(script) == 0 || len(script) >= 8192 {
		t.Fatalf("probe script length out of QGA bounds: %d", len(script))
	}
	if shPath := findWorkingSh(); shPath != "" {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh -n syntax check failed (%s): %v\n%s", shPath, err, string(out))
		}
	}
}

func findWorkingSh() string {
	var cands []string
	if p, err := exec.LookPath("sh"); err == nil {
		cands = append(cands, p)
	}
	cands = append(cands, `C:\Program Files\Git\bin\sh.exe`, `C:\Program Files\Git\usr\bin\sh.exe`)
	for _, c := range cands {
		if _, err := os.Stat(c); err != nil {
			continue
		}
		if err := exec.Command(c, "-c", "exit 0").Run(); err == nil {
			return c
		}
	}
	return ""
}

func TestManifestAndZipPackageContract(t *testing.T) {
	raw, err := os.ReadFile("plugin.json")
	if err != nil {
		t.Fatalf("read plugin.json: %v", err)
	}
	var m sdk.Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("plugin.json strict decode failed: %v", err)
	}
	if m.ID != "idc_vm_audit" {
		t.Fatalf("unexpected id: %s", m.ID)
	}
	if m.ABI != sdk.ABIVersion {
		t.Fatalf("unexpected abi: %d", m.ABI)
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`).MatchString(m.ID) {
		t.Fatalf("invalid plugin id")
	}
	if !regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$`).MatchString(m.Version) {
		t.Fatalf("invalid version: %s", m.Version)
	}
	if m.ClientPanel != nil || m.ClientPage != nil || m.CheckoutHook != nil || len(m.Webhooks) > 0 {
		t.Fatalf("plugin must remain strictly admin-only")
	}
	if m.AdminPage == nil || m.AdminServicePanel == nil {
		t.Fatalf("expected admin_page and admin_service_panel")
	}
	for _, ep := range m.APIEndpoints {
		if ep.Scope != "admin" {
			t.Fatalf("endpoint %s must have scope=admin, got %s", ep.Name, ep.Scope)
		}
	}

	// If idc_vm_audit.zip exists (after build), verify archive & WASM import/export contract.
	zipBytes, err := os.ReadFile("idc_vm_audit.zip")
	if os.IsNotExist(err) {
		t.Skip("idc_vm_audit.zip not yet built")
	}
	if err != nil {
		t.Fatalf("read zip: %v", err)
	}
	if len(zipBytes) > 32<<20 {
		t.Fatalf("zip exceeds 32 MiB limit: %d", len(zipBytes))
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		if strings.Contains(f.Name, `\`) {
			t.Fatalf("zip entry uses backslash: %s", f.Name)
		}
		entries[f.Name] = f
	}
	if entries["plugin.json"] == nil || entries["plugin.wasm"] == nil {
		t.Fatalf("zip missing plugin.json or plugin.wasm at root: %v", entries)
	}
	rc, err := entries["plugin.wasm"].Open()
	if err != nil {
		t.Fatalf("open plugin.wasm: %v", err)
	}
	defer func() { _ = rc.Close() }()
	wasm, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read plugin.wasm: %v", err)
	}
	if len(wasm) < 8 || !bytes.Equal(wasm[:4], []byte("\x00asm")) {
		t.Fatalf("plugin.wasm missing wasm magic header")
	}
	imports, exports, err := inspectWasmSections(wasm)
	if err != nil {
		t.Fatalf("inspect wasm sections: %v", err)
	}
	for _, imp := range imports {
		if imp != "idc" && imp != "wasi_snapshot_preview1" {
			t.Fatalf("disallowed wasm import module: %q", imp)
		}
	}
	for _, need := range []string{"plugin_alloc", "plugin_handle", "_initialize"} {
		if !exports[need] {
			t.Fatalf("missing required wasm export: %s", need)
		}
	}
}

func TestSelfProbeProcessNeverFalsePositives(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// 1. Self-regex safety: probeSuspectRegex must never match its own literal text.
	reStr := probeSuspectRegex()
	re, err := regexp.Compile("(?i)" + reStr)
	if err != nil {
		t.Fatalf("probeSuspectRegex invalid ERE/Go regexp: %v (%s)", err, reStr)
	}
	if re.MatchString(reStr) {
		t.Fatalf("probeSuspectRegex matched itself: %s", reStr)
	}

	// 2. Actual production mio (VMID=213, Node=hknode1) probe shape:
	//    /dev/kvm=true + kvm_intel loaded (PVE cpu:host) + self /bin/sh -c dump in PROCS/SUSPECT.
	mioOut := fmt.Sprintf(`===SEC:META===
Linux 6.12.115+deb13.1-amd64 x86_64
86400.00 172000.00
0.06 0.02 0.00 1/120 15715
NPROC=1
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=1
DEV_VBOX=0
DEV_TUN=1
CPU_VIRT=1
DETECT_VIRT=kvm
===SEC:MODS===
kvm_intel 368640 0 - Live 0x0
kvm 1126400 1 kvm_intel, Live 0x0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
1 0.1 0.3 systemd /sbin/init
15715 0.0 0.1 sh /bin/sh -c LC_ALL=C SELF_PID=$$ echo "===SEC:META===" for p in /usr/local/%s /usr/local/%s
---SUSPECT---
15715 /bin/sh -c LC_ALL=C
- echo "===SEC:META==="
- uname -srm 2>/dev/null
- for p in /usr/local/%s /usr/local/%s /opt/%s /home/%s /root/%s
- if [ -s /etc/ld.so.preload ]; then
- echo "LDPRELOAD=NONEMPTY"
===SEC:NETDEV===
lo
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 17 orphan 0 tw 0
UDP: inuse 2 mem 0
CONNTRACK=0
SYNSENT=0
===SEC:END===`,
		sigJoin("virtuali", "zor"), sigJoin("solus", "vm"),
		sigJoin("virtuali", "zor"), sigJoin("solus", "vm"),
		sigJoin("virt", "fusion"), sigJoin("no", "kvm"), sigJoin("oneclick", "virt"))

	snap, err := ParseGuestProbe(mioOut)
	if err != nil {
		t.Fatalf("parse mio probe: %v", err)
	}
	if len(snap.SuspectProcs) != 0 {
		t.Fatalf("expected self-probe lines filtered from SuspectProcs, got: %+v", snap.SuspectProcs)
	}
	if len(snap.TopProcs) != 1 || snap.TopProcs[0].PID != "1" {
		t.Fatalf("expected only systemd in TopProcs after self-artifact filter, got: %+v", snap.TopProcs)
	}
	svc := sampleService("svc-mio", "mio")
	svc.VMID = 213
	svc.Node = sdk.Node{ID: "hk-1", Name: "hknode1"}
	svc.IPv4 = []string{"206.44.198.224"}
	rep := AnalyzeService(svc, "debian", snap, nil, nil, nil, cfg, now)
	if rep.RiskScore != 0 || rep.Severity != SevClean || rep.FindingCount != 0 {
		t.Fatalf("expected clean score=0 for mio cpu:host VM, got score=%d sev=%s count=%d findings=%+v",
			rep.RiskScore, rep.Severity, rep.FindingCount, rep.Findings)
	}
	foundKVMInfo := false
	for _, f := range rep.Findings {
		if f.RuleID == "KVM_DEV_EXPOSED" && f.Severity == SevInfo && f.Category == CatInfo && f.Score == 0 {
			foundKVMInfo = true
		}
	}
	if !foundKVMInfo {
		t.Fatalf("expected informational KVM_DEV_EXPOSED (score=0), got findings=%+v", rep.Findings)
	}

	// 3. libvirtd daemon running without active VM process must still trigger LIBVIRT_DAEMON_ACTIVE (medium/45).
	lvBin := sigJoin("libvirt", "d")
	lvOut := fmt.Sprintf(`===SEC:META===
Linux 6.12.0 x86_64
NPROC=2
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=1
===SEC:MODS===
kvm_intel 368640 0 - Live 0x0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
800 0.2 1.0 %s /usr/sbin/%s
---SUSPECT---
800 /usr/sbin/%s
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`, lvBin, lvBin, lvBin)
	lvSnap, err := ParseGuestProbe(lvOut)
	if err != nil {
		t.Fatalf("parse libvirt probe: %v", err)
	}
	lvRep := AnalyzeService(sampleService("svc-lv", "vm-libvirt"), "debian", lvSnap, nil, nil, nil, cfg, now)
	if !hasRule(lvRep.Findings, "LIBVIRT_DAEMON_ACTIVE") || lvRep.RiskScore != 45 || lvRep.Severity != SevMedium {
		t.Fatalf("expected LIBVIRT_DAEMON_ACTIVE score=45 medium, got score=%d sev=%s findings=%+v",
			lvRep.RiskScore, lvRep.Severity, lvRep.Findings)
	}
	if hasRule(lvRep.Findings, "KVM_DEV_EXPOSED") {
		t.Fatalf("KVM_DEV_EXPOSED should be suppressed when LIBVIRT_DAEMON_ACTIVE fires: %+v", lvRep.Findings)
	}

	// 4. Verify probe script executes cleanly with POSIX sh and skips its own self-PID line.
	if shPath := findWorkingSh(); shPath != "" {
		cmd := exec.Command(shPath, "-c", `SELF_PID=$$; args="/bin/sh -c LC_ALL=C ===SEC:META==="; case "$args" in *"===SEC:"*|*"LDPRELOAD="*) echo SKIPPED ;; *) echo KEPT ;; esac`)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "SKIPPED" {
			t.Fatalf("expected self-artifact skip in POSIX sh, got out=%q err=%v", string(out), err)
		}
	}
}

func TestBarePanelPortWithoutPanelMarkerNoFalsePositive(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	barePortOut := `===SEC:META===
Linux 6.1.0 x86_64
NPROC=2
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
200 0.5 1.0 app /usr/local/bin/myapp --port 8006
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 5 orphan 0 tw 0
PANELPORT=1F46
SYNSENT=0
===SEC:END===`
	snap, err := ParseGuestProbe(barePortOut)
	if err != nil {
		t.Fatalf("parse barePortOut: %v", err)
	}
	if len(snap.PanelListenPorts) != 1 || snap.PanelListenPorts[0] != 8006 {
		t.Fatalf("expected parsed listen port 8006, got %+v", snap.PanelListenPorts)
	}
	rep := AnalyzeService(sampleService("svc-port", "vm-app-8006"), "debian", snap, nil, nil, nil, cfg, now)
	if rep.RiskScore != 0 || rep.Severity != SevClean || hasRule(rep.Findings, "RESELL_PANEL_DETECTED") {
		t.Fatalf("bare port 8006 without panel marker must not trigger RESELL_PANEL_DETECTED, got score=%d findings=%+v",
			rep.RiskScore, rep.Findings)
	}

	// Corroborated by /etc/pve marker: must trigger and include listen:8006 in evidence.
	corroborated := strings.Replace(barePortOut, "===SEC:PANELS===", "===SEC:PANELS===\nPANEL=/etc/pve", 1)
	csnap, err := ParseGuestProbe(corroborated)
	if err != nil {
		t.Fatalf("parse corroborated: %v", err)
	}
	crep := AnalyzeService(sampleService("svc-pve", "vm-pve"), "debian", csnap, nil, nil, nil, cfg, now)
	if crep.Severity != SevCritical || !hasRule(crep.Findings, "RESELL_PANEL_DETECTED") {
		t.Fatalf("expected RESELL_PANEL_DETECTED with /etc/pve + 8006, got %+v", crep.Findings)
	}
	foundPortEvidence := false
	for _, f := range crep.Findings {
		if f.RuleID == "RESELL_PANEL_DETECTED" && strings.Contains(f.Evidence, "listen:8006") {
			foundPortEvidence = true
		}
	}
	if !foundPortEvidence {
		t.Fatalf("expected listen:8006 in corroborating evidence, got %+v", crep.Findings)
	}
}

func TestTelegramAlertReadableAfterHostPlainTextStrip(t *testing.T) {
	// Exact copy of idc-Billing internal/plugins/manager.go plainText().
	hostPlainText := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	escapeHTML := func(s string) string {
		return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
	}

	rep := &AuditReport{
		AuditSummary: AuditSummary{
			ServiceID:  "svc-yf",
			Hostname:   "yunfan",
			VMID:       184,
			NodeName:   "hknode1",
			IPv4:       "143.246.54.75",
			UserEmail:  "yunfanplus@gmail.com",
			PlanName:   "HKBGP·Pro",
			RiskScore:  95,
			Severity:   SevCritical,
			QGAStatus:  "ok",
			EngineVer:  CurrentEngineVer,
			ScannedAt:  "2027-01-01T14:24:23Z",
		},
		RRD: RRDStats{
			Samples:       60,
			AvgCPUPct:     1.1,
			MaxCPUPct:     1.4,
			AvgNetOutMbps: 0.2,
			AvgDiskIOMbps: 0.0,
		},
		Findings: []AuditFinding{
			{
				RuleID:   "RESELL_PANEL_DETECTED",
				Category: CatNestedVirt,
				Severity: SevCritical,
				Score:    95,
				Title:    "检测到二次虚拟化/开小鸡售卖面板或客机目录",
				Evidence: "/usr/local/" + sigJoin("virtuali", "zor") + " | listen:4085",
			},
			{
				RuleID:   "KVM_DEV_EXPOSED",
				Category: CatInfo,
				Severity: SevInfo,
				Score:    0,
				Title:    "宿主机透传了 /dev/kvm",
				Evidence: "kvm_intel",
			},
		},
	}

	title, body := FormatStaffAlert(rep, "fleet:all")
	sanTitle := hostPlainText(title)
	sanBody := hostPlainText(body)

	// Simulate JSON wire transport + Telegram EscapeHTML.
	raw, err := json.Marshal(map[string]string{"title": sanTitle, "body": sanBody})
	if err != nil {
		t.Fatalf("json marshal alert: %v", err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json unmarshal alert: %v", err)
	}
	wireTitle := escapeHTML(decoded["title"])
	wireBody := escapeHTML(decoded["body"])

	if len([]rune(wireTitle)) > 200 {
		t.Fatalf("title exceeds host 200 rune limit: %d", len([]rune(wireTitle)))
	}
	if len([]rune(wireBody)) > 3500 {
		t.Fatalf("body exceeds host 3500 rune limit: %d", len([]rune(wireBody)))
	}
	if !strings.Contains(wireBody, "\u2028") {
		t.Fatalf("expected U+2028 line separators preserved after plainText + JSON + EscapeHTML")
	}
	lines := strings.Split(wireBody, "\u2028")
	if len(lines) < 7 {
		t.Fatalf("expected >= 7 rendered lines, got %d: %q", len(lines), lines)
	}
	for _, bad := range []string{")客户：", ")风险评分：", "RRD：", "命中规则：-", "请登录后台"} {
		if strings.Contains(wireBody, bad) {
			t.Fatalf("found legacy glued/old text %q in alert body: %s", bad, wireBody)
		}
	}
	// Ensure zero-score informational findings are omitted from alert rules.
	if strings.Contains(wireBody, "KVM_DEV_EXPOSED") || strings.Contains(wireBody, "宿主机透传了 /dev/kvm") {
		t.Fatalf("info finding should not appear in alert rule list: %s", wireBody)
	}

	// Test connectivity message format as well.
	tTitle, tBody := FormatTestStaffAlert("staff:admin@example.com", parseSettings(map[string]string{"alert_channel": "ops"}))
	tSanBody := hostPlainText(tBody)
	if len([]rune(hostPlainText(tTitle))) > 200 || len(strings.Split(tSanBody, "\u2028")) < 4 {
		t.Fatalf("unexpected test alert format: title=%q body=%q", tTitle, tSanBody)
	}
}

func TestV102MigrationPurgesLegacyV101FalsePositivesAndPreservesWhitelists(t *testing.T) {
	fh := withFakeHost(t)
	s1 := sampleService("svc-legacy", "yunfan")
	fh.services[s1.ID] = s1

	// Seed v1.0.1 stale false-positive cache (EngineVer == 0).
	legacyRep := &AuditReport{
		AuditSummary: AuditSummary{
			ServiceID:    s1.ID,
			Hostname:     s1.Hostname,
			RiskScore:    95,
			Severity:     SevCritical,
			TopRuleTitle: "legacy false positive",
			EngineVer:    0,
			ScannedAt:    "2027-01-01T14:00:00Z",
		},
	}
	rawRep, _ := json.Marshal(legacyRep)
	rawSum, _ := json.Marshal(&legacyRep.AuditSummary)
	_ = fh.KVSetTTL(prefixReport+s1.ID, string(rawRep), 0)
	_ = fh.KVSetTTL(prefixSummary+s1.ID, string(rawSum), 0)
	_ = fh.KVSetTTL(prefixCooldown+s1.ID, SevCritical, 43200)
	_ = SaveFleetStats(FleetStats{LastScanned: 11, LastCritical: 11, LastStatus: "succeeded"})
	_ = AppendIncident(IncidentRecord{Kind: "alert", ServiceID: s1.ID, Title: "legacy alert"})
	_ = SaveWhitelist(&WhitelistEntry{ServiceID: "svc-wl", Hostname: "lab", Scope: "nested_virt", Reason: "approved"})

	// First request on v1.0.2 triggers automatic purge + fleet rescan enqueue.
	resp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Config: map[string]string{"alert_channel": "off"},
		Actor:  sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if resp.Error != "" {
		t.Fatalf("admin page after upgrade failed: %s", resp.Error)
	}
	if _, ok, _ := fh.KVGet(prefixSummary + s1.ID); ok {
		t.Fatalf("expected legacy v1.0.1 summary purged")
	}
	if _, ok, _ := fh.KVGet(prefixReport + s1.ID); ok {
		t.Fatalf("expected legacy v1.0.1 report purged")
	}
	if _, ok, _ := fh.KVGet(prefixCooldown + s1.ID); ok {
		t.Fatalf("expected legacy v1.0.1 alert cooldown purged")
	}
	if wl, err := LoadWhitelist("svc-wl"); err != nil || wl == nil {
		t.Fatalf("expected whitelist preserved across v1.0.2 migration, got wl=%+v err=%v", wl, err)
	}
	if ver, ok, _ := fh.KVGet(keySchemaVersion); !ok || ver != schemaVersionCurrent {
		t.Fatalf("expected schema version %s persisted, got %q (ok=%v)", schemaVersionCurrent, ver, ok)
	}
	if len(fh.jobs) != 1 {
		t.Fatalf("expected 1 auto-enqueued upgrade fleet_scan job, got %d", len(fh.jobs))
	}
	if incs, _ := LoadIncidents(); len(incs) != 0 {
		t.Fatalf("expected legacy incidents cleared, got %+v", incs)
	}

	// Second call with a fresh v1.0.2 (EngineVer=2) report must NOT re-purge or re-enqueue.
	freshRep := &AuditReport{
		AuditSummary: AuditSummary{ServiceID: s1.ID, Hostname: s1.Hostname, RiskScore: 0, Severity: SevClean, ScannedAt: "2027-01-01T15:00:00Z"},
	}
	_ = SaveReport(freshRep)
	handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Config: map[string]string{"alert_channel": "off"},
		Actor:  sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if sm, ok, _ := LoadSummary(s1.ID); !ok || sm.EngineVer != CurrentEngineVer {
		t.Fatalf("expected fresh v1.0.2 summary preserved, got sm=%+v ok=%v", sm, ok)
	}
	if len(fh.jobs) != 1 {
		t.Fatalf("expected no duplicate upgrade job on second call, got %d", len(fh.jobs))
	}
}

func TestIPHijackAndARPSpoofDetection(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// 1. Clean VM with RFC1918, CGNAT, Clash fake-IP, docker0, wg0, tun0 — must be Score 0!
	benignNet := `===SEC:META===
Linux 6.12.0 x86_64
NPROC=2
PROCCNT=100
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:EXE===
===SEC:PROCS===
1 0.1 0.2 systemd /sbin/init
---SUSPECT---
===SEC:NETDEV===
eth0
docker0
wg0
tun0
IFADDR=eth0|198.51.100.10
IFADDR=eth0|10.0.0.5
IFADDR=eth0|172.16.1.2
IFADDR=eth0|192.168.1.10
IFADDR=eth0|100.64.0.1
IFADDR=eth0|198.18.0.1
IFADDR=docker0|172.17.0.1
IFADDR=wg0|203.0.113.99
IFADDR=tun0|203.0.113.88
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`
	bsnap, err := ParseGuestProbe(benignNet)
	if err != nil {
		t.Fatalf("parse benignNet: %v", err)
	}
	brep := AnalyzeService(sampleService("svc-net-ok", "vm-net-ok"), "debian", bsnap, nil, nil, nil, cfg, now)
	if brep.RiskScore != 0 || brep.Severity != SevClean {
		t.Fatalf("expected clean score=0 for private/CGNAT/fake-IP/tunnel IPs, got score=%d findings=%+v", brep.RiskScore, brep.Findings)
	}

	// 2. Same-/24 public IP hijacking on eth0 -> UNAUTHORIZED_IP_HIJACK (Critical 96).
	hijackOut := strings.Replace(benignNet, "IFADDR=eth0|198.51.100.10", "IFADDR=eth0|198.51.100.10\nIFADDR=eth0|198.51.100.99", 1)
	hsnap, _ := ParseGuestProbe(hijackOut)
	hrep := AnalyzeService(sampleService("svc-hijack", "vm-hijack"), "debian", hsnap, nil, nil, nil, cfg, now)
	if !hasRule(hrep.Findings, "UNAUTHORIZED_IP_HIJACK") || hrep.RiskScore < 96 || hrep.Severity != SevCritical {
		t.Fatalf("expected UNAUTHORIZED_IP_HIJACK critical 96, got score=%d findings=%+v", hrep.RiskScore, hrep.Findings)
	}
	// network_abuse partial whitelist must NOT exempt UNAUTHORIZED_IP_HIJACK!
	ReapplyWhitelistToReport(hrep, &WhitelistEntry{ServiceID: "svc-hijack", Scope: "network_abuse", Reason: "allow p2p"})
	if hrep.RiskScore < 96 || !hasRule(hrep.Findings, "UNAUTHORIZED_IP_HIJACK") {
		t.Fatalf("network_abuse whitelist must not exempt UNAUTHORIZED_IP_HIJACK, got score=%d findings=%+v", hrep.RiskScore, hrep.Findings)
	}

	// 3. Different-/24 unregistered public IP -> UNAUTHORIZED_IP_BINDING (High 72).
	otherOut := strings.Replace(benignNet, "IFADDR=eth0|198.51.100.10", "IFADDR=eth0|198.51.100.10\nIFADDR=eth0|203.0.113.55", 1)
	osnap, _ := ParseGuestProbe(otherOut)
	orep := AnalyzeService(sampleService("svc-other-ip", "vm-other-ip"), "debian", osnap, nil, nil, nil, cfg, now)
	if !hasRule(orep.Findings, "UNAUTHORIZED_IP_BINDING") || orep.RiskScore != 72 || orep.Severity != SevHigh {
		t.Fatalf("expected UNAUTHORIZED_IP_BINDING high 72, got score=%d findings=%+v", orep.RiskScore, orep.Findings)
	}

	// 4. Active ARP spoofing tool -> ARP_SPOOF_TOOL_ACTIVE (Critical 95).
	arpTool := sigJoin("arp", "spoof")
	arpOut := strings.Replace(benignNet, "---SUSPECT---", "---SUSPECT---\n910 /usr/sbin/"+arpTool+" -i eth0 -t 198.51.100.1 198.51.100.2", 1)
	asnap, _ := ParseGuestProbe(arpOut)
	arep := AnalyzeService(sampleService("svc-arp", "vm-arp"), "debian", asnap, nil, nil, nil, cfg, now)
	if !hasRule(arep.Findings, "ARP_SPOOF_TOOL_ACTIVE") || arep.Severity != SevCritical {
		t.Fatalf("expected ARP_SPOOF_TOOL_ACTIVE critical, got score=%d findings=%+v", arep.RiskScore, arep.Findings)
	}
}

func TestFilelessShmDeletedExeAndFakeKernelThread(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	// 1. Upgraded system daemon (/usr/sbin/sshd (deleted)) must stay clean (Score 0).
	cleanUpgrade := `===SEC:META===
Linux 6.12.0 x86_64
NPROC=2
PROCCNT=120
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:MODS===
ext4
kvm_intel
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:EXE===
===SEC:PROCS===
1 0.1 0.2 systemd /sbin/init
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`
	csnap, err := ParseGuestProbe(cleanUpgrade)
	if err != nil {
		t.Fatalf("parse cleanUpgrade: %v", err)
	}
	crep := AnalyzeService(sampleService("svc-apt", "vm-apt"), "debian", csnap, nil, nil, nil, cfg, now)
	if crep.RiskScore != 0 || crep.Severity != SevClean {
		t.Fatalf("expected clean score=0, got score=%d findings=%+v", crep.RiskScore, crep.Findings)
	}
	// Verify script does NOT match /usr/sbin/sshd (deleted) in DELEXE case branch.
	if shPath := findWorkingSh(); shPath != "" {
		check := `for exe in "/usr/sbin/sshd (deleted)" "/tmp/.x (deleted)" "/dev/shm/.m"; do
  case "$exe" in
    /tmp/*" (deleted)"|/var/tmp/*" (deleted)"|/dev/shm/*" (deleted)"|/run/*" (deleted)"|/root/*" (deleted)"|/home/*" (deleted)") echo "DEL:$exe" ;;
    /dev/shm/*|/run/shm/*|/tmp/.*|/var/tmp/.*) echo "SHM:$exe" ;;
  esac
done`
		out, cerr := exec.Command(shPath, "-c", check).CombinedOutput()
		if cerr != nil {
			t.Fatalf("sh exe filter check failed: %v %s", cerr, string(out))
		}
		got := strings.TrimSpace(string(out))
		if strings.Contains(got, "sshd") || !strings.Contains(got, "DEL:/tmp/.x") || !strings.Contains(got, "SHM:/dev/shm/.m") {
			t.Fatalf("unexpected exe filter output: %q", got)
		}
	}

	// 2. /dev/shm + deleted /tmp exe + fake kernel thread + LKM rootkit + UID-0 backdoor + modern miner + sysbox.
	rkMod := sigJoin("diamor", "phine")
	newMiner := sigJoin("rqi", "ner")
	sysbox := sigJoin("sysbox-", "mgr")
	badOut := fmt.Sprintf(`===SEC:META===
Linux 6.12.0 x86_64
0.0 0.0
18.00 18.00 16.00 8/2600 999
NPROC=2
PROCCNT=2600
UID0=svcbackdoor
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:MODS===
ext4
%s
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:EXE===
KFAKE=444|[kworker/0:2]|/usr/bin/python3
SHMEXE=555|.m|/dev/shm/.miner
DELEXE=556|.x|/tmp/.x (deleted)
===SEC:PROCS===
555 95.0 10.0 %s /dev/shm/.%s
600 5.0 2.0 %s /usr/bin/%s
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
SYNSENT=0
===SEC:END===`, rkMod, newMiner, newMiner, sysbox, sysbox)
	bsnap, _ := ParseGuestProbe(badOut)
	brep := AnalyzeService(sampleService("svc-rk", "vm-rk"), "debian", bsnap, nil, nil, nil, cfg, now)
	for _, want := range []string{
		"LKM_ROOTKIT_DETECTED",
		"KERNEL_THREAD_MASQUERADE",
		"FILELESS_OR_SHM_EXEC",
		"EXTRA_UID0_ACCOUNT",
		"MINER_PROCESS_DETECTED",
		"NESTED_SYSTEM_CONTAINER_RUNTIME",
		"GUEST_OVERLOAD_THRASHING",
	} {
		if !hasRule(brep.Findings, want) {
			t.Fatalf("missing expected rule %s in findings: %+v", want, brep.Findings)
		}
	}
}

func TestOutboundBruteforceSMTPSpamTorAndDDoS(t *testing.T) {
	cfg := parseSettings(nil)
	now := time.Now().UTC()

	ddosBin := sigJoin("mhd", "dos")
	abuseOut := fmt.Sprintf(`===SEC:META===
Linux 6.12.0 x86_64
NPROC=2
PROCCNT=150
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:EXE===
TORPROC=700
===SEC:PROCS===
701 30.0 2.0 %s /tmp/%s
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 120 orphan 0 tw 5
UDP: inuse 3000 mem 0
CONNTRACK=200
SYNSENT=20
TORPORT=2329
OUT_SMTP25=12|20
OUT_BRUTE=42|60
===SEC:END===`, ddosBin, ddosBin)
	snap, err := ParseGuestProbe(abuseOut)
	if err != nil {
		t.Fatalf("parse abuseOut: %v", err)
	}
	metrics := &sdk.MetricsResult{
		CPUPercent:  []sdk.ChartPoint{{Ts: 1, Value: 40}, {Ts: 2, Value: 45}, {Ts: 3, Value: 42}},
		NetOutBytes: []sdk.ChartPoint{{Ts: 1, Value: 8e6}, {Ts: 2, Value: 8e6}, {Ts: 3, Value: 8e6}},    // 64 Mbps
		NetInBytes:  []sdk.ChartPoint{{Ts: 1, Value: 15e6}, {Ts: 2, Value: 15e6}, {Ts: 3, Value: 15e6}}, // 120 Mbps
	}
	svc := sampleService("svc-abuse", "vm-abuse")
	rep := AnalyzeService(svc, "debian", snap, nil, metrics, nil, cfg, now)
	for _, want := range []string{
		"DDOS_TOOL_ACTIVE",
		"OUTBOUND_BRUTEFORCE_ACTIVE",
		"SMTP_SPAM_SUSPECTED",
		"UDP_FLOOD_SUSPECTED",
		"TOR_RELAY_ACTIVE",
		"NET_IN_SUSTAINED_HIGH",
	} {
		if !hasRule(rep.Findings, want) {
			t.Fatalf("missing expected rule %s in findings: %+v", want, rep.Findings)
		}
	}

	// Quiet Tor client (flag_tor=true, no ORPort/DirPort, low TCP_inuse) must NOT trigger TOR_RELAY_ACTIVE.
	quietTor := `===SEC:META===
Linux 6.12.0 x86_64
NPROC=1
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=0
===SEC:PANELS===
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:EXE===
TORPROC=700
===SEC:PROCS===
---SUSPECT---
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=0
===SEC:SOCK===
TCP: inuse 12 orphan 0 tw 0
SYNSENT=0
===SEC:END===`
	qsnap, _ := ParseGuestProbe(quietTor)
	qrep := AnalyzeService(sampleService("svc-tor-cli", "vm-tor-cli"), "debian", qsnap, nil, nil, nil, cfg, now)
	if hasRule(qrep.Findings, "TOR_RELAY_ACTIVE") || qrep.RiskScore != 0 {
		t.Fatalf("quiet tor client should stay clean, got score=%d findings=%+v", qrep.RiskScore, qrep.Findings)
	}

	// FlagTor=false disables Tor relay alerting.
	noTorCfg := parseSettings(map[string]string{"flag_tor": "false"})
	nrep := AnalyzeService(svc, "debian", snap, nil, metrics, nil, noTorCfg, now)
	if hasRule(nrep.Findings, "TOR_RELAY_ACTIVE") {
		t.Fatalf("expected TOR_RELAY_ACTIVE disabled when flag_tor=false")
	}

	// Check probe script length stays well below 8192 bytes (target < 7500).
	script := BuildGuestProbeScript()
	if len(script) >= 7500 {
		t.Fatalf("probe script too close to 8192 limit: %d bytes", len(script))
	}
}

func TestSmartQGAErrorClassificationAndLifecycleEvents(t *testing.T) {
	fh := withFakeHost(t)
	cfgMap := map[string]string{"alert_channel": "off"}
	cfg := parseSettings(cfgMap)
	now := time.Now().UTC()
	svc := sampleService("svc-qga", "vm-qga")
	fh.services[svc.ID] = svc

	// 1. ErrAgentExecDisabled -> exec_blocked + QGA_EXEC_BLOCKED (High 70).
	rBlocked := AnalyzeService(svc, "debian", nil, errors.New("proxmox: guest agent exec disabled: has been disabled"), nil, nil, cfg, now)
	if rBlocked.QGAStatus != "exec_blocked" || !hasRule(rBlocked.Findings, "QGA_EXEC_BLOCKED") || rBlocked.RiskScore != 70 {
		t.Fatalf("expected exec_blocked / 70 pts, got qga=%s score=%d findings=%+v", rBlocked.QGAStatus, rBlocked.RiskScore, rBlocked.Findings)
	}
	// 2. VM not running on PVE -> skipped_stopped (0 pts).
	rStopped := AnalyzeService(svc, "debian", nil, errors.New("VM 153 is not running"), nil, nil, cfg, now)
	if rStopped.QGAStatus != "skipped_stopped" || rStopped.RiskScore != 0 {
		t.Fatalf("expected skipped_stopped / 0 pts, got qga=%s score=%d", rStopped.QGAStatus, rStopped.RiskScore)
	}
	// 3. Host RBAC / self-dealing / migration / permission errors -> skipped_host_gate (0 pts).
	for _, msg := range []string{
		"operating on your own service needs a second pair of hands",
		"dual approval required",
		"cannot modify this server during a migration",
		"this service is held by staff",
		"proxmox: guest agent permission denied",
		"permission check failed",
		"the service has no guest",
		"proxmox: guest agent is QEMU-only",
	} {
		rg := AnalyzeService(svc, "debian", nil, errors.New(msg), nil, nil, cfg, now)
		if rg.QGAStatus != "skipped_host_gate" || rg.RiskScore != 0 {
			t.Fatalf("error %q expected skipped_host_gate/0, got qga=%s score=%d", msg, rg.QGAStatus, rg.RiskScore)
		}
	}

	// 4. Lifecycle events: save a violation, suspend/unsuspend, reinstall (purges stale + enqueues rescan), migrate.
	_ = SaveReport(&AuditReport{
		AuditSummary: AuditSummary{
			ServiceID: svc.ID, Hostname: svc.Hostname, NodeID: svc.Node.ID, NodeName: svc.Node.Name,
			RiskScore: 95, Severity: SevCritical, QGAStatus: "ok", ScannedAt: now.Format(time.RFC3339),
		},
	})
	SetAlertCooldown(svc.ID, SevCritical, 12)

	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfgMap, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceSuspended}})
	if sm, ok, _ := LoadSummary(svc.ID); !ok || sm.ServiceStatus != "suspended" {
		t.Fatalf("expected suspended status synced, got %+v ok=%v", sm, ok)
	}

	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfgMap, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceUnsuspended}})
	if sm, ok, _ := LoadSummary(svc.ID); !ok || sm.ServiceStatus != "active" {
		t.Fatalf("expected active status synced on unsuspend, got %+v ok=%v", sm, ok)
	}

	// Export CSV API works with formula-injection protection.
	expResp := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "export", Config: cfgMap,
		Actor: sdk.Actor{Type: "staff", ID: "admin-1"},
	})
	csvStr, _ := expResp.Data["csv"].(string)
	if expResp.StatusCode != 200 || !strings.Contains(csvStr, "service_id,hostname") || !strings.Contains(csvStr, svc.Hostname) {
		t.Fatalf("unexpected export API response: %+v", expResp)
	}
	if safe := csvSafeCell("=CMD|' /C calc'!A0"); !strings.HasPrefix(safe, "'=") {
		t.Fatalf("expected csv formula neutralization, got %q", safe)
	}

	// Reinstall clears stale violation + cooldown and schedules a fresh scan.
	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfgMap, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceReinstalled}})
	if _, ok, _ := LoadSummary(svc.ID); ok {
		t.Fatalf("expected stale summary purged on service.reinstalled")
	}
	if _, ok, _ := LoadReport(svc.ID); ok {
		t.Fatalf("expected stale report purged on service.reinstalled")
	}
	if AlertInCooldown(svc.ID) {
		t.Fatalf("expected alert cooldown purged on service.reinstalled")
	}
	if len(fh.jobs) < 2 {
		t.Fatalf("expected reinstall scan job enqueued (total >= 2 with unsuspend), got %d", len(fh.jobs))
	}

	// Migrate enqueues a fresh scan.
	prevJobs := len(fh.jobs)
	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfgMap, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceMigrated}})
	if len(fh.jobs) != prevJobs+1 {
		t.Fatalf("expected migrate scan job enqueued, before=%d after=%d", prevJobs, len(fh.jobs))
	}
}

func TestPlainExplanationCustomerNoticeAndNATTranslation(t *testing.T) {
	// Exact production sample: 6 (VMID=200, Node=hknode1, IP=143.246.54.101)
	rawNAT := []string{
		"meta nfproto ipv4 fib daddr type local tcp dport 33222 dnat ip to 10.10.2.173:33222",
		"ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 33222 dnat ip to 10.10.2.173:33222",
		"meta nfproto ipv4 fib daddr type local tcp dport 63241 dnat ip to 10.10.2.173:22",
		"ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 63241 dnat ip to 10.10.2.173:22",
		"meta nfproto ipv4 fib daddr type local udp dport 33223 dnat ip to 10.10.2.173:33223",
		"ip daddr != 127.0.0.0/8 fib daddr type local udp dport 33223 dnat ip to 10.10.2.173:33223",
	}
	decoded := DecodeUniqueNATRules(rawNAT, 10)
	if len(decoded) != 3 {
		t.Fatalf("expected 6 hairpin-paired nftables lines deduplicated to 3, got %d: %+v", len(decoded), decoded)
	}
	if !strings.Contains(decoded[1], "63241") || !strings.Contains(decoded[1], "10.10.2.173:22") || !strings.Contains(decoded[1], "(SSH)") {
		t.Fatalf("unexpected decoded SSH NAT line: %q", decoded[1])
	}

	// Verify iptables format too.
	iptLine := HumanizeNATRule("-A PREROUTING -p tcp --dport 2201 -j DNAT --to-destination 10.0.3.10:22")
	if !strings.Contains(iptLine, "2201") || !strings.Contains(iptLine, "10.0.3.10:22") || !strings.Contains(iptLine, "(SSH)") {
		t.Fatalf("unexpected iptables NAT translation: %q", iptLine)
	}

	rep := &AuditReport{
		AuditSummary: AuditSummary{
			ServiceID: "svc-200", Hostname: "6", VMID: 200, NodeName: "hknode1",
			IPv4: "143.246.54.101", RiskScore: 100, Severity: SevCritical, QGAStatus: "ok",
			ScannedAt: "2027-01-02T04:08:06Z",
		},
		RRD: RRDStats{Samples: 59, AvgCPUPct: 8.1, MaxCPUPct: 9.1, AvgNetOutMbps: 0.1, MaxNetOutMbps: 0.1, AvgDiskIOMbps: 0.0, MaxDiskIOMbps: 0.2},
		ProbeSnapshot: &GuestProbeSnapshot{
			Uname: "Linux 5.15.0-208-generic x86_64", CPUCores: 1, ProcCount: 239,
			Load1: 0.18, Load5: 0.14, Load15: 0.10, DetectVirt: "kvm", HasDevKVM: true, IPForward: true,
			GuestRootfsCounts:   map[string]int{"/var/lib/incus/containers": 5},
			ChildPIDNSCount:     5,
			ChildPIDNSInitProcs: []NSGuestProc{{PID: "1001", NS: "ns1", Comm: "init"}, {PID: "1002", NS: "ns1", Comm: "sshd"}},
			DNATCount:           44, DNATSSHCount: 10,
			NATSampleLines: rawNAT,
			TopProcs:       []ProcSample{{PID: "900", CPU: 2.3, Mem: 4.1, Comm: "incusd", Args: "/usr/libexec/incus/incusd"}},
		},
		Findings: []AuditFinding{
			{RuleID: "RESELL_PANEL_DETECTED", Category: CatNestedVirt, Severity: SevCritical, Score: 95, Title: "检测到二次虚拟化/开小鸡售卖面板或客机目录", Evidence: "客机目录: /var/lib/incus/containers=5"},
			{RuleID: "CONTAINER_NAT_RESELLING", Category: CatNestedVirt, Severity: SevCritical, Score: 85, Title: "检测到多个独立 init/sshd 容器命名空间（疑似批量切分小鸡）", Evidence: "子 PID 命名空间=5"},
		},
	}

	headline, bullets, hint := ExplainReportPlainly(rep)
	if !strings.Contains(headline, "Incus") || !strings.Contains(headline, "5 台") || !strings.Contains(headline, "44 条") {
		t.Fatalf("unexpected plain headline: %q", headline)
	}
	if len(bullets) < 5 || !strings.Contains(hint, "查容器/虚拟化") {
		t.Fatalf("expected concise bullets and verify hint, bullets=%+v hint=%q", bullets, hint)
	}

	notice := FormatCustomerNotice(rep)
	for _, want := range []string{"Incus", "5", "63241", "10.10.2.173:22", "143.246.54.101"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("customer notice missing %q: %s", want, notice)
		}
	}
	for _, jargon := range []string{"child_pid_ns", "meta nfproto", "conntrack"} {
		if strings.Contains(notice, jargon) {
			t.Fatalf("customer notice leaked kernel jargon %q: %s", jargon, notice)
		}
	}

	// Anti-AI-cliche guard: forbid robotic boilerplate and decorative arrows.
	allCopy := headline + "\n" + strings.Join(bullets, "\n") + "\n" + hint + "\n" + notice
	for _, banned := range []string{
		"高度确认（非误报）",
		"系统在客机硬盘上发现了",
		"──转发至──▶",
		"100% 复核",
		"典型的「NAT 开小鸡」架构",
		"感谢您的理解与配合",
	} {
		if strings.Contains(allCopy, banned) {
			t.Fatalf("AI cliché %q leaked into copy:\n%s", banned, allCopy)
		}
	}

	summary := FormatProbeSummary(rep)
	for _, want := range []string{"【实例概览】", "【NAT 端口转发抽样】", "【主要进程快照（Top 8）】", "incusd", "(SSH)"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("technical summary missing %q: %s", want, summary)
		}
	}

	// Dynamic render-time refresh: stale cached CustomerNotice/ProbeSummary must NOT leak into UI!
	fh := withFakeHost(t)
	svc := sampleService("svc-200", "6")
	svc.VMID = 200
	fh.services[svc.ID] = svc
	stale := *rep
	stale.FindingCount = 2
	stale.CustomerNotice = "OLD_AI_NOTICE 感谢您的理解与配合"
	stale.ProbeSummary = "OLD_AI_SUMMARY ──转发至──▶"
	if err := SaveReport(&stale); err != nil {
		t.Fatalf("save stale report: %v", err)
	}
	pg := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: map[string]string{"alert_channel": "off"}, Action: "inspect",
		Input: map[string]string{"service_id": svc.ID, "tab": "risks"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	sp := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Config: map[string]string{"alert_channel": "off"}, Service: svc,
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	for label, resp := range map[string]*sdk.Response{"admin_page": pg, "service_panel": sp} {
		for _, b := range resp.Blocks {
			if b.Type == "code" && b.Code != nil && (strings.Contains(b.Code.Code, "OLD_AI_NOTICE") || strings.Contains(b.Code.Code, "OLD_AI_SUMMARY")) {
				t.Fatalf("%s rendered stale cached copy instead of refreshing dynamically: %s", label, b.Code.Code)
			}
		}
	}
}

func TestLiveDeepForensicsScriptsAndUIActions(t *testing.T) {
	// 1. Validate all 5 deep forensics scripts: pure LF, < 7500 bytes, POSIX sh -n.
	shPath := findWorkingSh()
	for _, scope := range []string{"all", "procs", "virt", "net", "persist"} {
		script := BuildDeepForensicsScript(scope)
		if strings.Contains(script, "\r") {
			t.Fatalf("deep script (%s) contains CR", scope)
		}
		if len(script) == 0 || len(script) >= 7500 {
			t.Fatalf("deep script (%s) length out of bounds: %d", scope, len(script))
		}
		if shPath != "" {
			cmd := exec.Command(shPath, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("deep script (%s) failed sh -n: %v\n%s", scope, err, string(out))
			}
		}
	}

	// 2. Wire deep_inspect on admin_page, admin_service_panel, and POST forensics API.
	fh := withFakeHost(t)
	svc := sampleService("svc-deep", "vm-incus")
	svc.VMID = 200
	fh.services[svc.ID] = svc
	cfgMap := map[string]string{"alert_channel": "off"}
	deepStdout := `===DEEP:PROCS===
PID PPID USER %CPU %MEM ELAPSED COMMAND COMMAND
900 1 root 2.5 5.0 12:00 incusd /usr/libexec/incus/incusd
===DEEP:VIRT===
[incus list -f compact]
NAME   STATE   IPV4
c1     RUNNING 10.10.2.173
===DEEP:NET===
meta nfproto ipv4 fib daddr type local tcp dport 63241 dnat ip to 10.10.2.173:22
ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 63241 dnat ip to 10.10.2.173:22
===DEEP:PERSIST===
root pts/0 198.51.100.5
===DEEP:END===`
	fh.guestOut[svc.ID] = GuestExecReply{Exited: true, Stdout: deepStdout}

	// Scan once so TopProcs & CustomerNotice & PlainExplanation are populated.
	_, _, err := ScanSingleService(svc, nil, parseSettings(cfgMap), "manual")
	if err != nil {
		t.Fatalf("scan_one failed: %v", err)
	}

	// admin_page deep_inspect
	pgResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: cfgMap, Action: "deep_inspect",
		Input: map[string]string{"service_id": svc.ID, "scope": "all", "tab": "risks"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if pgResp.Error != "" || pgResp.Notice == nil || !strings.Contains(pgResp.Audit, "deep_inspect") {
		t.Fatalf("admin_page deep_inspect failed: %+v", pgResp)
	}
	foundNoticeCode, foundNATCode, foundVirtCode := false, false, false
	for _, b := range pgResp.Blocks {
		if b.Type == "code" && b.Code != nil {
			if strings.HasPrefix(b.Code.Filename, "notice-") {
				foundNoticeCode = true
			}
			if strings.HasPrefix(b.Code.Filename, "nat-decoded-") {
				foundNATCode = true
			}
			if strings.HasPrefix(b.Code.Filename, "deep-virt-") {
				foundVirtCode = true
			}
		}
	}
	if !foundNoticeCode || !foundNATCode || !foundVirtCode {
		t.Fatalf("expected notice/nat-decoded/deep-virt blocks on admin_page, got notice=%v nat=%v virt=%v",
			foundNoticeCode, foundNATCode, foundVirtCode)
	}

	// admin_service_panel deep_inspect
	spResp := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Config: cfgMap, Service: svc, Action: "deep_inspect",
		Input: map[string]string{"scope": "virt"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if spResp.Error != "" || spResp.Notice == nil {
		t.Fatalf("service_panel deep_inspect failed: %+v", spResp)
	}

	// POST forensics API
	apiResp := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "forensics", Config: cfgMap,
		Input: map[string]string{"service_id": svc.ID, "scope": "all"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if apiResp.StatusCode != 200 || apiResp.Data["forensics"] == nil {
		t.Fatalf("unexpected forensics API response: %+v", apiResp)
	}

	// Reinstall / terminate cleans up deep:<sid>.
	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfgMap, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceReinstalled}})
	if _, ok, _ := LoadDeepForensics(svc.ID); ok {
		t.Fatalf("expected deep forensics cleared on service.reinstalled")
	}

	// Stopped VM refusal returns clear Chinese error.
	stopped := sampleService("svc-stopped", "vm-off")
	stopped.PowerState = "stopped"
	fh.services[stopped.ID] = stopped
	if _, ferr := RunDeepForensics(stopped, nil, parseSettings(cfgMap), "all", "staff:admin"); ferr == nil || !strings.Contains(ferr.Error(), "关机") {
		t.Fatalf("expected clear stopped refusal, got %v", ferr)
	}
}

func TestDeepForensicsScriptSafetyAndAwkPipelines(t *testing.T) {
	shPath := findWorkingSh()
	for _, scope := range []string{"all", "procs", "virt", "net", "persist"} {
		script := BuildDeepForensicsScript(scope)
		if strings.Contains(script, "\r") {
			t.Fatalf("deep script (%s) contains CR", scope)
		}
		if len(script) == 0 || len(script) >= 7500 {
			t.Fatalf("deep script (%s) length out of bounds: %d", scope, len(script))
		}
		if !strings.Contains(script, "exec </dev/null") {
			t.Fatalf("deep script (%s) missing exec </dev/null", scope)
		}
		if strings.Contains(script, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin") {
			t.Fatalf("deep script (%s) must not include /snap/bin in default PATH", scope)
		}
		if strings.Contains(script, "for p in /proc/[0-9]*") || strings.Contains(script, "/root/etc/") {
			t.Fatalf("deep script (%s) still contains slow O(N^2) /proc loop or /proc/*/root read", scope)
		}
		if scope == "all" || scope == "virt" {
			for _, gate := range []string{
				"[ -S /var/lib/incus/unix.socket ]",
				"[ -S /var/snap/lxd/common/lxd/unix.socket ]",
				"[ -S /run/docker.sock ]",
				"[ -S /run/libvirt/libvirt-sock-ro ]",
			} {
				if !strings.Contains(script, gate) {
					t.Fatalf("virt script missing socket gate %q", gate)
				}
			}
		}
		if scope == "all" || scope == "net" {
			if !strings.Contains(script, "nft -nn list ruleset") {
				t.Fatalf("net script missing nft -nn")
			}
		}
		if scope == "all" || scope == "persist" {
			if strings.Contains(script, "last -n 15 -a") {
				t.Fatalf("persist script still uses reverse-DNS last -a")
			}
			if !strings.Contains(script, "last -n 15 -i") || !strings.Contains(script, "w -i") {
				t.Fatalf("persist script missing -i no-DNS flags")
			}
		}
		if shPath != "" {
			cmd := exec.Command(shPath, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("deep script (%s) failed sh -n: %v\n%s", scope, err, string(out))
			}
		}
	}

	// Verify timeout budget stays tight (6..8s) so idc-Billing AgentExec never stalls UI for 20s+.
	if got := deepForensicsTimeoutSec(Settings{QGATimeoutSec: 5}); got != 6 {
		t.Fatalf("expected timeout 6 for default 5, got %d", got)
	}
	if got := deepForensicsTimeoutSec(Settings{QGATimeoutSec: 15}); got != 8 {
		t.Fatalf("expected timeout capped at 8, got %d", got)
	}

	// Execute probe script sh -n too, and enforce strict 7-bit ASCII across ALL QGA scripts.
	assertPureASCII := func(label, s string) {
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				t.Fatalf("%s contains non-ASCII byte 0x%02x at offset %d (triggers PVE 9.x Perl QMP wide-char timeout)", label, s[i], i)
			}
		}
	}
	for _, scope := range []string{"all", "procs", "virt", "net", "persist"} {
		ds := BuildDeepForensicsScript(scope)
		assertPureASCII("deep("+scope+")", ds)
		if !strings.Contains(ds, "/opt/incus/bin") {
			t.Fatalf("deep script (%s) missing /opt/incus/bin in PATH", scope)
		}
	}
	probeScript := BuildGuestProbeScript()
	assertPureASCII("probe", probeScript)
	if len(probeScript) >= 7500 || !strings.Contains(probeScript, "exec </dev/null") || !strings.Contains(probeScript, "nft -nn list ruleset") {
		t.Fatalf("probe script hardening check failed (len=%d)", len(probeScript))
	}
	if shPath != "" {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(probeScript)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("probe script failed sh -n: %v\n%s", err, string(out))
		}

		// Live-test the /proc/*/exe awk pipeline from BuildDeepForensicsScript("procs").
		exeScript := BuildDeepForensicsScript("procs")
		exeStart := strings.Index(exeScript, "$TMO ls -l /proc/[0-9]*/exe")
		if exeStart < 0 {
			t.Fatalf("could not locate /proc/*/exe awk pipeline")
		}
		exeAwk := strings.TrimSpace(strings.TrimSuffix(exeScript[exeStart:], "echo \"===DEEP:END===\"\n"))
		exeAwk = strings.Replace(exeAwk, "$TMO ls -l /proc/[0-9]*/exe 2>/dev/null", `printf '%s\n' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/100/exe -> /usr/sbin/sshd' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/200/exe -> /tmp/.x (deleted)' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/999/exe -> /bin/sh'`, 1)
		exeCmd := exec.Command(shPath, "-c", "SELF_PID=999\n"+exeAwk)
		exeOut, err := exeCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("exe awk failed: %v\n%s", err, string(exeOut))
		}
		exeText := string(exeOut)
		if !strings.Contains(exeText, "[KEY] 200 -> /tmp/.x (deleted)") || !strings.Contains(exeText, "100 -> /usr/sbin/sshd") || strings.Contains(exeText, "999 ->") {
			t.Fatalf("unexpected exe awk output:\n%s", exeText)
		}

		// Live-test the child PID namespace ls+ps awk join from BuildDeepForensicsScript("virt").
		virtScript := BuildDeepForensicsScript("virt")
		awkIdx := strings.Index(virtScript, "{ $TMO ls -l /proc/[0-9]*/ns/pid")
		awkEnd := strings.Index(virtScript, "\nfi\necho \"\"\necho \"@@HDR:GUEST_DIRS@@\"")
		if awkIdx < 0 || awkEnd < 0 {
			t.Fatalf("could not locate namespace awk pipeline")
		}
		nsPipe := virtScript[awkIdx:awkEnd]
		nsPipe = strings.Replace(nsPipe, "$TMO ls -l /proc/[0-9]*/ns/pid 2>/dev/null", `printf '%s\n' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/1/ns/pid -> pid:[4026531836]' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/900/ns/pid -> pid:[4026531836]' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/1200/ns/pid -> pid:[4026532500]' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/1250/ns/pid -> pid:[4026532500]'`, 1)
		nsPipe = strings.Replace(nsPipe, "($TMO ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args 2>/dev/null || $TMO ps -ef 2>/dev/null)", `printf '%s\n' \
'PID PPID USER %CPU %MEM ELAPSED COMMAND COMMAND' \
'1 0 root 0.1 0.2 10:00 systemd /sbin/init' \
'1200 900 root 0.0 0.5 08:00 systemd /sbin/init' \
'1250 1200 root 0.0 0.3 08:00 sshd sshd: /usr/sbin/sshd -D'`, 1)
		nsCmd := exec.Command(shPath, "-c", "rns='pid:[4026531836]'\nSELF_PID=999\n"+nsPipe)
		nsOut, err := nsCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("namespace awk (ps -eo) failed: %v\n%s", err, string(nsOut))
		}
		nsText := string(nsOut)
		for _, want := range []string{"@@NS_SUMMARY@@|1|1", "@@NS_BOX@@|1|pid:[4026532500]|2", "1200 900 root", "1250 1200 root"} {
			if !strings.Contains(nsText, want) {
				t.Fatalf("namespace awk (ps -eo) missing %q:\n%s", want, nsText)
			}
		}
		if strings.Contains(nsText, "1 0 root") {
			t.Fatalf("namespace awk leaked host PID 1:\n%s", nsText)
		}

		// Also verify BusyBox/POSIX ps -ef format (with numeric UID!).
		nsPipeEF := strings.Replace(virtScript[awkIdx:awkEnd], "$TMO ls -l /proc/[0-9]*/ns/pid 2>/dev/null", `printf '%s\n' \
'lrwxrwxrwx 1 root root 0 Jan 2 04:00 /proc/1200/ns/pid -> pid:[4026532500]'`, 1)
		nsPipeEF = strings.Replace(nsPipeEF, "($TMO ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args 2>/dev/null || $TMO ps -ef 2>/dev/null)", `printf '%s\n' \
'UID PID PPID C STIME TTY TIME CMD' \
'1000 1200 900 0 04:00 ? 00:00:01 /sbin/init'`, 1)
		nsEFCmd := exec.Command(shPath, "-c", "rns='pid:[4026531836]'\nSELF_PID=999\n"+nsPipeEF)
		nsEFOut, err := nsEFCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("namespace awk (ps -ef) failed: %v\n%s", err, string(nsEFOut))
		}
		if !strings.Contains(string(nsEFOut), "1000 1200 900") {
			t.Fatalf("namespace awk (ps -ef) missed numeric UID entry:\n%s", string(nsEFOut))
		}
	}
}

func TestDeepForensicsErrorDiagnosisAndGracefulFallback(t *testing.T) {
	fh := withFakeHost(t)
	svc := sampleService("svc-200", "6")
	svc.VMID = 200
	svc.Node = sdk.Node{ID: "node-hk", Name: "hknode1"}
	fh.services[svc.ID] = svc
	cfgMap := map[string]string{"alert_channel": "off"}

	now := time.Now().UTC()
	highRiskPrev := &AuditReport{
		AuditSummary: AuditSummary{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			VMID:      200,
			NodeName:  "hknode1",
			RiskScore: 100,
			Severity:  SevCritical,
			QGAStatus: "ok",
		},
	}

	// 1. Exact user error: guest agent not running WITH prior high-risk QGA: ok -> suspected evasion + mother node reachable.
	errNotRunning := errors.New("proxmox: guest agent not available: proxmox: 500 QEMU guest agent is not running")
	d1 := DiagnoseDeepForensicsError(svc, highRiskPrev, "all", errNotRunning, now)
	if d1.Kind != "guest_qga_not_running" || !d1.MotherNodeReachable || !d1.SuspectedEvasion {
		t.Fatalf("unexpected d1: %+v", d1)
	}
	// Without prior report -> SuspectedEvasion must stay false.
	d1b := DiagnoseDeepForensicsError(svc, nil, "all", errNotRunning, now)
	if d1b.Kind != "guest_qga_not_running" || !d1b.MotherNodeReachable || d1b.SuspectedEvasion {
		t.Fatalf("unexpected d1b: %+v", d1b)
	}

	// 2. Exact user error: guest-exec timeout -> MotherNodeReachable == true.
	errTimeout := errors.New("proxmox: 500 VM 200 qga command 'guest-exec' failed - got timeout")
	d2 := DiagnoseDeepForensicsError(svc, highRiskPrev, "virt", errTimeout, now)
	if d2.Kind != "guest_qga_timeout" || !d2.MotherNodeReachable {
		t.Fatalf("unexpected d2: %+v", d2)
	}

	// 3. Real node link / breaker error -> MotherNodeReachable == false.
	d3 := DiagnoseDeepForensicsError(svc, highRiskPrev, "all", errors.New("proxmox node circuit breaker open: node hknode1"), now)
	if d3.Kind != "node_unreachable" || d3.MotherNodeReachable {
		t.Fatalf("unexpected d3: %+v", d3)
	}

	// 4. First seed a valid patrol report, then simulate guest-exec timeout on deep_inspect across admin_page, admin_service_panel, and POST forensics API.
	fh.guestOut[svc.ID] = GuestExecReply{Exited: true, Stdout: cleanLinuxProbeOutput()}
	rep, _, err := ScanSingleService(svc, nil, parseSettings(cfgMap), "manual")
	if err != nil {
		t.Fatalf("seed scan failed: %v", err)
	}
	rep.RiskScore = 100
	rep.Severity = SevCritical
	rep.QGAStatus = "ok"
	if err := SaveReport(rep); err != nil {
		t.Fatalf("save high-risk report failed: %v", err)
	}

	fh.guestErr[svc.ID] = errNotRunning
	pgResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Config: cfgMap, Action: "deep_inspect",
		Input: map[string]string{"service_id": svc.ID, "scope": "virt", "tab": "risks"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if pgResp.Error != "" || pgResp.UserError != "" || pgResp.Notice == nil || pgResp.Notice.Tone != "danger" {
		t.Fatalf("expected non-destructive danger notice on admin_page, got %+v", pgResp)
	}
	foundDiagCallout, foundInspect := false, false
	for _, b := range pgResp.Blocks {
		if b.Type == "callout" && strings.Contains(b.Title, "疑似规避审计") && strings.Contains(b.Text, "母鸡反向 Agent") {
			foundDiagCallout = true
		}
		if b.Type == "callout" && strings.Contains(b.Title, "取证详情：6") {
			foundInspect = true
		}
	}
	if !foundDiagCallout || !foundInspect {
		t.Fatalf("expected inspect panel + diagnosis callout preserved, diag=%v inspect=%v", foundDiagCallout, foundInspect)
	}

	// Service panel fallback
	fh.guestErr[svc.ID] = errTimeout
	spResp := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Config: cfgMap, Service: svc, Action: "deep_inspect",
		Input: map[string]string{"scope": "all"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if spResp.Error != "" || spResp.UserError != "" || spResp.Notice == nil || spResp.Notice.Tone != "warning" {
		t.Fatalf("expected graceful warning notice on service panel, got %+v", spResp)
	}
	foundTimeoutCallout := false
	for _, b := range spResp.Blocks {
		if b.Type == "callout" && strings.Contains(b.Title, "响应超时") && strings.Contains(b.Text, "qm guest cmd 200 ping") {
			foundTimeoutCallout = true
		}
	}
	if !foundTimeoutCallout {
		t.Fatalf("expected timeout diagnosis callout on service panel")
	}

	// API endpoint returns 502 with structured diagnosis JSON
	apiResp := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "forensics", Config: cfgMap,
		Input: map[string]string{"service_id": svc.ID, "scope": "all"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if apiResp.StatusCode != 502 || apiResp.Data["diagnosis"] == nil || apiResp.Data["raw_error"] == nil {
		t.Fatalf("unexpected forensics API error payload: %+v", apiResp)
	}

	// Stopped VM on API returns 409
	stopped := sampleService("svc-stop-api", "vm-stop")
	stopped.PowerState = "stopped"
	fh.services[stopped.ID] = stopped
	stopAPI := handle(&sdk.Request{
		Kind: sdk.KindAPI, Endpoint: "forensics", Config: cfgMap,
		Input: map[string]string{"service_id": stopped.ID, "scope": "all"},
		Actor: sdk.Actor{Type: "staff", ID: "admin-1", Email: "admin@example.com"},
	})
	if stopAPI.StatusCode != 409 {
		t.Fatalf("expected 409 for stopped VM, got %+v", stopAPI)
	}
}

func TestPVE9WideCharGuardMojibakeForkproxyAndIncuDal(t *testing.T) {
	svc := sampleService("svc-200", "6")
	svc.VMID = 200
	svc.Node = sdk.Node{ID: "node-hk", Name: "hknode1"}
	now := time.Now().UTC()

	// 1. Live VM 200 stdout with ASCII tokens, PVE 9.x Latin-1 double-UTF8 box border, and incusd forkproxy.
	mojibakeSep := string([]rune{0xE2, 0x94, 0x82}) // "│" mangled as Latin-1 runes by PVE Perl JSON
	rawOut := "===DEEP:PROCS===\n" +
		"@@HDR:TOP_PROCS@@\n" +
		"741 1 root 0.9 5.4 incusd /opt/incus/bin/incusd\n" +
		"@@HDR:PROC_EXE@@\n" +
		"[KEY] 200 -> /tmp/.x (deleted)\n" +
		"===DEEP:VIRT===\n" +
		"[incus list -f compact]\n" +
		"NAME " + mojibakeSep + " STATE " + mojibakeSep + " IPV4\n" +
		"u671-ch8yhsqp " + mojibakeSep + " RUNNING " + mojibakeSep + " 10.10.2.162 (eth0)\n" +
		"@@HDR:NS_GUESTS@@\n" +
		"@@NS_SUMMARY@@|5|5\n" +
		"@@NS_BOX@@|1|pid:[4026532380]|13\n" +
		"  2498 2489 1000000 init /sbin/init\n" +
		"@@HDR:GUEST_DIRS@@\n" +
		"@@DIR@@|/var/lib/incus/containers\n" +
		"===DEEP:NET===\n" +
		"@@HDR:NET_NAT@@\n" +
		"--- incus/lxd forkproxy ---\n" +
		"1000000 2811 741 /opt/incus/bin/incusd forkproxy -- 741 4 tcp:[::]:63241 2498 3 tcp:10.10.2.173:22 0644\n" +
		"meta nfproto ipv4 fib daddr type local tcp dport 63241 dnat ip to 10.10.2.173:22\n" +
		"1000000 2950 741 /opt/incus/bin/incusd forkproxy -- 741 4 udp:[::]:33223 2498 3 udp:10.10.2.173:33223 0644\n" +
		"===DEEP:END===\n"

	rec := ParseDeepForensics(svc, "all", "staff:admin", rawOut, now)
	if len(rec.Sections) != 3 {
		t.Fatalf("expected 3 sections, got %d", len(rec.Sections))
	}
	procsContent := rec.Sections[0].Content
	if !strings.Contains(procsContent, "[高占用进程 TOP 35]") || !strings.Contains(procsContent, "[重点] 200 -> /tmp/.x (deleted)") {
		t.Fatalf("PROCS token translation failed:\n%s", procsContent)
	}
	virtContent := rec.Sections[1].Content
	for _, want := range []string{"NAME │ STATE │ IPV4", "[子 PID 命名空间进程]", "共发现 5 个独立子 PID 命名空间（显示前 5 个）：", "容器 #1 | pid:[4026532380] | 进程数 13", "目录 /var/lib/incus/containers:"} {
		if !strings.Contains(virtContent, want) {
			t.Fatalf("VIRT translation/mojibake fix missing %q:\n%s", want, virtContent)
		}
	}
	if strings.Contains(virtContent, mojibakeSep) {
		t.Fatalf("Latin-1 mojibake was not decoded:\n%s", virtContent)
	}
	if len(rec.NATDecoded) != 2 {
		t.Fatalf("expected 2 deduplicated NAT rules (forkproxy+nft merged), got %d: %v", len(rec.NATDecoded), rec.NATDecoded)
	}
	if !strings.Contains(rec.NATDecoded[0], "TCP 63241") || !strings.Contains(rec.NATDecoded[0], "(SSH)") {
		t.Fatalf("unexpected decoded forkproxy rule: %v", rec.NATDecoded)
	}

	// 2. Context deadline exceeded on /agent/exec -> guest_qga_timeout + IP scrubbed.
	errExecDeadline := errors.New(`QGA 实时取证失败：proxmox: POST /nodes/hknode1/qemu/200/agent/exec: Post "https://198.51.100.10:8006/api2/json/nodes/hknode1/qemu/200/agent/exec": context deadline exceeded`)
	dExec := DiagnoseDeepForensicsError(svc, nil, "all", errExecDeadline, now)
	if dExec.Kind != "guest_qga_timeout" || !dExec.MotherNodeReachable {
		t.Fatalf("expected guest_qga_timeout with MotherNodeReachable=true, got %+v", dExec)
	}
	if strings.Contains(dExec.RawError, "198.51.100.10") || strings.Contains(dExec.ShortNotice, "198.51.100.10") {
		t.Fatalf("dedicated-line IP leaked in dExec: %+v", dExec)
	}

	// 3. True TCP dial failure -> node_unreachable + MotherNodeReachable=false + IP scrubbed.
	errDial := errors.New(`proxmox: POST /nodes/hknode1/qemu/200/agent/exec: dial tcp 198.51.100.10:8006: i/o timeout`)
	dDial := DiagnoseDeepForensicsError(svc, nil, "all", errDial, now)
	if dDial.Kind != "node_unreachable" || dDial.MotherNodeReachable {
		t.Fatalf("expected node_unreachable with MotherNodeReachable=false, got %+v", dDial)
	}
	if strings.Contains(dDial.RawError, "198.51.100.10") || strings.Contains(dDial.ShortNotice, "198.51.100.10") {
		t.Fatalf("dedicated-line IP leaked in dDial: %+v", dDial)
	}

	// 4. incudal-agent / /etc/incudal-agent triggers RESELL_PANEL_DETECTED + plain IncuDal explanation.
	incudalProbe := `===SEC:META===
Linux 5.15.0-208-generic x86_64
NPROC=1
LDPRELOAD=EMPTY
===SEC:VIRT===
DEV_KVM=1
===SEC:PANELS===
PANEL=/etc/incudal-agent
===SEC:NS_GUESTS===
CHILD_NS_COUNT=0
===SEC:PROCS===
---SUSPECT---
652 /usr/local/bin/incudal-agent -config /etc/incudal-agent/config.yaml
===SEC:NETDEV===
eth0
===SEC:NAT===
IPFWD=1
===SEC:SOCK===
SYNSENT=0
===SEC:END===`
	snap, err := ParseGuestProbe(incudalProbe)
	if err != nil {
		t.Fatalf("parse incudal probe: %v", err)
	}
	rep := AnalyzeService(svc, "ubuntu", snap, nil, nil, nil, parseSettings(nil), now)
	if !hasRule(rep.Findings, "RESELL_PANEL_DETECTED") {
		t.Fatalf("expected RESELL_PANEL_DETECTED for incudal-agent, got %+v", rep.Findings)
	}
	_, bullets, _ := ExplainReportPlainly(rep)
	joined := strings.Join(bullets, "\n")
	if !strings.Contains(joined, "IncuDal") {
		t.Fatalf("expected IncuDal plain explanation, got:\n%s", joined)
	}
}

func inspectWasmSections(wasm []byte) (importMods []string, exports map[string]bool, err error) {
	exports = map[string]bool{}
	pos := 8
	readULEB := func() (uint64, error) {
		var result uint64
		var shift uint
		for {
			if pos >= len(wasm) {
				return 0, io.ErrUnexpectedEOF
			}
			b := wasm[pos]
			pos++
			result |= uint64(b&0x7f) << shift
			if b&0x80 == 0 {
				return result, nil
			}
			shift += 7
		}
	}
	readName := func() (string, error) {
		n, err := readULEB()
		if err != nil || pos+int(n) > len(wasm) {
			return "", errors.New("invalid wasm name")
		}
		s := string(wasm[pos : pos+int(n)])
		pos += int(n)
		return s, nil
	}
	seenMod := map[string]bool{}
	for pos < len(wasm) {
		secID := wasm[pos]
		pos++
		secLen, err := readULEB()
		if err != nil {
			return nil, nil, err
		}
		secEnd := pos + int(secLen)
		if secEnd > len(wasm) {
			return nil, nil, errors.New("truncated wasm section")
		}
		switch secID {
		case 2: // Import section
			cnt, err := readULEB()
			if err != nil {
				return nil, nil, err
			}
			for i := uint64(0); i < cnt; i++ {
				mod, err := readName()
				if err != nil {
					return nil, nil, err
				}
				if _, err := readName(); err != nil {
					return nil, nil, err
				}
				if !seenMod[mod] {
					seenMod[mod] = true
					importMods = append(importMods, mod)
				}
				if pos >= secEnd {
					return nil, nil, errors.New("truncated import desc")
				}
				kind := wasm[pos]
				pos++
				switch kind {
				case 0: // func
					_, _ = readULEB()
				case 1: // table
					pos++ // elemtype
					flags, _ := readULEB()
					_, _ = readULEB()
					if flags&1 != 0 {
						_, _ = readULEB()
					}
				case 2: // mem
					flags, _ := readULEB()
					_, _ = readULEB()
					if flags&1 != 0 {
						_, _ = readULEB()
					}
				case 3: // global
					pos += 2
				}
			}
		case 7: // Export section
			cnt, err := readULEB()
			if err != nil {
				return nil, nil, err
			}
			for i := uint64(0); i < cnt; i++ {
				name, err := readName()
				if err != nil {
					return nil, nil, err
				}
				if pos >= secEnd {
					return nil, nil, errors.New("truncated export desc")
				}
				pos++ // kind
				if _, err := readULEB(); err != nil {
					return nil, nil, err
				}
				exports[name] = true
			}
		}
		pos = secEnd
	}
	return importMods, exports, nil
}
