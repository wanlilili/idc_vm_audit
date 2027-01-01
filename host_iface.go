package main

import (
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

// GuestExecReply captures the normalized stdout/stderr/exit status of one
// guest.exec host call.
type GuestExecReply struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Exited   bool
}

// HostBridge isolates all platform host calls so unit/integration tests can
// inject a deterministic fake host without WASM runtime dependencies.
type HostBridge interface {
	// KV & locks
	KVGet(key string) (value string, found bool, err error)
	KVSetTTL(key, value string, ttlSec int) error
	KVDelete(key string) error
	KVListPage(prefix, cursor string, limit int) (keys []string, nextCursor string, hasMore bool, err error)
	KVBatchGet(keys []string) (map[string]string, error)
	LockAcquire(lockKey string, ttlSec int) (acquired bool, ownerToken string, fenceToken int64, err error)
	LockRelease(lockKey, ownerToken string) (bool, error)

	// Inventory / catalog reads
	GetService(id string) (*sdk.Service, error)
	ListServices(status, query string, limit, offset int) ([]sdk.Service, int, error)
	ListNodes() ([]sdk.Node, error)
	ListTemplates() ([]sdk.Template, error)

	// Inspection & control
	GuestExec(serviceID, command string, timeoutSec int) (GuestExecReply, error)
	ServiceMetrics(serviceID string) (*sdk.MetricsResult, error)
	ServicePower(serviceID, command string) error

	// Async jobs & schedules
	JobEnqueue(kind string, payload map[string]any, serviceID, idempotencyKey string, runAfterSec, maxAttempts, timeoutSec int) (string, error)
	JobGet(id string) (*sdk.Job, error)
	JobList(status string, limit, offset int) ([]sdk.Job, int, error)
	JobProgress(percent int, stage, logLine string) error
	JobCancel(id string) (bool, error)
	ScheduleUpsert(key, cron, timezone, serviceID string, payload map[string]any, enabled bool) (*sdk.Schedule, error)
	ScheduleDelete(key string) (bool, error)
	ScheduleList(limit, offset int) ([]sdk.Schedule, error)

	// Alerts, audit & logging
	NotifyStaffAlert(channel, title, body, topicTitle string) (map[string]any, error)
	NotifyStaffAlertStatus() (map[string]any, error)
	AuditWrite(action, targetType, targetID, detail, result string) error
	Log(level, message string)

	// Clock
	Now() time.Time
}

var host HostBridge = noopHost{}

type noopHost struct{}

func (noopHost) KVGet(string) (string, bool, error)                  { return "", false, nil }
func (noopHost) KVSetTTL(string, string, int) error                  { return nil }
func (noopHost) KVDelete(string) error                               { return nil }
func (noopHost) KVListPage(string, string, int) ([]string, string, bool, error) {
	return nil, "", false, nil
}
func (noopHost) KVBatchGet([]string) (map[string]string, error) { return map[string]string{}, nil }
func (noopHost) LockAcquire(string, int) (bool, string, int64, error) {
	return true, "noop", 1, nil
}
func (noopHost) LockRelease(string, string) (bool, error)          { return true, nil }
func (noopHost) GetService(string) (*sdk.Service, error)           { return nil, nil }
func (noopHost) ListServices(string, string, int, int) ([]sdk.Service, int, error) {
	return nil, 0, nil
}
func (noopHost) ListNodes() ([]sdk.Node, error)         { return nil, nil }
func (noopHost) ListTemplates() ([]sdk.Template, error) { return nil, nil }
func (noopHost) GuestExec(string, string, int) (GuestExecReply, error) {
	return GuestExecReply{}, nil
}
func (noopHost) ServiceMetrics(string) (*sdk.MetricsResult, error) { return nil, nil }
func (noopHost) ServicePower(string, string) error                 { return nil }
func (noopHost) JobEnqueue(string, map[string]any, string, string, int, int, int) (string, error) {
	return "", nil
}
func (noopHost) JobGet(string) (*sdk.Job, error)                  { return nil, nil }
func (noopHost) JobList(string, int, int) ([]sdk.Job, int, error) { return nil, 0, nil }
func (noopHost) JobProgress(int, string, string) error            { return nil }
func (noopHost) JobCancel(string) (bool, error)                   { return false, nil }
func (noopHost) ScheduleUpsert(string, string, string, string, map[string]any, bool) (*sdk.Schedule, error) {
	return nil, nil
}
func (noopHost) ScheduleDelete(string) (bool, error)           { return false, nil }
func (noopHost) ScheduleList(int, int) ([]sdk.Schedule, error) { return nil, nil }
func (noopHost) NotifyStaffAlert(string, string, string, string) (map[string]any, error) {
	return map[string]any{}, nil
}
func (noopHost) NotifyStaffAlertStatus() (map[string]any, error) { return map[string]any{}, nil }
func (noopHost) AuditWrite(string, string, string, string, string) error {
	return nil
}
func (noopHost) Log(string, string) {}
func (noopHost) Now() time.Time     { return time.Now().UTC() }
