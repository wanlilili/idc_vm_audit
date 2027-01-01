//go:build wasip1

package main

import (
	"errors"
	"time"

	sdk "github.com/wanlilili/idc_vm_audit/pkg/pluginsdk"
)

func init() {
	host = wasmHost{}
	sdk.Serve(handle)
}

func main() {}

type wasmHost struct{}

func (wasmHost) KVGet(key string) (string, bool, error) {
	return sdk.KVGet(key)
}

func (wasmHost) KVSetTTL(key, value string, ttlSec int) error {
	return sdk.KVSetTTL(key, value, ttlSec)
}

func (wasmHost) KVDelete(key string) error {
	return sdk.KVDelete(key)
}

func (wasmHost) KVListPage(prefix, cursor string, limit int) ([]string, string, bool, error) {
	return sdk.KVListPage(prefix, cursor, limit)
}

func (wasmHost) KVBatchGet(keys []string) (map[string]string, error) {
	return sdk.KVBatchGet(keys)
}

func (wasmHost) LockAcquire(lockKey string, ttlSec int) (bool, string, int64, error) {
	return sdk.LockAcquire(lockKey, ttlSec)
}

func (wasmHost) LockRelease(lockKey, ownerToken string) (bool, error) {
	return sdk.LockRelease(lockKey, ownerToken)
}

func (wasmHost) GetService(id string) (*sdk.Service, error) {
	svc, err := sdk.GetService(id)
	if err == nil && svc == nil {
		return nil, errors.New("no such service")
	}
	return svc, err
}

func (wasmHost) ListServices(status, query string, limit, offset int) ([]sdk.Service, int, error) {
	return sdk.ListServices(status, query, limit, offset)
}

func (wasmHost) ListNodes() ([]sdk.Node, error) {
	return sdk.ListNodes()
}

func (wasmHost) ListTemplates() ([]sdk.Template, error) {
	return sdk.TemplatesList()
}

func (wasmHost) GuestExec(serviceID, command string, timeoutSec int) (GuestExecReply, error) {
	r, err := sdk.Call(&sdk.HostCall{
		Op:         sdk.OpGuestExec,
		ServiceID:  serviceID,
		Command:    command,
		TimeoutSec: timeoutSec,
	})
	if err != nil {
		return GuestExecReply{}, err
	}
	rep := GuestExecReply{
		Stdout: r.GuestOutput,
		Exited: true,
	}
	if r.Data != nil {
		if s, ok := r.Data["stdout"].(string); ok {
			rep.Stdout = s
		}
		if s, ok := r.Data["stderr"].(string); ok {
			rep.Stderr = s
		}
		if ex, ok := r.Data["exited"].(bool); ok {
			rep.Exited = ex
		}
		switch code := r.Data["exit_code"].(type) {
		case float64:
			rep.ExitCode = int(code)
		case int:
			rep.ExitCode = code
		case int64:
			rep.ExitCode = int(code)
		}
	}
	return rep, nil
}

func (wasmHost) ServiceMetrics(serviceID string) (*sdk.MetricsResult, error) {
	r, err := sdk.Call(&sdk.HostCall{
		Op:        sdk.OpServiceMetrics,
		ServiceID: serviceID,
	})
	if err != nil {
		return nil, err
	}
	return r.Metrics, nil
}

func (wasmHost) ServicePower(serviceID, command string) error {
	_, err := sdk.Call(&sdk.HostCall{
		Op:        sdk.OpServicePower,
		ServiceID: serviceID,
		Command:   command,
	})
	return err
}

func (wasmHost) JobEnqueue(kind string, payload map[string]any, serviceID, idempotencyKey string, runAfterSec, maxAttempts, timeoutSec int) (string, error) {
	return sdk.JobEnqueue(kind, payload, serviceID, idempotencyKey, runAfterSec, maxAttempts, timeoutSec)
}

func (wasmHost) JobGet(id string) (*sdk.Job, error) {
	return sdk.JobGet(id)
}

func (wasmHost) JobList(status string, limit, offset int) ([]sdk.Job, int, error) {
	return sdk.JobList(status, limit, offset)
}

func (wasmHost) JobProgress(percent int, stage, logLine string) error {
	return sdk.JobProgress(percent, stage, logLine)
}

func (wasmHost) JobCancel(id string) (bool, error) {
	return sdk.JobCancel(id)
}

func (wasmHost) ScheduleUpsert(key, cron, timezone, serviceID string, payload map[string]any, enabled bool) (*sdk.Schedule, error) {
	return sdk.ScheduleUpsert(key, cron, timezone, serviceID, payload, enabled)
}

func (wasmHost) ScheduleDelete(key string) (bool, error) {
	return sdk.ScheduleDelete(key)
}

func (wasmHost) ScheduleList(limit, offset int) ([]sdk.Schedule, error) {
	return sdk.ScheduleList(limit, offset)
}

func (wasmHost) NotifyStaffAlert(channel, title, body, topicTitle string) (map[string]any, error) {
	return sdk.NotifyStaffAlert(channel, title, body, topicTitle)
}

func (wasmHost) NotifyStaffAlertStatus() (map[string]any, error) {
	return sdk.NotifyStaffAlertStatus()
}

func (wasmHost) AuditWrite(action, targetType, targetID, detail, result string) error {
	return sdk.AuditWrite(action, targetType, targetID, detail, result)
}

func (wasmHost) Log(level, message string) {
	sdk.Log(level, message)
}

func (wasmHost) Now() time.Time {
	return time.Now().UTC()
}
