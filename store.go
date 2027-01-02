package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	prefixSummary        = "sum:"
	prefixReport         = "report:"
	prefixWhitelist      = "wl:"
	prefixCooldown       = "cooldown:alert:"
	prefixJobState       = "job_state:"
	prefixDeepForensics  = "deep:"
	keyFleetStats        = "stats:latest"
	keyRecentIncidents   = "incidents:recent"
	keySchemaVersion     = "meta:schema_version"
	schemaVersionCurrent = "1.0.2"

	maxRecentIncidents = 60
	maxReportBytes     = 48 << 10
	maxIncidentsBytes  = 32 << 10
	maxBatchGetKeys    = 100
)

func kvSetJSON(key string, v any, ttlSec int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return host.KVSetTTL(key, string(b), ttlSec)
}

func kvGetJSON(key string, out any) (bool, error) {
	raw, ok, err := host.KVGet(key)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return false, err
	}
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		return false, err
	}
	return true, nil
}

func kvListAllKeys(prefix string) ([]string, error) {
	var all []string
	cursor := ""
	for page := 0; page < 100; page++ {
		keys, next, more, err := host.KVListPage(prefix, cursor, 200)
		if err != nil {
			return all, err
		}
		all = append(all, keys...)
		if !more || next == "" || next == cursor {
			break
		}
		cursor = next
	}
	return all, nil
}

func kvBatchGetAll(keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for i := 0; i < len(keys); i += maxBatchGetKeys {
		end := i + maxBatchGetKeys
		if end > len(keys) {
			end = len(keys)
		}
		chunk, err := host.KVBatchGet(keys[i:end])
		if err != nil {
			return out, err
		}
		for k, v := range chunk {
			out[k] = v
		}
	}
	return out, nil
}

// SaveReport persists both the full forensic report and compact fleet summary.
func SaveReport(rep *AuditReport) error {
	if rep == nil || rep.ServiceID == "" {
		return nil
	}
	rep.EngineVer = CurrentEngineVer
	// Preserve existing acknowledgement when risk did not escalate.
	var prev AuditSummary
	if ok, _ := kvGetJSON(prefixSummary+rep.ServiceID, &prev); ok {
		if prev.Acknowledged && severityRank(rep.Severity) <= severityRank(prev.Severity) && rep.RiskScore <= prev.RiskScore {
			rep.Acknowledged = true
			rep.AckBy = prev.AckBy
			rep.AckAt = prev.AckAt
		}
	}

	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if len(b) > maxReportBytes {
		slim := *rep
		slim.RRDSeries = trimMetricsSeries(rep.RRDSeries, 40)
		slim.ProbeSnapshot = nil
		slim.ProbeSummary = clipRunes(rep.ProbeSummary, 4000)
		b, err = json.Marshal(&slim)
		if err != nil {
			return err
		}
	}
	if err := host.KVSetTTL(prefixReport+rep.ServiceID, string(b), 0); err != nil {
		return err
	}
	return kvSetJSON(prefixSummary+rep.ServiceID, &rep.AuditSummary, 0)
}

func SaveSummary(sum *AuditSummary) error {
	if sum == nil || sum.ServiceID == "" {
		return nil
	}
	return kvSetJSON(prefixSummary+sum.ServiceID, sum, 0)
}

func LoadReport(serviceID string) (*AuditReport, bool, error) {
	var rep AuditReport
	ok, err := kvGetJSON(prefixReport+serviceID, &rep)
	if err != nil || !ok {
		return nil, false, err
	}
	return &rep, true, nil
}

func LoadSummary(serviceID string) (*AuditSummary, bool, error) {
	var sum AuditSummary
	ok, err := kvGetJSON(prefixSummary+serviceID, &sum)
	if err != nil || !ok {
		return nil, false, err
	}
	return &sum, true, nil
}

func LoadAllSummaries() ([]AuditSummary, error) {
	keys, err := kvListAllKeys(prefixSummary)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	vals, err := kvBatchGetAll(keys)
	if err != nil {
		return nil, err
	}
	out := make([]AuditSummary, 0, len(vals))
	for _, raw := range vals {
		var s AuditSummary
		if json.Unmarshal([]byte(raw), &s) == nil && s.ServiceID != "" {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out, nil
}

func DeleteServiceRecords(serviceID string) {
	if serviceID == "" {
		return
	}
	_ = host.KVDelete(prefixSummary + serviceID)
	_ = host.KVDelete(prefixReport + serviceID)
	_ = host.KVDelete(prefixWhitelist + serviceID)
	_ = host.KVDelete(prefixCooldown + serviceID)
	_ = host.KVDelete(prefixDeepForensics + serviceID)
}

// Whitelist storage
func SaveWhitelist(wl *WhitelistEntry) error {
	if wl == nil || wl.ServiceID == "" {
		return nil
	}
	return kvSetJSON(prefixWhitelist+wl.ServiceID, wl, 0)
}

func LoadWhitelist(serviceID string) (*WhitelistEntry, error) {
	var wl WhitelistEntry
	ok, err := kvGetJSON(prefixWhitelist+serviceID, &wl)
	if err != nil || !ok {
		return nil, err
	}
	return &wl, nil
}

func DeleteWhitelist(serviceID string) error {
	if serviceID == "" {
		return nil
	}
	return host.KVDelete(prefixWhitelist + serviceID)
}

func LoadAllWhitelists() ([]WhitelistEntry, error) {
	keys, err := kvListAllKeys(prefixWhitelist)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	vals, err := kvBatchGetAll(keys)
	if err != nil {
		return nil, err
	}
	out := make([]WhitelistEntry, 0, len(vals))
	for _, raw := range vals {
		var wl WhitelistEntry
		if json.Unmarshal([]byte(raw), &wl) == nil && wl.ServiceID != "" {
			out = append(out, wl)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

// Incident ring buffer
func LoadIncidents() ([]IncidentRecord, error) {
	var list []IncidentRecord
	_, err := kvGetJSON(keyRecentIncidents, &list)
	return list, err
}

func AppendIncident(rec IncidentRecord) error {
	if rec.Time == "" {
		rec.Time = host.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("%s-%s", rec.Kind, rec.ServiceID)
		if len(rec.ID) > 36 {
			rec.ID = rec.ID[:36]
		}
	}
	rec.Title = clipRunes(rec.Title, 160)
	rec.Detail = clipRunes(rec.Detail, 360)
	list, _ := LoadIncidents()
	next := make([]IncidentRecord, 0, len(list)+1)
	next = append(next, rec)
	next = append(next, list...)
	if len(next) > maxRecentIncidents {
		next = next[:maxRecentIncidents]
	}
	for len(next) > 0 {
		b, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if len(b) <= maxIncidentsBytes {
			return host.KVSetTTL(keyRecentIncidents, string(b), 0)
		}
		next = next[:len(next)-1]
	}
	return host.KVSetTTL(keyRecentIncidents, "[]", 0)
}

func ClearIncidents() error {
	return host.KVSetTTL(keyRecentIncidents, "[]", 0)
}

// Fleet stats & multi-stage job cursor
func LoadFleetStats() FleetStats {
	var st FleetStats
	_, _ = kvGetJSON(keyFleetStats, &st)
	return st
}

func SaveFleetStats(st FleetStats) error {
	return kvSetJSON(keyFleetStats, &st, 0)
}

func LoadFleetScanState(jobID string) (*FleetScanState, bool, error) {
	var st FleetScanState
	ok, err := kvGetJSON(prefixJobState+jobID, &st)
	if err != nil || !ok {
		return nil, false, err
	}
	return &st, true, nil
}

func SaveFleetScanState(st *FleetScanState) error {
	return kvSetJSON(prefixJobState+st.JobID, st, 7200)
}

func DeleteFleetScanState(jobID string) {
	_ = host.KVDelete(prefixJobState + jobID)
}

// Alert cooldown
func AlertInCooldown(serviceID string) bool {
	_, ok, err := host.KVGet(prefixCooldown + serviceID)
	return err == nil && ok
}

func SetAlertCooldown(serviceID, severity string, hours int) {
	if hours <= 0 {
		hours = 12
	}
	_ = host.KVSetTTL(prefixCooldown+serviceID, severity, hours*3600)
}

// ClearAllAlertCooldowns deletes all cooldown:alert:* entries.
func ClearAllAlertCooldowns() error {
	keys, err := kvListAllKeys(prefixCooldown)
	if err != nil {
		return err
	}
	for _, k := range keys {
		_ = host.KVDelete(k)
	}
	return nil
}

// PurgeCachedReportsAndCooldowns deletes all cached summaries, reports, alert
// cooldowns, stats, and recent incidents while preserving whitelists (wl:*).
func PurgeCachedReportsAndCooldowns() (int, error) {
	purged := 0
	for _, pfx := range []string{prefixSummary, prefixReport, prefixCooldown, prefixDeepForensics} {
		keys, err := kvListAllKeys(pfx)
		if err != nil {
			return purged, err
		}
		for _, k := range keys {
			if err := host.KVDelete(k); err == nil && pfx == prefixSummary {
				purged++
			}
		}
	}
	_ = SaveFleetStats(FleetStats{})
	_ = ClearIncidents()
	return purged, nil
}

// EnsureV102Migration runs once after upgrading from <= v1.0.1 to purge stale
// false-positive cached reports and alert cooldowns while preserving whitelists.
func EnsureV102Migration() (int, error) {
	if v, ok, err := host.KVGet(keySchemaVersion); err == nil && ok && v == schemaVersionCurrent {
		return 0, nil
	}
	sums, err := LoadAllSummaries()
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, sm := range sums {
		if sm.EngineVer < CurrentEngineVer {
			_ = host.KVDelete(prefixSummary + sm.ServiceID)
			_ = host.KVDelete(prefixReport + sm.ServiceID)
			_ = host.KVDelete(prefixCooldown + sm.ServiceID)
			purged++
		}
	}
	if purged > 0 {
		_ = ClearAllAlertCooldowns()
		_ = SaveFleetStats(FleetStats{})
		_ = ClearIncidents()
	}
	if err := host.KVSetTTL(keySchemaVersion, schemaVersionCurrent, 0); err != nil {
		return purged, err
	}
	return purged, nil
}

// SaveDeepForensics persists on-demand live QGA forensic evidence for 24 hours.
func SaveDeepForensics(rec *DeepForensicsRecord) error {
	if rec == nil || rec.ServiceID == "" {
		return nil
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if len(b) > maxReportBytes {
		slim := *rec
		slim.Sections = make([]DeepForensicsSection, len(rec.Sections))
		perSec := 8000
		if len(rec.Sections) > 0 {
			perSec = (maxReportBytes - 4096) / len(rec.Sections)
			if perSec < 2000 {
				perSec = 2000
			}
			if perSec > 12000 {
				perSec = 12000
			}
		}
		for i, s := range rec.Sections {
			slim.Sections[i] = DeepForensicsSection{
				Key:     s.Key,
				Title:   s.Title,
				Content: clipRunes(s.Content, perSec),
			}
		}
		b, err = json.Marshal(&slim)
		if err != nil {
			return err
		}
	}
	return host.KVSetTTL(prefixDeepForensics+rec.ServiceID, string(b), 86400)
}

func LoadDeepForensics(serviceID string) (*DeepForensicsRecord, bool, error) {
	var rec DeepForensicsRecord
	ok, err := kvGetJSON(prefixDeepForensics+serviceID, &rec)
	if err != nil || !ok {
		return nil, false, err
	}
	return &rec, true, nil
}

func DeleteDeepForensics(serviceID string) {
	if serviceID == "" {
		return
	}
	_ = host.KVDelete(prefixDeepForensics + serviceID)
}
