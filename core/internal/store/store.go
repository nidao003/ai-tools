package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nidao003/ai-tools/core/internal/probe"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type HistoryItem struct {
	RunID       int64                     `json:"runId"`
	Timestamp   string                    `json:"timestamp"`
	ProxyMode   string                    `json:"proxyMode"`
	ProxyAddr   string                    `json:"proxyAddr"`
	MainIP      string                    `json:"mainIp"`
	MainCountry string                    `json:"mainCountry"`
	Score       int                       `json:"score"`
	RiskLevel   string                    `json:"riskLevel"`
	Platforms   []probe.AIPlatformCheck   `json:"platforms"`
}

type DriftEvent struct {
	ID          int64  `json:"id"`
	Scope       string `json:"scope"`
	PrevIP      string `json:"prevIp"`
	PrevCountry string `json:"prevCountry"`
	NewIP       string `json:"newIp"`
	NewCountry  string `json:"newCountry"`
	EventType   string `json:"eventType"`
	CreatedAt   string `json:"createdAt"`
}

type UserSettings struct {
	ProxyMode           string `json:"proxyMode"` // "system", "manual", "direct"
	ProxyURL            string `json:"proxyUrl"`
	WatchIntervalSec    int    `json:"watchIntervalSec"`
	NotifyOnDrift       bool   `json:"notifyOnDrift"`
	AbuseIPDBKey        string `json:"abuseIpdbKey,omitempty"`
	IPQSKey             string `json:"ipqsKey,omitempty"`
	GeminiAPIKey        string `json:"geminiApiKey,omitempty"`
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS ip_intel_cache (
	ip TEXT PRIMARY KEY,
	payload_json TEXT NOT NULL,
	fetched_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS probe_runs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	trigger_type TEXT NOT NULL,
	proxy_mode TEXT NOT NULL,
	proxy_addr TEXT NOT NULL,
	main_ip TEXT NOT NULL,
	main_country TEXT NOT NULL,
	overall_score INTEGER NOT NULL,
	risk_level TEXT NOT NULL,
	report_json TEXT NOT NULL,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_platform_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL,
	platform TEXT NOT NULL,
	exit_ip TEXT NOT NULL,
	exit_country TEXT NOT NULL,
	colo TEXT NOT NULL,
	web_status TEXT NOT NULL,
	api_status TEXT NOT NULL,
	latency_ms INTEGER NOT NULL,
	detail_json TEXT NOT NULL,
	FOREIGN KEY(run_id) REFERENCES probe_runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ip_drift_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scope TEXT NOT NULL,
	prev_ip TEXT NOT NULL,
	prev_country TEXT NOT NULL,
	new_ip TEXT NOT NULL,
	new_country TEXT NOT NULL,
	event_type TEXT NOT NULL,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) GetCachedIntel(ip string, now time.Time) (*probe.IPIntel, bool) {
	var payload string
	var expires time.Time
	err := s.db.QueryRow(`SELECT payload_json, expires_at FROM ip_intel_cache WHERE ip = ?`, ip).Scan(&payload, &expires)
	if err != nil {
		return nil, false
	}
	if now.After(expires) {
		return nil, false
	}
	var out probe.IPIntel
	if err := json.Unmarshal([]byte(payload), &out); err != nil {
		return nil, false
	}
	out.FromCache = true
	return &out, true
}

func (s *Store) SaveIntelCache(intel *probe.IPIntel, ttl time.Duration, now time.Time) error {
	if intel == nil || intel.IP == "" {
		return nil
	}
	raw, err := json.Marshal(intel)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO ip_intel_cache (ip, payload_json, fetched_at, expires_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(ip) DO UPDATE SET payload_json = excluded.payload_json, fetched_at = excluded.fetched_at, expires_at = excluded.expires_at
`, intel.IP, string(raw), now.UTC(), now.UTC().Add(ttl))
	return err
}

func (s *Store) SaveProbeRun(triggerType string, report *probe.FullDiagnosticReport) (int64, error) {
	mainIP := report.ProxyChannel.IPv4
	if mainIP == "" {
		mainIP = report.ProxyChannel.IPv6
	}
	mainCountry := ""
	if report.ProxyChannel.Trace != nil {
		mainCountry = report.ProxyChannel.Trace.Loc
	}
	if mainCountry == "" && report.Intel != nil {
		mainCountry = report.Intel.Country
	}

	raw, err := json.Marshal(report)
	if err != nil {
		return 0, err
	}

	res, err := s.db.Exec(`
INSERT INTO probe_runs (trigger_type, proxy_mode, proxy_addr, main_ip, main_country, overall_score, risk_level, report_json, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`, triggerType, report.ProxyMode, report.ProxyAddr, mainIP, mainCountry, report.ScoreReport.Score, report.ScoreReport.Level, string(raw), report.Timestamp.UTC())
	if err != nil {
		return 0, err
	}
	runID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	report.RunID = runID

	for _, p := range report.AIPlatforms {
		pRaw, _ := json.Marshal(p)
		_, _ = s.db.Exec(`
INSERT INTO ai_platform_results (run_id, platform, exit_ip, exit_country, colo, web_status, api_status, latency_ms, detail_json)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`, runID, p.Platform, p.ExitIP, p.ExitCountry, p.Colo, p.WebStatus, p.APIStatus, p.LatencyMs, string(pRaw))
	}

	return runID, nil
}

func (s *Store) UpdateProbeRun(report *probe.FullDiagnosticReport) error {
	if report.RunID <= 0 {
		return nil
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
UPDATE probe_runs SET overall_score = ?, risk_level = ?, report_json = ? WHERE id = ?
`, report.ScoreReport.Score, report.ScoreReport.Level, string(raw), report.RunID)
	return err
}

func (s *Store) GetProbeRun(runID int64) (*probe.FullDiagnosticReport, error) {
	var raw string
	err := s.db.QueryRow(`SELECT report_json FROM probe_runs WHERE id = ?`, runID).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var report probe.FullDiagnosticReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, err
	}
	return &report, nil
}

func (s *Store) ListHistory(limit int) ([]HistoryItem, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.Query(`
SELECT id, created_at, proxy_mode, proxy_addr, main_ip, main_country, overall_score, risk_level
FROM probe_runs
ORDER BY id DESC
LIMIT ?
`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HistoryItem
	for rows.Next() {
		var item HistoryItem
		var ts time.Time
		if err := rows.Scan(&item.RunID, &ts, &item.ProxyMode, &item.ProxyAddr, &item.MainIP, &item.MainCountry, &item.Score, &item.RiskLevel); err != nil {
			return nil, err
		}
		item.Timestamp = ts.UTC().Format(time.RFC3339)
		out = append(out, item)
	}
	for i := range out {
		pRows, err := s.db.Query(`SELECT detail_json FROM ai_platform_results WHERE run_id = ?`, out[i].RunID)
		if err != nil {
			continue
		}
		for pRows.Next() {
			var detail string
			if err := pRows.Scan(&detail); err == nil {
				var p probe.AIPlatformCheck
				if json.Unmarshal([]byte(detail), &p) == nil {
					out[i].Platforms = append(out[i].Platforms, p)
				}
			}
		}
		pRows.Close()
	}
	return out, nil
}

func (s *Store) RecordDriftEvent(ev DriftEvent) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`
INSERT INTO ip_drift_events (scope, prev_ip, prev_country, new_ip, new_country, event_type, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`, ev.Scope, ev.PrevIP, ev.PrevCountry, ev.NewIP, ev.NewCountry, ev.EventType, now)
	return err
}

func (s *Store) ListDriftEvents(limit int) ([]DriftEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`
SELECT id, scope, prev_ip, prev_country, new_ip, new_country, event_type, created_at
FROM ip_drift_events
ORDER BY id DESC
LIMIT ?
`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DriftEvent
	for rows.Next() {
		var ev DriftEvent
		var ts time.Time
		if err := rows.Scan(&ev.ID, &ev.Scope, &ev.PrevIP, &ev.PrevCountry, &ev.NewIP, &ev.NewCountry, &ev.EventType, &ts); err != nil {
			return nil, err
		}
		ev.CreatedAt = ts.UTC().Format(time.RFC3339)
		out = append(out, ev)
	}
	return out, nil
}

func (s *Store) GetSettings() UserSettings {
	defaults := UserSettings{
		ProxyMode:        "system",
		WatchIntervalSec: 180,
		NotifyOnDrift:    true,
	}
	var raw string
	err := s.db.QueryRow(`SELECT value FROM app_settings WHERE key = 'user_settings'`).Scan(&raw)
	if err != nil {
		return defaults
	}
	if err := json.Unmarshal([]byte(raw), &defaults); err != nil {
		return defaults
	}
	if defaults.WatchIntervalSec <= 0 {
		defaults.WatchIntervalSec = 180
	}
	if defaults.ProxyMode == "" {
		defaults.ProxyMode = "system"
	}
	return defaults
}

func (s *Store) SaveSettings(settings UserSettings) error {
	if settings.WatchIntervalSec <= 0 {
		settings.WatchIntervalSec = 180
	}
	if settings.ProxyMode == "" {
		settings.ProxyMode = "system"
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO app_settings (key, value) VALUES ('user_settings', ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value
`, string(raw))
	return err
}
