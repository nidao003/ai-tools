package store

import (
	"testing"
	"time"

	"github.com/nidao003/ai-tools/core/internal/probe"
)

func TestStoreCacheHistoryAndDrift(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open in-memory store: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	item := &probe.IPIntel{
		IP:          "198.51.100.1",
		ASN:         "AS7922",
		ASNType:     "isp",
		Country:     "US",
		CountryName: "United States",
	}
	if err := st.SaveIntelCache(item, 12*time.Hour, now); err != nil {
		t.Fatalf("save cache: %v", err)
	}
	got, ok := st.GetCachedIntel("198.51.100.1", now.Add(1*time.Hour))
	if !ok || !got.FromCache || got.Country != "US" {
		t.Fatalf("expected cache hit, got ok=%v, val=%+v", ok, got)
	}
	if _, ok := st.GetCachedIntel("198.51.100.1", now.Add(13*time.Hour)); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}

	report := &probe.FullDiagnosticReport{
		Timestamp:    now,
		ProxyMode:    "system",
		ProxyAddr:    "http://127.0.0.1:7890",
		ProxyChannel: probe.ChannelResult{IPv4: "198.51.100.1", Trace: &probe.TraceInfo{IP: "198.51.100.1", Loc: "US"}},
		Intel:        item,
		AIPlatforms: []probe.AIPlatformCheck{
			{Platform: "claude", ExitIP: "198.51.100.1", ExitCountry: "US", WebStatus: "ok", APIStatus: "ok"},
		},
		ScoreReport: probe.ScoreReport{Score: 95, Level: "safe"},
	}
	runID, err := st.SaveProbeRun("manual", report)
	if err != nil || runID <= 0 {
		t.Fatalf("save probe run failed: id=%d err=%v", runID, err)
	}
	history, err := st.ListHistory(10)
	if err != nil || len(history) != 1 || len(history[0].Platforms) != 1 {
		t.Fatalf("unexpected history: %+v err=%v", history, err)
	}

	if err := st.RecordDriftEvent(DriftEvent{
		Scope:       "main",
		PrevIP:      "198.51.100.1",
		PrevCountry: "US",
		NewIP:       "203.0.113.9",
		NewCountry:  "JP",
		EventType:   "country_drift",
	}); err != nil {
		t.Fatalf("record drift: %v", err)
	}
	drifts, err := st.ListDriftEvents(10)
	if err != nil || len(drifts) != 1 || drifts[0].EventType != "country_drift" {
		t.Fatalf("unexpected drifts: %+v err=%v", drifts, err)
	}
}
