package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nidao003/ai-tools/core/internal/config"
	"github.com/nidao003/ai-tools/core/internal/probe"
	"github.com/nidao003/ai-tools/core/internal/store"
)

func TestServerEndpointsAndChromiumMerge(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Config{
		AuthToken: "secret-123",
		CacheTTL:  time.Hour,
	}
	srv := New(cfg, st)
	handler := srv.Handler()

	// Health requires no token
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("health failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// Protected endpoint without token -> 401
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}

	// Protected endpoint with token -> 200
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req.Header.Set("Authorization", "Bearer secret-123")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("settings with token failed: code=%d", rr.Code)
	}

	// Seed a probe run and test /api/probe/chromium merge & rescore
	runID, err := st.SaveProbeRun("manual", &probe.FullDiagnosticReport{
		Timestamp: time.Now().UTC(),
		AIPlatforms: []probe.AIPlatformCheck{
			{Platform: "claude", WebStatus: "ok", APIStatus: "ok", Source: "go_probe"},
		},
		ScoreReport: probe.ScoreReport{Score: 100, Level: "safe"},
	})
	if err != nil {
		t.Fatal(err)
	}

	mergeBody, _ := json.Marshal(chromiumMergeRequest{
		RunID: runID,
		Browser: &probe.BrowserSignals{
			WebRTCLeak:       true,
			TimezoneMismatch: true,
		},
		Platforms: []probe.AIPlatformCheck{
			{Platform: "claude", WebStatus: "challenge", Notes: "Turnstile detected in Chromium"},
		},
	})
	mReq := httptest.NewRequest(http.MethodPost, "/api/probe/chromium", bytes.NewReader(mergeBody))
	mReq.Header.Set("Authorization", "Bearer secret-123")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, mReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("chromium merge failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	var updated probe.FullDiagnosticReport
	if err := json.NewDecoder(rr.Body).Decode(&updated); err != nil {
		t.Fatal(err)
	}
	// Deductions: ai_cf_challenge (-15) + webrtc_leak (-20) + timezone_mismatch (-10) = 55
	if updated.ScoreReport.Score != 55 || updated.ScoreReport.Level != "caution" {
		t.Fatalf("expected score 55 caution, got %+v", updated.ScoreReport)
	}
	if updated.AIPlatforms[0].Source != "chromium_probe" || updated.AIPlatforms[0].WebStatus != "challenge" {
		t.Fatalf("expected chromium override on claude, got %+v", updated.AIPlatforms[0])
	}
}
