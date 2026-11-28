package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nidao003/ai-tools/core/internal/config"
	"github.com/nidao003/ai-tools/core/internal/intel"
	"github.com/nidao003/ai-tools/core/internal/probe"
	"github.com/nidao003/ai-tools/core/internal/scorer"
	"github.com/nidao003/ai-tools/core/internal/store"
)

type Server struct {
	cfg   config.Config
	store *store.Store

	mu          sync.Mutex
	lastWatchIP string
	lastWatchCC string
	sseClients  map[chan []byte]struct{}
}

func New(cfg config.Config, st *store.Store) *Server {
	return &Server{
		cfg:        cfg,
		store:      st,
		sseClients: make(map[chan []byte]struct{}),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/probe", s.withAuth(s.handleProbe))
	mux.HandleFunc("/api/probe/light", s.withAuth(s.handleLightProbe))
	mux.HandleFunc("/api/probe/chromium", s.withAuth(s.handleChromiumMerge))
	mux.HandleFunc("/api/history", s.withAuth(s.handleHistory))
	mux.HandleFunc("/api/drifts", s.withAuth(s.handleDrifts))
	mux.HandleFunc("/api/settings", s.withAuth(s.handleSettings))
	mux.HandleFunc("/api/events", s.withAuth(s.handleSSE))
	return withCORS(mux)
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthToken != "" {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if token == "" {
				token = r.URL.Query().Get("token")
			}
			if token != s.cfg.AuthToken {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"service":     "sentinel-core",
		"systemProxy": config.ResolveSystemProxy(),
		"time":        time.Now().UTC().Format(time.RFC3339),
	})
}

type probeRequest struct {
	ProxyMode    string `json:"proxyMode"` // "system", "manual", "direct"
	ProxyURL     string `json:"proxyUrl"`
	ForceRefresh bool   `json:"forceRefresh"`
	TriggerType  string `json:"triggerType"`
}

func (s *Server) resolveEffectiveProxy(mode, manualURL string) (string, string) {
	if mode == "" {
		settings := s.store.GetSettings()
		mode = settings.ProxyMode
		if manualURL == "" {
			manualURL = settings.ProxyURL
		}
	}
	switch mode {
	case "direct":
		return "direct", ""
	case "manual":
		return "manual", strings.TrimSpace(manualURL)
	default:
		return "system", config.ResolveSystemProxy()
	}
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var req probeRequest
	if r.Method == http.MethodPost && r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	} else {
		req.ProxyMode = r.URL.Query().Get("proxyMode")
		req.ProxyURL = r.URL.Query().Get("proxyUrl")
		req.ForceRefresh = r.URL.Query().Get("forceRefresh") == "true"
	}
	if req.TriggerType == "" {
		req.TriggerType = "manual"
	}

	report, err := s.RunFullProbe(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) RunFullProbe(ctx context.Context, req probeRequest) (*probe.FullDiagnosticReport, error) {
	mode, proxyAddr := s.resolveEffectiveProxy(req.ProxyMode, req.ProxyURL)
	settings := s.store.GetSettings()

	probeCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	var (
		proxyCh  probe.ChannelResult
		directCh probe.ChannelResult
		wg       sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		proxyCh = probe.ProbeChannel(probeCtx, "proxy", proxyAddr, s.cfg.RequestTimeout)
	}()
	go func() {
		defer wg.Done()
		directCh = probe.ProbeChannel(probeCtx, "direct", "", s.cfg.RequestTimeout)
	}()
	wg.Wait()

	proxyClient, err := probe.BuildHTTPClient(proxyAddr, s.cfg.RequestTimeout, "")
	if err != nil {
		return nil, err
	}

	mainIP := proxyCh.IPv4
	if mainIP == "" {
		mainIP = proxyCh.IPv6
	}
	mainCountry := proxyCh.IPv4Country
	if mainCountry == "" && proxyCh.Trace != nil {
		mainCountry = proxyCh.Trace.Loc
	}

	var (
		claudeRes  probe.AIPlatformCheck
		chatgptRes probe.AIPlatformCheck
		geminiRes  probe.AIPlatformCheck
		dnsRes     probe.DNSLeakResult
		ipIntel    *probe.IPIntel
	)

	var wg2 sync.WaitGroup
	wg2.Add(4)
	go func() {
		defer wg2.Done()
		claudeRes = probe.ProbeClaude(probeCtx, proxyClient)
	}()
	go func() {
		defer wg2.Done()
		chatgptRes = probe.ProbeChatGPT(probeCtx, proxyClient)
	}()
	go func() {
		defer wg2.Done()
		geminiRes = probe.ProbeGemini(probeCtx, proxyClient, mainIP, mainCountry, settings.GeminiAPIKey)
	}()
	go func() {
		defer wg2.Done()
		if mainIP != "" {
			now := time.Now().UTC()
			if !req.ForceRefresh {
				if cached, ok := s.store.GetCachedIntel(mainIP, now); ok {
					ipIntel = cached
					return
				}
			}
			agg := intel.NewAggregator(proxyClient)
			fetched, err := agg.FetchIntel(probeCtx, mainIP, intel.OptionalKeys{
				AbuseIPDBKey: settings.AbuseIPDBKey,
				IPQSKey:      settings.IPQSKey,
			})
			if err == nil {
				ipIntel = fetched
				_ = s.store.SaveIntelCache(fetched, s.cfg.CacheTTL, now)
			}
		}
	}()
	wg2.Wait()

	expectedCountryName := ""
	if ipIntel != nil {
		expectedCountryName = ipIntel.CountryName
		if mainCountry == "" {
			mainCountry = ipIntel.Country
		}
		if geminiRes.ExitCountry == "" {
			geminiRes.ExitCountry = ipIntel.Country
		}
	}
	dnsRes = probe.ProbeDNSLeak(probeCtx, proxyClient, expectedCountryName)

	hasTUN := probe.HasFakeIPTUN()
	sameIPv4 := proxyCh.IPv4 != "" && directCh.IPv4 != "" && proxyCh.IPv4 == directCh.IPv4
	sameIPv6 := proxyCh.IPv6 != "" && directCh.IPv6 != "" && proxyCh.IPv6 == directCh.IPv6
	isProxyOrForeignExit := (mainCountry != "" && !strings.EqualFold(mainCountry, "CN")) ||
		(ipIntel != nil && (ipIntel.IsDatacenter || ipIntel.IsProxy || ipIntel.IsVPN))

	tunModeActive := false
	proxyBypassed := false
	if mode != "direct" && proxyAddr != "" && (sameIPv4 || (proxyCh.IPv4 == "" && sameIPv6)) {
		if hasTUN || isProxyOrForeignExit {
			tunModeActive = true
		} else {
			proxyBypassed = true
		}
	}

	ipv6CountryMismatch := proxyCh.IPv6 != "" && proxyCh.IPv6Country != "" && mainCountry != "" && !strings.EqualFold(proxyCh.IPv6Country, mainCountry)
	ipv6Leak := mode != "direct" && proxyAddr != "" && (ipv6CountryMismatch || (sameIPv6 && !tunModeActive && !isProxyOrForeignExit))

	report := &probe.FullDiagnosticReport{
		Timestamp:     time.Now().UTC(),
		ProxyMode:     mode,
		ProxyAddr:     proxyAddr,
		ProxyChannel:  proxyCh,
		DirectChannel: directCh,
		TUNModeActive: tunModeActive,
		ProxyBypassed: proxyBypassed,
		IPv6Leak:      ipv6Leak,
		DNSLeak:       dnsRes,
		Intel:         ipIntel,
		AIPlatforms:   []probe.AIPlatformCheck{claudeRes, chatgptRes, geminiRes},
	}
	report.ScoreReport = scorer.Evaluate(*report)
	_, _ = s.store.SaveProbeRun(req.TriggerType, report)

	s.checkAndBroadcastDrift("main", mainIP, mainCountry, proxyBypassed)
	return report, nil
}

func (s *Server) handleLightProbe(w http.ResponseWriter, r *http.Request) {
	snap := s.RunLightProbe(r.Context(), r.URL.Query().Get("proxyMode"), r.URL.Query().Get("proxyUrl"))
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) RunLightProbe(ctx context.Context, reqMode, reqURL string) probe.LightTraceSnapshot {
	mode, proxyAddr := s.resolveEffectiveProxy(reqMode, reqURL)
	start := time.Now()
	snap := probe.LightTraceSnapshot{
		Timestamp:   time.Now().UTC(),
		ProxyMode:   mode,
		ProxyAddr:   proxyAddr,
		PlatformIPs: make(map[string]probe.TraceInfo),
	}

	proxyClient, err := probe.BuildHTTPClient(proxyAddr, 6*time.Second, "")
	if err != nil {
		snap.Error = err.Error()
		return snap
	}
	directClient, _ := probe.BuildHTTPClient("", 5*time.Second, "ipv4")

	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		if t, _, err := probe.ProbeTrace(ctx, proxyClient, "https://one.one.one.one/cdn-cgi/trace"); err == nil {
			mu.Lock()
			snap.MainIP = t.IP
			snap.MainCountry = t.Loc
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if directClient != nil {
			if t, _, err := probe.ProbeTrace(ctx, directClient, "https://one.one.one.one/cdn-cgi/trace"); err == nil {
				mu.Lock()
				snap.DirectIP = t.IP
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer wg.Done()
		if t, _, err := probe.ProbeTrace(ctx, proxyClient, "https://claude.ai/cdn-cgi/trace"); err == nil {
			mu.Lock()
			snap.PlatformIPs["claude"] = t
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if t, _, err := probe.ProbeTrace(ctx, proxyClient, "https://chatgpt.com/cdn-cgi/trace"); err == nil {
			mu.Lock()
			snap.PlatformIPs["chatgpt"] = t
			mu.Unlock()
		}
	}()
	wg.Wait()

	snap.LatencyMs = time.Since(start).Milliseconds()
	if mode != "direct" && proxyAddr != "" && snap.MainIP != "" && snap.DirectIP != "" && snap.MainIP == snap.DirectIP {
		snap.ProxyBypassed = true
	}

	s.checkAndBroadcastDrift("main", snap.MainIP, snap.MainCountry, snap.ProxyBypassed)
	return snap
}

type chromiumMergeRequest struct {
	RunID     int64                   `json:"runId"`
	Browser   *probe.BrowserSignals   `json:"browser,omitempty"`
	Platforms []probe.AIPlatformCheck `json:"platforms,omitempty"`
}

func (s *Server) handleChromiumMerge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req chromiumMergeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	report, err := s.store.GetProbeRun(req.RunID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	if req.Browser != nil {
		report.Browser = req.Browser
	}
	if len(req.Platforms) > 0 {
		byName := make(map[string]probe.AIPlatformCheck)
		for _, p := range req.Platforms {
			byName[p.Platform] = p
		}
		for i, existing := range report.AIPlatforms {
			if override, ok := byName[existing.Platform]; ok {
				if override.WebStatus != "" {
					report.AIPlatforms[i].WebStatus = override.WebStatus
				}
				if override.HTTPCode != 0 {
					report.AIPlatforms[i].HTTPCode = override.HTTPCode
				}
				if override.Notes != "" {
					report.AIPlatforms[i].Notes = override.Notes
				}
				report.AIPlatforms[i].Source = "chromium_probe"
			}
		}
	}
	report.ScoreReport = scorer.Evaluate(*report)
	_ = s.store.UpdateProbeRun(report)
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	items, err := s.store.ListHistory(30)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleDrifts(w http.ResponseWriter, _ *http.Request) {
	items, err := s.store.ListDriftEvents(50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.GetSettings())
	case http.MethodPost, http.MethodPut:
		var req store.UserSettings
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.store.SaveSettings(req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, s.store.GetSettings())
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan []byte, 16)
	s.mu.Lock()
	s.sseClients[ch] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.sseClients, ch)
		s.mu.Unlock()
		close(ch)
	}()

	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprintf(w, "event: drift\ndata: %s\n\n", msg)
			flusher.Flush()
		}
	}
}

func (s *Server) StartWatcher(ctx context.Context) {
	go func() {
		for {
			settings := s.store.GetSettings()
			interval := time.Duration(settings.WatchIntervalSec) * time.Second
			if interval < 30*time.Second {
				interval = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
				s.RunLightProbe(ctx, "", "")
			}
		}
	}()
}

func (s *Server) checkAndBroadcastDrift(scope, currentIP, currentCC string, proxyBypassed bool) {
	if currentIP == "" {
		return
	}
	s.mu.Lock()
	prevIP := s.lastWatchIP
	prevCC := s.lastWatchCC
	s.lastWatchIP = currentIP
	s.lastWatchCC = currentCC
	clients := make([]chan []byte, 0, len(s.sseClients))
	for ch := range s.sseClients {
		clients = append(clients, ch)
	}
	s.mu.Unlock()

	var evType string
	if proxyBypassed {
		evType = "proxy_bypassed"
	} else if prevIP != "" && prevCC != "" && currentCC != "" && prevCC != currentCC {
		evType = "country_drift"
	} else if prevIP != "" && prevIP != currentIP {
		evType = "ip_changed"
	}

	if evType == "" {
		return
	}

	ev := store.DriftEvent{
		Scope:       scope,
		PrevIP:      prevIP,
		PrevCountry: prevCC,
		NewIP:       currentIP,
		NewCountry:  currentCC,
		EventType:   evType,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	_ = s.store.RecordDriftEvent(ev)

	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}
	for _, ch := range clients {
		select {
		case ch <- payload:
		default:
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
