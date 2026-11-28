package probe

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

func ProbeClaude(ctx context.Context, client *http.Client) AIPlatformCheck {
	out := AIPlatformCheck{
		Platform:  "claude",
		WebStatus: "error",
		APIStatus: "error",
		Source:    "go_probe",
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	start := time.Now()
	if trace, _, err := ProbeTrace(ctx, client, "https://claude.ai/cdn-cgi/trace"); err == nil {
		out.ExitIP = trace.IP
		out.ExitCountry = trace.Loc
		out.Colo = trace.Colo
	}

	// Web probe
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://claude.ai/login", nil)
	req.Header.Set("User-Agent", DefaultBrowserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	if resp, err := client.Do(req); err != nil {
		out.Notes = "web err: " + err.Error()
	} else {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()
		out.HTTPCode = resp.StatusCode
		out.WebStatus, out.Notes = ClassifyClaudeWebResponse(resp.StatusCode, resp.Header, resp.Request.URL.String(), string(bodyBytes))
	}

	// API reachability probe (no token spend; expects 401/400/405 when reachable, 403/unsupported when blocked)
	apiReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{}`))
	apiReq.Header.Set("Content-Type", "application/json")
	apiReq.Header.Set("anthropic-version", "2023-06-01")
	if apiResp, err := client.Do(apiReq); err != nil {
		if out.Notes == "" {
			out.Notes = "api err: " + err.Error()
		}
	} else {
		apiBody, _ := io.ReadAll(io.LimitReader(apiResp.Body, 8*1024))
		apiResp.Body.Close()
		out.APIStatus = ClassifyAnthropicAPI(apiResp.StatusCode, string(apiBody))
	}

	out.LatencyMs = time.Since(start).Milliseconds()
	return out
}

func ClassifyClaudeWebResponse(status int, headers http.Header, finalURL, body string) (string, string) {
	lowerBody := strings.ToLower(body)
	lowerURL := strings.ToLower(finalURL)
	cfMitigated := strings.ToLower(headers.Get("cf-mitigated"))

	if strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lowerBody, "app-unavailable") ||
		strings.Contains(lowerBody, "certain countries") ||
		strings.Contains(lowerBody, "not available in your country") {
		return "unsupported_region", "Claude 地区限制页面"
	}
	if cfMitigated == "challenge" || strings.Contains(lowerBody, "cf-turnstile") || strings.Contains(lowerBody, "just a moment...") {
		return "challenge", "触发 Cloudflare 人机质询"
	}
	if status == http.StatusForbidden || status == 1020 || strings.Contains(lowerBody, "error 1020") || strings.Contains(lowerBody, "access denied") {
		return "blocked", "Cloudflare / IP 被拦截 (403)"
	}
	if status >= 200 && status < 400 {
		return "ok", "Web 端可直达"
	}
	return "error", "非预期状态码"
}

func ClassifyAnthropicAPI(status int, body string) string {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "unsupported") || strings.Contains(lower, "country") && status == http.StatusForbidden {
		return "unsupported_region"
	}
	if status == http.StatusForbidden && (strings.Contains(lower, "cloudflare") || strings.Contains(lower, "access denied")) {
		return "blocked"
	}
	if status == http.StatusUnauthorized || status == http.StatusBadRequest || status == http.StatusMethodNotAllowed {
		return "ok"
	}
	if status >= 200 && status < 300 {
		return "ok"
	}
	return "error"
}

func ProbeChatGPT(ctx context.Context, client *http.Client) AIPlatformCheck {
	out := AIPlatformCheck{
		Platform:  "chatgpt",
		WebStatus: "error",
		APIStatus: "error",
		Source:    "go_probe",
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	start := time.Now()
	if trace, _, err := ProbeTrace(ctx, client, "https://chatgpt.com/cdn-cgi/trace"); err == nil {
		out.ExitIP = trace.IP
		out.ExitCountry = trace.Loc
		out.Colo = trace.Colo
	}

	// OpenAI compliance endpoint (classic RegionRestrictionCheck probe)
	compReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.openai.com/compliance/cookie_requirements", nil)
	compReq.Header.Set("User-Agent", DefaultBrowserUA)
	compReq.Header.Set("Accept", "*/*")
	if compResp, err := client.Do(compReq); err != nil {
		out.Notes = "api err: " + err.Error()
	} else {
		compBody, _ := io.ReadAll(io.LimitReader(compResp.Body, 8*1024))
		compResp.Body.Close()
		out.APIStatus, out.Notes = ClassifyOpenAICompliance(compResp.StatusCode, string(compBody))
	}

	// ChatGPT web reachability probe
	webReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://chatgpt.com/", nil)
	webReq.Header.Set("User-Agent", DefaultBrowserUA)
	webReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if webResp, err := client.Do(webReq); err == nil {
		webBody, _ := io.ReadAll(io.LimitReader(webResp.Body, 32*1024))
		webResp.Body.Close()
		out.HTTPCode = webResp.StatusCode
		webStatus, webNote := ClassifyChatGPTWeb(webResp.StatusCode, webResp.Header, string(webBody))
		out.WebStatus = webStatus
		if webNote != "" && out.Notes == "" {
			out.Notes = webNote
		}
	}

	out.LatencyMs = time.Since(start).Milliseconds()
	return out
}

func ClassifyOpenAICompliance(status int, body string) (string, string) {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "unsupported_country") || strings.Contains(lower, "not available in your country") {
		return "unsupported_region", "OpenAI 地区不支持"
	}
	if strings.Contains(lower, "blocked_why_headline") || strings.Contains(lower, "vpn") || (status == http.StatusForbidden && strings.Contains(lower, "access denied")) {
		return "blocked", "OpenAI 封禁当前出口 IP"
	}
	if status == http.StatusOK || status == http.StatusUnauthorized {
		return "ok", "OpenAI 合规接口通过"
	}
	if status == http.StatusForbidden {
		return "blocked", "OpenAI API 返回 403"
	}
	return "error", ""
}

func ClassifyChatGPTWeb(status int, headers http.Header, body string) (string, string) {
	lower := strings.ToLower(body)
	cfMitigated := strings.ToLower(headers.Get("cf-mitigated"))
	if strings.Contains(lower, "unsupported_country") || strings.Contains(lower, "not available in your country") {
		return "unsupported_region", "ChatGPT 网页地区受限"
	}
	if cfMitigated == "challenge" || strings.Contains(lower, "just a moment...") || strings.Contains(lower, "cf-turnstile") {
		return "challenge", "ChatGPT 网页触发 Cloudflare 质询"
	}
	if status == http.StatusForbidden || strings.Contains(lower, "error 1020") || strings.Contains(lower, "access denied") {
		return "blocked", "ChatGPT 网页 403 / 1020 拦截"
	}
	if status >= 200 && status < 400 {
		return "ok", "ChatGPT 网页可达"
	}
	return "error", "ChatGPT 网页异常"
}

func ProbeGemini(ctx context.Context, client *http.Client, fallbackIP, fallbackCountry, optionalAPIKey string) AIPlatformCheck {
	out := AIPlatformCheck{
		Platform:    "gemini",
		ExitIP:      fallbackIP,
		ExitCountry: fallbackCountry,
		WebStatus:   "error",
		APIStatus:   "error",
		Source:      "go_probe",
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	start := time.Now()

	// Check Google Gemini Web
	webReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://gemini.google.com/app", nil)
	webReq.Header.Set("User-Agent", DefaultBrowserUA)
	webReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if webResp, err := client.Do(webReq); err != nil {
		out.Notes = "web err: " + err.Error()
	} else {
		bodyBytes, _ := io.ReadAll(io.LimitReader(webResp.Body, 48*1024))
		webResp.Body.Close()
		out.HTTPCode = webResp.StatusCode
		out.WebStatus, out.Notes = ClassifyGeminiWeb(webResp.StatusCode, webResp.Request.URL.String(), string(bodyBytes))
	}

	// Check Gemini API endpoint (generativelanguage.googleapis.com)
	// Passing a dummy key forces Google's edge to evaluate IP/region eligibility before auth.
	apiKey := strings.TrimSpace(optionalAPIKey)
	if apiKey == "" {
		apiKey = "AIzaSyDummyProbeKey000000000000000000"
	}
	apiURL := "https://generativelanguage.googleapis.com/v1beta/models?key=" + apiKey
	apiReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if apiResp, err := client.Do(apiReq); err == nil {
		apiBody, _ := io.ReadAll(io.LimitReader(apiResp.Body, 8*1024))
		apiResp.Body.Close()
		out.APIStatus = ClassifyGeminiAPI(apiResp.StatusCode, string(apiBody))
	}

	out.LatencyMs = time.Since(start).Milliseconds()
	return out
}

func ClassifyGeminiWeb(status int, finalURL, body string) (string, string) {
	lowerURL := strings.ToLower(finalURL)
	lowerBody := strings.ToLower(body)
	if strings.Contains(lowerURL, "faq") ||
		strings.Contains(lowerBody, "gemini isn't currently supported in your country") ||
		strings.Contains(lowerBody, "not available in your country") ||
		strings.Contains(lowerBody, "unsupported") {
		return "unsupported_region", "Gemini 当前地区不支持"
	}
	if status == http.StatusForbidden || strings.Contains(lowerBody, "unusual traffic") {
		return "blocked", "Google 风控拦截或验证码挑战"
	}
	if status >= 200 && status < 400 {
		return "ok", "Gemini Web 可达"
	}
	return "error", "Gemini Web 状态异常"
}

func ClassifyGeminiAPI(status int, body string) string {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "user location is not supported") {
		return "unsupported_region"
	}
	if status == http.StatusOK {
		return "ok"
	}
	// Missing/invalid key without a location error proves the regional gateway accepted the IP.
	if status == http.StatusForbidden || status == http.StatusUnauthorized || status == http.StatusBadRequest {
		if strings.Contains(lower, "api key") ||
			strings.Contains(lower, "api_key") ||
			strings.Contains(lower, "unregistered callers") {
			return "ok"
		}
		return "blocked"
	}
	return "error"
}
