package probe

import (
	"net/http"
	"testing"
)

func TestParseCloudflareTrace(t *testing.T) {
	sample := `fl=202f40
h=claude.ai
ip=198.51.100.42
ts=1717000000.123
colo=SJC
loc=US
warp=off
tls=TLSv1.3
http=http/2
`
	tr := ParseCloudflareTrace(sample)
	if tr.IP != "198.51.100.42" || tr.Loc != "US" || tr.Colo != "SJC" || tr.Warp != "off" {
		t.Fatalf("unexpected trace parsed: %+v", tr)
	}
}

func TestPlatformClassifiers(t *testing.T) {
	hChallenge := http.Header{}
	hChallenge.Set("cf-mitigated", "challenge")
	st, _ := ClassifyClaudeWebResponse(403, hChallenge, "https://claude.ai/login", "Just a moment...")
	if st != "challenge" {
		t.Fatalf("expected challenge, got %s", st)
	}

	st, _ = ClassifyClaudeWebResponse(200, http.Header{}, "https://claude.ai/app-unavailable-in-region", "not available in your country")
	if st != "unsupported_region" {
		t.Fatalf("expected unsupported_region, got %s", st)
	}

	apiSt, _ := ClassifyOpenAICompliance(403, `{"error":"unsupported_country"}`)
	if apiSt != "unsupported_region" {
		t.Fatalf("expected unsupported_region, got %s", apiSt)
	}

	apiSt, _ = ClassifyOpenAICompliance(200, `{"cookie_required":true}`)
	if apiSt != "ok" {
		t.Fatalf("expected ok, got %s", apiSt)
	}

	gemSt := ClassifyGeminiAPI(400, `{"error":{"message":"User location is not supported for the API use."}}`)
	if gemSt != "unsupported_region" {
		t.Fatalf("expected unsupported_region, got %s", gemSt)
	}

	gemSt = ClassifyGeminiAPI(403, `{"error":{"message":"Method doesn't allow unregistered callers (callers without established identity). Please use API Key"}}`)
	if gemSt != "ok" {
		t.Fatalf("expected ok when only missing API key, got %s", gemSt)
	}

	gemSt = ClassifyGeminiAPI(400, `{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}`)
	if gemSt != "ok" {
		t.Fatalf("expected ok when dummy key reaches regional gateway, got %s", gemSt)
	}
}
