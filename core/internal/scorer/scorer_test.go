package scorer

import (
	"testing"

	"github.com/nidao003/ai-tools/core/internal/probe"
)

func TestEvaluate(t *testing.T) {
	clean := probe.FullDiagnosticReport{
		Intel: &probe.IPIntel{
			ASN:     "AS7922",
			ASOrg:   "Comcast",
			ASNType: "isp",
			Country: "US",
		},
		AIPlatforms: []probe.AIPlatformCheck{
			{Platform: "claude", WebStatus: "ok", APIStatus: "ok"},
			{Platform: "chatgpt", WebStatus: "ok", APIStatus: "ok"},
			{Platform: "gemini", WebStatus: "ok", APIStatus: "ok"},
		},
	}
	res := Evaluate(clean)
	if res.Score != 100 || res.Level != "safe" || len(res.Deductions) != 0 {
		t.Fatalf("expected 100/safe/no deductions, got %+v", res)
	}

	risky := probe.FullDiagnosticReport{
		ProxyBypassed: true,
		DNSLeak:       probe.DNSLeakResult{Leaked: true, Description: "DNS leaked"},
		Intel: &probe.IPIntel{
			ASN:          "AS16509",
			ASOrg:        "Amazon AWS",
			ASNType:      "hosting",
			IsDatacenter: true,
			IsProxy:      true,
		},
		AIPlatforms: []probe.AIPlatformCheck{
			{Platform: "claude", WebStatus: "challenge"},
		},
		Browser: &probe.BrowserSignals{
			WebRTCLeak:       true,
			TimezoneMismatch: true,
		},
	}
	bad := Evaluate(risky)
	if bad.Score != 0 || bad.Level != "high_risk" || len(bad.Deductions) < 5 {
		t.Fatalf("expected clamped 0 / high_risk, got %+v", bad)
	}
}
