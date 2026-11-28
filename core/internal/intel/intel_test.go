package intel

import (
	"testing"

	"github.com/nidao003/ai-tools/core/internal/probe"
)

func TestDetectGeoMismatch(t *testing.T) {
	same := map[string]probe.GeoSourceSnapshot{
		"ipapi.is":  {Country: "US"},
		"ipinfo.io": {Country: "us"},
	}
	if DetectGeoMismatch(same) {
		t.Fatal("expected no geo mismatch when countries match case-insensitively")
	}

	diff := map[string]probe.GeoSourceSnapshot{
		"ipapi.is":   {Country: "US"},
		"ip-api.com": {Country: "SG"},
	}
	if !DetectGeoMismatch(diff) {
		t.Fatal("expected geo mismatch when countries differ")
	}
}
