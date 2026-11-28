package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func randomHex16() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ProbeDNSLeak queries a randomized subdomain on edns.ip-api.com to inspect which recursive DNS resolver is observed.
func ProbeDNSLeak(ctx context.Context, client *http.Client, expectedCountryName string) DNSLeakResult {
	endpoint := fmt.Sprintf("http://%s.edns.ip-api.com/json", randomHex16())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return DNSLeakResult{Status: "error", Description: err.Error()}
	}
	req.Header.Set("User-Agent", DefaultBrowserUA)

	resp, err := client.Do(req)
	if err != nil {
		return DNSLeakResult{Status: "error", Description: "DNS 探针请求失败: " + err.Error()}
	}
	defer resp.Body.Close()

	var payload struct {
		DNS struct {
			IP  string `json:"ip"`
			Geo string `json:"geo"`
		} `json:"dns"`
		EDNS struct {
			IP  string `json:"ip"`
			Geo string `json:"geo"`
		} `json:"edns"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8*1024)).Decode(&payload); err != nil {
		return DNSLeakResult{Status: "error", Description: "DNS 响应解析失败: " + err.Error()}
	}

	res := DNSLeakResult{
		DNSIP:   payload.DNS.IP,
		DNSGeo:  payload.DNS.Geo,
		EDNSIP:  payload.EDNS.IP,
		EDNSGeo: payload.EDNS.Geo,
		Status:  "clean",
	}

	lowerGeo := strings.ToLower(payload.DNS.Geo)
	if strings.Contains(lowerGeo, "china") && !strings.EqualFold(expectedCountryName, "China") {
		res.Leaked = true
		res.Status = "leak_suspected"
		res.Description = fmt.Sprintf("疑似 DNS 泄漏：解析器归属 %s (%s)，与当前代理出口不一致", payload.DNS.Geo, payload.DNS.IP)
		return res
	}
	if expectedCountryName != "" && payload.DNS.Geo != "" && !strings.Contains(lowerGeo, strings.ToLower(expectedCountryName)) {
		// Note: Global Anycast DNS (e.g. Cloudflare / Google 8.8.8.8) is common on clean proxies, so treat as informational unless China leak.
		res.Description = fmt.Sprintf("递归 DNS: %s (%s)", payload.DNS.IP, payload.DNS.Geo)
		return res
	}

	res.Description = fmt.Sprintf("DNS 解析正常: %s (%s)", payload.DNS.IP, payload.DNS.Geo)
	return res
}
