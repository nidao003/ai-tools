package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ParseCloudflareTrace parses plain-text /cdn-cgi/trace responses into a structured TraceInfo.
func ParseCloudflareTrace(body string) TraceInfo {
	raw := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.Index(line, "=")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		raw[k] = v
	}
	return TraceInfo{
		IP:   raw["ip"],
		Loc:  raw["loc"],
		Colo: raw["colo"],
		Warp: raw["warp"],
		TLS:  raw["tls"],
		HTTP: raw["http"],
		Raw:  raw,
	}
}

func ProbeTrace(ctx context.Context, client *http.Client, traceURL string) (TraceInfo, int64, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return TraceInfo{}, 0, err
	}
	req.Header.Set("User-Agent", DefaultBrowserUA)

	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return TraceInfo{}, latency, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return TraceInfo{}, latency, err
	}
	if resp.StatusCode >= 400 {
		return TraceInfo{}, latency, fmt.Errorf("trace HTTP %d", resp.StatusCode)
	}
	info := ParseCloudflareTrace(string(body))
	if info.IP == "" {
		return TraceInfo{}, latency, fmt.Errorf("trace response missing ip field")
	}
	return info, latency, nil
}

func ProbeIPify(ctx context.Context, client *http.Client, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", DefaultBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("ipify status %d", resp.StatusCode)
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.IP), nil
}

func ProbeChannel(ctx context.Context, mode, proxyAddr string, timeout time.Duration) ChannelResult {
	res := ChannelResult{
		Mode:      mode,
		ProxyUsed: proxyAddr,
	}

	v4Client, err := BuildHTTPClient(proxyAddr, timeout, "ipv4")
	if err != nil {
		res.Error = err.Error()
		return res
	}
	trace, latency, err := ProbeTrace(ctx, v4Client, "https://one.one.one.one/cdn-cgi/trace")
	res.LatencyMs = latency
	if err != nil {
		// Fallback to ipify over ipv4 if Cloudflare trace is unreachable.
		ip, ipErr := ProbeIPify(ctx, v4Client, "https://api4.ipify.org?format=json")
		if ipErr != nil {
			res.Error = fmt.Sprintf("trace: %v; ipify: %v", err, ipErr)
			return res
		}
		res.IPv4 = ip
	} else {
		res.Trace = &trace
		if strings.Contains(trace.IP, ":") {
			res.IPv6 = trace.IP
		} else {
			res.IPv4 = trace.IP
		}
	}

	// Best-effort IPv6 probe with short timeout so non-IPv6 networks fail fast.
	v6Ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if v6Client, v6Err := BuildHTTPClient(proxyAddr, 3*time.Second, "ipv6"); v6Err == nil {
		if ip6, err := ProbeIPify(v6Ctx, v6Client, "https://api6.ipify.org?format=json"); err == nil && strings.Contains(ip6, ":") {
			res.IPv6 = ip6
		}
	}

	return res
}
