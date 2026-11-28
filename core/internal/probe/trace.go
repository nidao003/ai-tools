package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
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

// ProbeChannel checks both IPv4 and IPv6 egress separately so dual-stack proxies don't mask IPv4.
func ProbeChannel(ctx context.Context, mode, proxyAddr string, timeout time.Duration) ChannelResult {
	res := ChannelResult{
		Mode:      mode,
		ProxyUsed: proxyAddr,
	}

	client, err := BuildHTTPClient(proxyAddr, timeout, "")
	if err != nil {
		res.Error = err.Error()
		return res
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(3)

	// 1. Force IPv4 exit via IPv4-only 1.1.1.1 trace -> fallback api4.ipify.org
	go func() {
		defer wg.Done()
		v4Client, _ := BuildHTTPClient(proxyAddr, timeout, "ipv4")
		if v4Client == nil {
			v4Client = client
		}
		if tr, _, err := ProbeTrace(ctx, v4Client, "https://1.1.1.1/cdn-cgi/trace"); err == nil && !strings.Contains(tr.IP, ":") {
			mu.Lock()
			res.IPv4 = tr.IP
			res.IPv4Country = tr.Loc
			if res.Trace == nil {
				res.Trace = &tr
			}
			mu.Unlock()
			return
		}
		if ip4, err := ProbeIPify(ctx, v4Client, "https://api4.ipify.org?format=json"); err == nil && !strings.Contains(ip4, ":") {
			mu.Lock()
			res.IPv4 = ip4
			mu.Unlock()
		}
	}()

	// 2. General trace (captures default route & Cloudflare colo)
	go func() {
		defer wg.Done()
		tr, latency, err := ProbeTrace(ctx, client, "https://one.one.one.one/cdn-cgi/trace")
		mu.Lock()
		res.LatencyMs = latency
		if err != nil {
			res.Error = err.Error()
		} else {
			res.Trace = &tr
			if strings.Contains(tr.IP, ":") {
				res.IPv6 = tr.IP
				res.IPv6Country = tr.Loc
			} else if res.IPv4 == "" {
				res.IPv4 = tr.IP
				res.IPv4Country = tr.Loc
			}
		}
		mu.Unlock()
	}()

	// 3. Explicit IPv6 probe (short timeout)
	go func() {
		defer wg.Done()
		v6Ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer cancel()
		v6Client, v6Err := BuildHTTPClient(proxyAddr, 3500*time.Millisecond, "ipv6")
		if v6Err != nil {
			return
		}
		if tr6, _, err := ProbeTrace(v6Ctx, v6Client, "https://[2606:4700:4700::1111]/cdn-cgi/trace"); err == nil && strings.Contains(tr6.IP, ":") {
			mu.Lock()
			res.IPv6 = tr6.IP
			res.IPv6Country = tr6.Loc
			mu.Unlock()
			return
		}
		if ip6, err := ProbeIPify(v6Ctx, v6Client, "https://api6.ipify.org?format=json"); err == nil && strings.Contains(ip6, ":") {
			mu.Lock()
			res.IPv6 = ip6
			mu.Unlock()
		}
	}()

	wg.Wait()
	return res
}

// HasFakeIPTUN checks whether a local TUN interface (e.g. Clash/Surge 198.18.0.0/16) is active.
func HasFakeIPTUN() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				ip4 := ipNet.IP.To4()
				if ip4 != nil && ip4[0] == 198 && ip4[1] == 18 {
					return true
				}
			}
		}
	}
	return false
}
