package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

const DefaultBrowserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"

// BuildHTTPClient builds an HTTP client configured for direct or proxy transport and optional IPv4/IPv6 pinning.
func BuildHTTPClient(proxyAddr string, timeout time.Duration, ipFamily string) (*http.Client, error) {
	network := "tcp"
	switch strings.ToLower(strings.TrimSpace(ipFamily)) {
	case "ipv4", "v4", "tcp4":
		network = "tcp4"
	case "ipv6", "v6", "tcp6":
		network = "tcp6"
	}

	baseDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}

	transport := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return baseDialer.DialContext(ctx, network, addr)
		},
	}

	proxyAddr = strings.TrimSpace(proxyAddr)
	if proxyAddr != "" && !strings.EqualFold(proxyAddr, "direct") {
		parsed, err := url.Parse(proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", proxyAddr, err)
		}
		switch strings.ToLower(parsed.Scheme) {
		case "http", "https":
			transport.Proxy = http.ProxyURL(parsed)
		case "socks5", "socks5h":
			var auth *proxy.Auth
			if parsed.User != nil {
				password, _ := parsed.User.Password()
				auth = &proxy.Auth{
					User:     parsed.User.Username(),
					Password: password,
				}
			}
			socksDialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, baseDialer)
			if err != nil {
				return nil, fmt.Errorf("create socks5 dialer: %w", err)
			}
			if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
				transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
					return ctxDialer.DialContext(ctx, network, addr)
				}
			} else {
				transport.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
					return socksDialer.Dial(network, addr)
				}
			}
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q (expected http, https, or socks5)", parsed.Scheme)
		}
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}
