package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr     string
	DBPath         string
	AuthToken      string
	CacheTTL       time.Duration
	RequestTimeout time.Duration
}

type ProxyConfig struct {
	Mode     string `json:"mode"`     // "system", "manual", "direct"
	ProxyURL string `json:"proxyUrl"` // used when mode == "manual"
}

func DefaultConfig() Config {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	dbPath := os.Getenv("SENTINEL_DB_PATH")
	if dbPath == "" {
		dbPath = filepath.Join(home, ".ai-tools", "sentinel.db")
	}
	addr := os.Getenv("SENTINEL_ADDR")
	if addr == "" {
		addr = "127.0.0.1:17890"
	}
	return Config{
		ListenAddr:     addr,
		DBPath:         dbPath,
		AuthToken:      os.Getenv("SENTINEL_TOKEN"),
		CacheTTL:       12 * time.Hour,
		RequestTimeout: 8 * time.Second,
	}
}

// ResolveSystemProxy inspects macOS scutil --proxy first, then falls back to environment variables.
func ResolveSystemProxy() string {
	out, err := exec.Command("scutil", "--proxy").Output()
	if err == nil {
		if proxy := ParseScutilProxy(string(out)); proxy != "" {
			return proxy
		}
	}
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

// ParseScutilProxy parses macOS `scutil --proxy` output and prefers HTTPS -> HTTP -> SOCKS5.
func ParseScutilProxy(raw string) string {
	fields := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		fields[k] = v
	}

	buildURL := func(enableKey, hostKey, portKey, scheme string) string {
		if fields[enableKey] != "1" {
			return ""
		}
		host := fields[hostKey]
		port, err := strconv.Atoi(fields[portKey])
		if host == "" || err != nil || port <= 0 {
			return ""
		}
		return scheme + "://" + host + ":" + strconv.Itoa(port)
	}

	if u := buildURL("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "http"); u != "" {
		return u
	}
	if u := buildURL("HTTPEnable", "HTTPProxy", "HTTPPort", "http"); u != "" {
		return u
	}
	if u := buildURL("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "socks5"); u != "" {
		return u
	}
	return ""
}
