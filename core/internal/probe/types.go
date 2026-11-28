package probe

import "time"

type TraceInfo struct {
	IP   string            `json:"ip"`
	Loc  string            `json:"loc"`
	Colo string            `json:"colo"`
	Warp string            `json:"warp"`
	TLS  string            `json:"tls"`
	HTTP string            `json:"http"`
	Raw  map[string]string `json:"raw,omitempty"`
}

type ChannelResult struct {
	Mode        string     `json:"mode"` // "proxy" or "direct"
	ProxyUsed   string     `json:"proxyUsed,omitempty"`
	IPv4        string     `json:"ipv4,omitempty"`
	IPv6        string     `json:"ipv6,omitempty"`
	IPv4Country string     `json:"ipv4Country,omitempty"`
	IPv6Country string     `json:"ipv6Country,omitempty"`
	Trace       *TraceInfo `json:"trace,omitempty"`
	LatencyMs   int64      `json:"latencyMs"`
	Error       string     `json:"error,omitempty"`
}

type AIPlatformCheck struct {
	Platform    string `json:"platform"` // "claude", "chatgpt", "gemini"
	ExitIP      string `json:"exitIp,omitempty"`
	ExitCountry string `json:"exitCountry,omitempty"`
	Colo        string `json:"colo,omitempty"`
	WebStatus   string `json:"webStatus"` // "ok", "challenge", "blocked", "unsupported_region", "error"
	APIStatus   string `json:"apiStatus"` // "ok", "blocked", "unsupported_region", "auth_required", "error"
	HTTPCode    int    `json:"httpCode,omitempty"`
	LatencyMs   int64  `json:"latencyMs"`
	Notes       string `json:"notes,omitempty"`
	Source      string `json:"source"` // "go_probe" or "chromium_probe"
	CheckedAt   string `json:"checkedAt"`
}

type DNSLeakResult struct {
	DNSIP       string `json:"dnsIp,omitempty"`
	DNSGeo      string `json:"dnsGeo,omitempty"`
	EDNSIP      string `json:"ednsIp,omitempty"`
	EDNSGeo     string `json:"ednsGeo,omitempty"`
	Leaked      bool   `json:"leaked"`
	Status      string `json:"status"` // "clean", "leak_suspected", "error"
	Description string `json:"description"`
}

type GeoSourceSnapshot struct {
	Source      string `json:"source"`
	Country     string `json:"country"`
	CountryName string `json:"countryName,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ASN         string `json:"asn,omitempty"`
	ASOrg       string `json:"asOrg,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
}

type IPIntel struct {
	IP            string                       `json:"ip"`
	ASN           string                       `json:"asn"`
	ASOrg         string                       `json:"asOrg"`
	ASNType       string                       `json:"asnType"` // "isp", "hosting", "business", "education", "unknown"
	Country       string                       `json:"country"`
	CountryName   string                       `json:"countryName"`
	Region        string                       `json:"region"`
	City          string                       `json:"city"`
	Timezone      string                       `json:"timezone"`
	IsDatacenter  bool                         `json:"isDatacenter"`
	IsProxy       bool                         `json:"isProxy"`
	IsVPN         bool                         `json:"isVpn"`
	IsTor         bool                         `json:"isTor"`
	IsAbuser      bool                         `json:"isAbuser"`
	IsResidential *bool                        `json:"isResidential,omitempty"`
	IsBroadcast   *bool                        `json:"isBroadcast,omitempty"`
	GeoMismatch   bool                         `json:"geoMismatch"`
	AbuseScore    *int                         `json:"abuseScore,omitempty"`
	FraudScore    *int                         `json:"fraudScore,omitempty"`
	Sources       map[string]GeoSourceSnapshot `json:"sources"`
	FromCache     bool                         `json:"fromCache"`
	FetchedAt     string                       `json:"fetchedAt"`
}

type ScoreDeduction struct {
	Code   string `json:"code"`
	Label  string `json:"label"`
	Delta  int    `json:"delta"` // negative integer
	Reason string `json:"reason"`
}

type ScoreReport struct {
	Score      int              `json:"score"`
	Level      string           `json:"level"` // "safe", "caution", "high_risk"
	Summary    string           `json:"summary"`
	Deductions []ScoreDeduction `json:"deductions"`
}

type BrowserSignals struct {
	WebRTCLeak       bool     `json:"webrtcLeak"`
	WebRTCIPs        []string `json:"webrtcIps,omitempty"`
	Timezone         string   `json:"timezone,omitempty"`
	Language         string   `json:"language,omitempty"`
	TimezoneMismatch bool     `json:"timezoneMismatch"`
	Notes            string   `json:"notes,omitempty"`
}

type FullDiagnosticReport struct {
	RunID         int64             `json:"runId"`
	Timestamp     time.Time         `json:"timestamp"`
	ProxyMode     string            `json:"proxyMode"`
	ProxyAddr     string            `json:"proxyAddr"`
	ProxyChannel  ChannelResult     `json:"proxyChannel"`
	DirectChannel ChannelResult     `json:"directChannel"`
	TUNModeActive bool              `json:"tunModeActive"`
	ProxyBypassed bool              `json:"proxyBypassed"`
	IPv6Leak      bool              `json:"ipv6Leak"`
	DNSLeak       DNSLeakResult     `json:"dnsLeak"`
	Intel         *IPIntel          `json:"intel,omitempty"`
	AIPlatforms   []AIPlatformCheck `json:"aiPlatforms"`
	Browser       *BrowserSignals   `json:"browser,omitempty"`
	ScoreReport   ScoreReport       `json:"scoreReport"`
}

type LightTraceSnapshot struct {
	Timestamp     time.Time            `json:"timestamp"`
	ProxyMode     string               `json:"proxyMode"`
	ProxyAddr     string               `json:"proxyAddr"`
	MainIP        string               `json:"mainIp"`
	MainCountry   string               `json:"mainCountry"`
	DirectIP      string               `json:"directIp"`
	ProxyBypassed bool                 `json:"proxyBypassed"`
	PlatformIPs   map[string]TraceInfo `json:"platformIps"`
	LatencyMs     int64                `json:"latencyMs"`
	Error         string               `json:"error,omitempty"`
}
