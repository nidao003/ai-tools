package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nidao003/ai-tools/core/internal/probe"
)

type OptionalKeys struct {
	AbuseIPDBKey string
	IPQSKey      string
}

type Aggregator struct {
	Client *http.Client
}

func NewAggregator(client *http.Client) *Aggregator {
	return &Aggregator{Client: client}
}

// FetchIntel queries my.ippure.com, ipapi.is, ipinfo.io, and ip-api.com concurrently, then optionally AbuseIPDB / IPQS.
func (a *Aggregator) FetchIntel(ctx context.Context, ip string, keys OptionalKeys) (*probe.IPIntel, error) {
	if strings.TrimSpace(ip) == "" {
		return nil, fmt.Errorf("empty ip")
	}

	result := &probe.IPIntel{
		IP:        ip,
		ASNType:   "unknown",
		Sources:   make(map[string]probe.GeoSourceSnapshot),
		FetchedAt: time.Now().UTC().Format(time.RFC3339),
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. my.ippure.com/v1/info (direct IPPure native/fraudScore/broadcast intelligence for current exit)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if data, snap, err := a.fetchIPPure(ctx); err == nil {
			mu.Lock()
			result.Sources["ippure.com"] = snap
			result.FraudScore = &data.FraudScore
			resFlag := data.IsResidential
			bcFlag := data.IsBroadcast
			result.IsResidential = &resFlag
			result.IsBroadcast = &bcFlag
			if data.IsResidential {
				result.ASNType = "isp"
			} else {
				result.IsDatacenter = true
				if result.ASNType == "unknown" {
					result.ASNType = "hosting"
				}
			}
			if result.ASN == "" && snap.ASN != "" {
				result.ASN = snap.ASN
			}
			if result.ASOrg == "" && snap.ASOrg != "" {
				result.ASOrg = snap.ASOrg
			}
			if result.Country == "" {
				result.Country = snap.Country
				result.CountryName = snap.CountryName
				result.Region = snap.Region
				result.City = snap.City
				result.Timezone = snap.Timezone
			}
			mu.Unlock()
		}
	}()

	// 2. ipapi.is (threat + ASN type source)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if data, snap, err := a.fetchIPApiIs(ctx, ip); err == nil {
			mu.Lock()
			result.Sources["ipapi.is"] = snap
			if data.IsDatacenter {
				result.IsDatacenter = true
			}
			result.IsProxy = result.IsProxy || data.IsProxy
			result.IsVPN = result.IsVPN || data.IsVPN
			result.IsTor = result.IsTor || data.IsTor
			result.IsAbuser = result.IsAbuser || data.IsAbuser
			if data.ASN != "" {
				result.ASN = data.ASN
			}
			if data.ASOrg != "" {
				result.ASOrg = data.ASOrg
			}
			if data.ASNType != "" && data.ASNType != "unknown" {
				result.ASNType = data.ASNType
			}
			if result.Country == "" {
				result.Country = snap.Country
				result.CountryName = snap.CountryName
				result.Region = snap.Region
				result.City = snap.City
				result.Timezone = snap.Timezone
			}
			mu.Unlock()
		}
	}()

	// 3. ipinfo.io (cross-check country / org / timezone)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if snap, err := a.fetchIPInfo(ctx, ip); err == nil {
			mu.Lock()
			result.Sources["ipinfo.io"] = snap
			if result.Country == "" {
				result.Country = snap.Country
				result.Region = snap.Region
				result.City = snap.City
				result.Timezone = snap.Timezone
			}
			if result.ASN == "" {
				result.ASN = snap.ASN
			}
			if result.ASOrg == "" {
				result.ASOrg = snap.ASOrg
			}
			mu.Unlock()
		}
	}()

	// 4. ip-api.com (cross-check geo + hosting/proxy flags + ASN fallback)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if snap, hosting, proxyFlag, err := a.fetchIPApiCom(ctx, ip); err == nil {
			mu.Lock()
			result.Sources["ip-api.com"] = snap
			if hosting {
				result.IsDatacenter = true
				if result.ASNType == "unknown" {
					result.ASNType = "hosting"
				}
			}
			if proxyFlag {
				result.IsProxy = true
			}
			if result.ASN == "" {
				result.ASN = snap.ASN
			}
			if result.ASOrg == "" {
				result.ASOrg = snap.ASOrg
			}
			if result.CountryName == "" {
				result.CountryName = snap.CountryName
			}
			if result.Country == "" {
				result.Country = snap.Country
				result.Region = snap.Region
				result.City = snap.City
				result.Timezone = snap.Timezone
			}
			mu.Unlock()
		}
	}()

	// 5. Optional AbuseIPDB
	if strings.TrimSpace(keys.AbuseIPDBKey) != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if score, err := a.fetchAbuseIPDB(ctx, ip, strings.TrimSpace(keys.AbuseIPDBKey)); err == nil {
				mu.Lock()
				result.AbuseScore = &score
				if score >= 25 {
					result.IsAbuser = true
				}
				mu.Unlock()
			}
		}()
	}

	// 6. Optional IPQualityScore
	if strings.TrimSpace(keys.IPQSKey) != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if fraud, isProxy, isVPN, err := a.fetchIPQS(ctx, ip, strings.TrimSpace(keys.IPQSKey)); err == nil {
				mu.Lock()
				result.FraudScore = &fraud
				if isProxy {
					result.IsProxy = true
				}
				if isVPN {
					result.IsVPN = true
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	if len(result.Sources) == 0 {
		return nil, fmt.Errorf("all IP intelligence sources failed for %s", ip)
	}

	result.GeoMismatch = DetectGeoMismatch(result.Sources)
	return result, nil
}

// DetectGeoMismatch checks whether different geolocation databases report different country codes for the same IP.
func DetectGeoMismatch(sources map[string]probe.GeoSourceSnapshot) bool {
	seen := make(map[string]struct{})
	for _, s := range sources {
		c := strings.ToUpper(strings.TrimSpace(s.Country))
		if c != "" {
			seen[c] = struct{}{}
		}
	}
	return len(seen) > 1
}

type ipPureData struct {
	FraudScore    int
	IsResidential bool
	IsBroadcast   bool
}

func (a *Aggregator) fetchIPPure(ctx context.Context) (ipPureData, probe.GeoSourceSnapshot, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://my.ippure.com/v1/info", nil)
	req.Header.Set("User-Agent", probe.DefaultBrowserUA)
	resp, err := a.Client.Do(req)
	if err != nil {
		return ipPureData{}, probe.GeoSourceSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return ipPureData{}, probe.GeoSourceSnapshot{}, fmt.Errorf("ippure HTTP %d", resp.StatusCode)
	}
	var payload struct {
		IP             string `json:"ip"`
		ASN            int    `json:"asn"`
		ASOrganization string `json:"asOrganization"`
		Country        string `json:"country"`
		CountryCode    string `json:"countryCode"`
		Region         string `json:"region"`
		City           string `json:"city"`
		Timezone       string `json:"timezone"`
		FraudScore     int    `json:"fraudScore"`
		IsResidential  bool   `json:"isResidential"`
		IsBroadcast    bool   `json:"isBroadcast"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return ipPureData{}, probe.GeoSourceSnapshot{}, err
	}
	asnStr := ""
	if payload.ASN > 0 {
		asnStr = "AS" + strconv.Itoa(payload.ASN)
	}
	return ipPureData{
			FraudScore:    payload.FraudScore,
			IsResidential: payload.IsResidential,
			IsBroadcast:   payload.IsBroadcast,
		}, probe.GeoSourceSnapshot{
			Source:      "ippure.com",
			Country:     strings.ToUpper(payload.CountryCode),
			CountryName: payload.Country,
			Region:      payload.Region,
			City:        payload.City,
			ASN:         asnStr,
			ASOrg:       payload.ASOrganization,
			Timezone:    payload.Timezone,
		}, nil
}

type ipApiIsData struct {
	ASN          string
	ASOrg        string
	ASNType      string
	IsDatacenter bool
	IsProxy      bool
	IsVPN        bool
	IsTor        bool
	IsAbuser     bool
}

func (a *Aggregator) fetchIPApiIs(ctx context.Context, ip string) (ipApiIsData, probe.GeoSourceSnapshot, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipapi.is/?q="+ip, nil)
	req.Header.Set("User-Agent", probe.DefaultBrowserUA)
	resp, err := a.Client.Do(req)
	if err != nil {
		return ipApiIsData{}, probe.GeoSourceSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return ipApiIsData{}, probe.GeoSourceSnapshot{}, fmt.Errorf("ipapi.is HTTP %d", resp.StatusCode)
	}

	var payload struct {
		IsDatacenter bool `json:"is_datacenter"`
		IsProxy      bool `json:"is_proxy"`
		IsVPN        bool `json:"is_vpn"`
		IsTor        bool `json:"is_tor"`
		IsAbuser     bool `json:"is_abuser"`
		ASN          struct {
			ASN  int    `json:"asn"`
			Org  string `json:"org"`
			Type string `json:"type"`
		} `json:"asn"`
		Company struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"company"`
		Location struct {
			CountryCode string `json:"country_code"`
			Country     string `json:"country"`
			State       string `json:"state"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&payload); err != nil {
		return ipApiIsData{}, probe.GeoSourceSnapshot{}, err
	}

	asnStr := ""
	if payload.ASN.ASN > 0 {
		asnStr = "AS" + strconv.Itoa(payload.ASN.ASN)
	}
	asOrg := payload.ASN.Org
	if asOrg == "" {
		asOrg = payload.Company.Name
	}
	asnType := strings.ToLower(strings.TrimSpace(payload.ASN.Type))
	if asnType == "" {
		asnType = strings.ToLower(strings.TrimSpace(payload.Company.Type))
	}
	if asnType == "" {
		if payload.IsDatacenter {
			asnType = "hosting"
		} else {
			asnType = "unknown"
		}
	}

	snap := probe.GeoSourceSnapshot{
		Source:      "ipapi.is",
		Country:     strings.ToUpper(payload.Location.CountryCode),
		CountryName: payload.Location.Country,
		Region:      payload.Location.State,
		City:        payload.Location.City,
		ASN:         asnStr,
		ASOrg:       asOrg,
		Timezone:    payload.Location.Timezone,
	}
	data := ipApiIsData{
		ASN:          asnStr,
		ASOrg:        asOrg,
		ASNType:      asnType,
		IsDatacenter: payload.IsDatacenter,
		IsProxy:      payload.IsProxy,
		IsVPN:        payload.IsVPN,
		IsTor:        payload.IsTor,
		IsAbuser:     payload.IsAbuser,
	}
	return data, snap, nil
}

func (a *Aggregator) fetchIPInfo(ctx context.Context, ip string) (probe.GeoSourceSnapshot, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/"+ip+"/json", nil)
	req.Header.Set("User-Agent", probe.DefaultBrowserUA)
	resp, err := a.Client.Do(req)
	if err != nil {
		return probe.GeoSourceSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return probe.GeoSourceSnapshot{}, fmt.Errorf("ipinfo.io HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Country  string `json:"country"`
		Region   string `json:"region"`
		City     string `json:"city"`
		Org      string `json:"org"`
		Timezone string `json:"timezone"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return probe.GeoSourceSnapshot{}, err
	}

	asn, org := splitASNOrg(payload.Org)
	return probe.GeoSourceSnapshot{
		Source:   "ipinfo.io",
		Country:  strings.ToUpper(payload.Country),
		Region:   payload.Region,
		City:     payload.City,
		ASN:      asn,
		ASOrg:    org,
		Timezone: payload.Timezone,
	}, nil
}

func (a *Aggregator) fetchIPApiCom(ctx context.Context, ip string) (probe.GeoSourceSnapshot, bool, bool, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/"+ip+"?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,proxy,hosting", nil)
	req.Header.Set("User-Agent", probe.DefaultBrowserUA)
	resp, err := a.Client.Do(req)
	if err != nil {
		return probe.GeoSourceSnapshot{}, false, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return probe.GeoSourceSnapshot{}, false, false, fmt.Errorf("ip-api.com HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		Timezone    string `json:"timezone"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Proxy       bool   `json:"proxy"`
		Hosting     bool   `json:"hosting"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return probe.GeoSourceSnapshot{}, false, false, err
	}
	if payload.Status != "success" {
		return probe.GeoSourceSnapshot{}, false, false, fmt.Errorf("ip-api status %s", payload.Status)
	}
	asn, _ := splitASNOrg(payload.AS)
	org := payload.Org
	if org == "" {
		org = payload.ISP
	}
	return probe.GeoSourceSnapshot{
		Source:      "ip-api.com",
		Country:     strings.ToUpper(payload.CountryCode),
		CountryName: payload.Country,
		Region:      payload.RegionName,
		City:        payload.City,
		ASN:         asn,
		ASOrg:       org,
		Timezone:    payload.Timezone,
	}, payload.Hosting, payload.Proxy, nil
}

func (a *Aggregator) fetchAbuseIPDB(ctx context.Context, ip, key string) (int, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.abuseipdb.com/api/v2/check?ipAddress="+ip+"&maxAgeInDays=90", nil)
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	resp, err := a.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("abuseipdb HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Data struct {
			AbuseConfidenceScore int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return 0, err
	}
	return payload.Data.AbuseConfidenceScore, nil
}

func (a *Aggregator) fetchIPQS(ctx context.Context, ip, key string) (int, bool, bool, error) {
	u := fmt.Sprintf("https://ipqualityscore.com/api/json/ip/%s/%s?strictness=1", key, ip)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := a.Client.Do(req)
	if err != nil {
		return 0, false, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, false, false, fmt.Errorf("ipqs HTTP %d", resp.StatusCode)
	}
	var payload struct {
		FraudScore int  `json:"fraud_score"`
		Proxy      bool `json:"proxy"`
		VPN        bool `json:"vpn"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&payload); err != nil {
		return 0, false, false, err
	}
	return payload.FraudScore, payload.Proxy, payload.VPN, nil
}

func splitASNOrg(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	parts := strings.SplitN(s, " ", 2)
	if len(parts) == 2 && strings.HasPrefix(strings.ToUpper(parts[0]), "AS") {
		return strings.ToUpper(parts[0]), strings.TrimSpace(parts[1])
	}
	return "", s
}
