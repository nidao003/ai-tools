package config

import "testing"

func TestParseScutilProxy(t *testing.T) {
	raw := `
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
`
	if got := ParseScutilProxy(raw); got != "http://127.0.0.1:7890" {
		t.Fatalf("expected http://127.0.0.1:7890, got %q", got)
	}

	socksOnly := `
<dictionary> {
  HTTPEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
}
`
	if got := ParseScutilProxy(socksOnly); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("expected socks5://127.0.0.1:1080, got %q", got)
	}

	disabled := `<dictionary> { HTTPEnable : 0 }`
	if got := ParseScutilProxy(disabled); got != "" {
		t.Fatalf("expected empty proxy, got %q", got)
	}
}
