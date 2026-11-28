package scorer

import (
	"fmt"
	"strings"

	"github.com/nidao003/ai-tools/core/internal/probe"
)

// Evaluate computes a transparent 0-100 risk score with explicit deductions.
func Evaluate(report probe.FullDiagnosticReport) probe.ScoreReport {
	score := 100
	var deductions []probe.ScoreDeduction

	add := func(code, label string, delta int, reason string) {
		score += delta
		deductions = append(deductions, probe.ScoreDeduction{
			Code:   code,
			Label:  label,
			Delta:  delta,
			Reason: reason,
		})
	}

	if report.ProxyBypassed && !report.TUNModeActive {
		add("proxy_bypassed", "代理掉线/回退直连", -40, "代理通道出口 IP 与直连出口 IP 一致且归属本地运营商，疑似代理未生效")
	}

	if report.IPv6Leak {
		add("ipv6_leak", "IPv6 泄漏风险", -15, "检测到 IPv6 出口地区与 IPv4 出口不一致或暴露本地路由")
	}

	if report.DNSLeak.Leaked {
		add("dns_leak", "DNS 泄漏风险", -15, report.DNSLeak.Description)
	}

	if report.Intel != nil {
		isNonResidential := report.Intel.IsDatacenter ||
			strings.EqualFold(report.Intel.ASNType, "hosting") ||
			(report.Intel.IsResidential != nil && !*report.Intel.IsResidential)
		if isNonResidential {
			add("datacenter_asn", "非住宅 / 机房 ASN", -20, fmt.Sprintf("当前出口 (%s %s) 非原生住宅宽带，网页端更容易触发人机验证", report.Intel.ASN, report.Intel.ASOrg))
		}
		if report.Intel.IsTor {
			add("tor_flag", "Tor 出口节点", -30, "检测到 Tor 匿名网络出口，主流 AI 平台大概率拒绝访问")
		} else if report.Intel.IsProxy || report.Intel.IsVPN {
			add("proxy_vpn_flag", "代理/VPN 风险库标记", -15, "情报库已标记该 IP 属于共享代理或 VPN 出口")
		}
		if report.Intel.IsAbuser {
			add("abuser_flag", "历史滥用标记", -25, "该 IP 在情报库存在 Abuse / 垃圾流量记录")
		}
		if report.Intel.IsBroadcast != nil && *report.Intel.IsBroadcast {
			add("broadcast_ip", "广播 IP 标记", -10, "IPPure 识别该 IP 属于广播段，部分平台可能判定地区漂移")
		}
		if report.Intel.GeoMismatch {
			add("geo_mismatch", "多库归属地冲突", -10, "多个地理情报库返回国家代码不一致")
		}
		if report.Intel.FraudScore != nil && *report.Intel.FraudScore >= 75 {
			add("fraud_score_high", "风险评分过高", -15, fmt.Sprintf("第三方欺诈风险评分为 %d/100", *report.Intel.FraudScore))
		}
	}

	challengeCount := 0
	blockedCount := 0
	for _, p := range report.AIPlatforms {
		switch p.WebStatus {
		case "challenge":
			challengeCount++
		case "blocked", "unsupported_region":
			blockedCount++
		}
	}
	if blockedCount > 0 {
		add("ai_web_blocked", "AI 平台明确拦截或地区受限", -25, fmt.Sprintf("有 %d 个 AI 平台网页端返回拦截或地区不支持", blockedCount))
	} else if challengeCount > 0 {
		add("ai_cf_challenge", "触发 Cloudflare 人机质询", -15, fmt.Sprintf("有 %d 个 AI 平台网页端触发 CF Challenge", challengeCount))
	}

	if report.Browser != nil {
		if report.Browser.WebRTCLeak {
			add("webrtc_leak", "WebRTC 暴露真实公网 IP", -20, "浏览器 WebRTC STUN 探测到真实公网 srflx 地址，建议在本地客户端阻断 STUN UDP (3478-3479/5349/19302-19309) 或禁用非代理 WebRTC")
		}
		if report.Browser.TimezoneMismatch {
			add("timezone_mismatch", "浏览器时区与出口不匹配", -10, "系统/浏览器时区与当前 AI 出口国家不一致，网页登录风控概率升高")
		}
	}

	if score < 0 {
		score = 0
	}

	level := "safe"
	summary := "出口整体干净，适合正常访问与登录"
	if score < 50 {
		level = "high_risk"
		summary = "高风险出口：存在泄漏或严重风控信号，建议先排查扣分项"
	} else if score < 80 {
		level = "caution"
		summary = "中等风险：可正常使用，但建议优先通过 API 或修复环境一致性"
	}

	return probe.ScoreReport{
		Score:      score,
		Level:      level,
		Summary:    summary,
		Deductions: deductions,
	}
}
