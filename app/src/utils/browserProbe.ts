import type { BrowserSignals } from '../types';

const COUNTRY_TZ_PREFIXES: Record<string, string[]> = {
  US: ['America/'],
  CA: ['America/'],
  GB: ['Europe/London'],
  DE: ['Europe/Berlin'],
  FR: ['Europe/Paris'],
  NL: ['Europe/Amsterdam'],
  JP: ['Asia/Tokyo'],
  SG: ['Asia/Singapore'],
  KR: ['Asia/Seoul'],
  TW: ['Asia/Taipei'],
  HK: ['Asia/Hong_Kong'],
  AU: ['Australia/'],
  CN: ['Asia/Shanghai', 'Asia/Chongqing', 'Asia/Harbin', 'Asia/Urumqi'],
};

export function isPrivateOrLocalIP(ip: string): boolean {
  if (!ip) return true;
  if (ip.endsWith('.local') || ip === '::1' || ip === '0.0.0.0') return true;
  const parts = ip.split('.');
  if (parts.length === 4) {
    const a = Number(parts[0]);
    const b = Number(parts[1]);
    if (a === 10 || a === 127) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    // RFC 2544 (198.18.0.0/15): Clash / Surge Fake-IP & TUN virtual subnet
    if (a === 198 && (b === 18 || b === 19)) return true;
    // RFC 6598 (100.64.0.0/10): CGNAT / Tailscale
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (ip.toLowerCase().startsWith('fe80:') || ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd')) {
    return true;
  }
  return false;
}

export function classifyWebRTCIPs(discoveredIPs: string[], knownExitIPs: string[]): boolean {
  const exitSet = new Set(knownExitIPs.filter(Boolean));
  for (const ip of discoveredIPs) {
    if (isPrivateOrLocalIP(ip)) continue;
    if (exitSet.size > 0 && !exitSet.has(ip)) {
      return true;
    }
  }
  return false;
}

export function checkTimezoneConsistency(
  browserTimezone: string,
  exitCountry?: string,
  intelTimezone?: string,
): { mismatch: boolean; note: string } {
  const tz = (browserTimezone || '').trim();
  const cc = (exitCountry || '').trim().toUpperCase();
  if (!tz || !cc) {
    return { mismatch: false, note: '缺少出口国家或系统时区信息' };
  }

  if (intelTimezone && tz.toLowerCase() === intelTimezone.trim().toLowerCase()) {
    return { mismatch: false, note: `系统时区 (${tz}) 与出口完全一致` };
  }

  const prefixes = COUNTRY_TZ_PREFIXES[cc];
  if (prefixes) {
    const matched = prefixes.some((p) => tz.startsWith(p));
    if (matched) {
      return { mismatch: false, note: `系统时区 (${tz}) 符合出口地区 ${cc}` };
    }
    return {
      mismatch: true,
      note: `时区不一致：AI 出口在 ${cc}，但浏览器/系统时区为 ${tz}`,
    };
  }

  if (tz.startsWith('Asia/Shanghai') && cc !== 'CN') {
    return {
      mismatch: true,
      note: `高风险时区组合：AI 出口在 ${cc}，但本地仍为 ${tz}`,
    };
  }

  return { mismatch: false, note: `系统时区 ${tz}（出口 ${cc}）` };
}

export async function gatherBrowserSignals(
  knownExitIPs: string[],
  exitCountry?: string,
  intelTimezone?: string,
): Promise<BrowserSignals> {
  const browserTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  const language = navigator.language || '';
  const discovered = await probeWebRTCCandidates(2500);
  const webrtcLeak = classifyWebRTCIPs(discovered, knownExitIPs);
  const tzCheck = checkTimezoneConsistency(browserTimezone, exitCountry, intelTimezone);

  return {
    webrtcLeak,
    webrtcIps: discovered,
    timezone: browserTimezone,
    language,
    timezoneMismatch: tzCheck.mismatch,
    notes: webrtcLeak
      ? `WebRTC 暴露非代理公网地址: ${discovered.filter((ip) => !isPrivateOrLocalIP(ip)).join(', ')}`
      : tzCheck.note,
  };
}

function probeWebRTCCandidates(timeoutMs: number): Promise<string[]> {
  return new Promise((resolve) => {
    if (typeof RTCPeerConnection === 'undefined') {
      resolve([]);
      return;
    }
    const ips = new Set<string>();
    let closed = false;
    const pc = new RTCPeerConnection({
      iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
    });

    const finish = () => {
      if (closed) return;
      closed = true;
      try {
        pc.close();
      } catch {
        // ignore
      }
      resolve(Array.from(ips));
    };

    const timer = setTimeout(finish, timeoutMs);

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      const cand = event.candidate.candidate || '';
      const ipv4Match = cand.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      if (ipv4Match?.[1]) ips.add(ipv4Match[1]);
    };

    try {
      pc.createDataChannel('sentinel');
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish();
        });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
}
