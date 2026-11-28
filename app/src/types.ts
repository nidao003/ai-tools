export interface TraceInfo {
  ip: string;
  loc: string;
  colo: string;
  warp: string;
  tls: string;
  http: string;
}

export interface ChannelResult {
  mode: string;
  proxyUsed?: string;
  ipv4?: string;
  ipv6?: string;
  ipv4Country?: string;
  ipv6Country?: string;
  trace?: TraceInfo;
  latencyMs: number;
  error?: string;
}

export interface AIPlatformCheck {
  platform: 'claude' | 'chatgpt' | 'gemini';
  exitIp?: string;
  exitCountry?: string;
  colo?: string;
  webStatus: 'ok' | 'challenge' | 'blocked' | 'unsupported_region' | 'error';
  apiStatus: 'ok' | 'blocked' | 'unsupported_region' | 'auth_required' | 'error';
  httpCode?: number;
  latencyMs: number;
  notes?: string;
  source: 'go_probe' | 'chromium_probe';
  checkedAt: string;
}

export interface DNSLeakResult {
  dnsIp?: string;
  dnsGeo?: string;
  ednsIp?: string;
  ednsGeo?: string;
  leaked: boolean;
  status: string;
  description: string;
}

export interface GeoSourceSnapshot {
  source: string;
  country: string;
  countryName?: string;
  region?: string;
  city?: string;
  asn?: string;
  asOrg?: string;
  timezone?: string;
}

export interface IPIntel {
  ip: string;
  asn: string;
  asOrg: string;
  asnType: string;
  country: string;
  countryName: string;
  region: string;
  city: string;
  timezone: string;
  isDatacenter: boolean;
  isProxy: boolean;
  isVpn: boolean;
  isTor: boolean;
  isAbuser: boolean;
  isResidential?: boolean;
  isBroadcast?: boolean;
  geoMismatch: boolean;
  abuseScore?: number;
  fraudScore?: number;
  sources: Record<string, GeoSourceSnapshot>;
  fromCache: boolean;
  fetchedAt: string;
}

export interface ScoreDeduction {
  code: string;
  label: string;
  delta: number;
  reason: string;
}

export interface ScoreReport {
  score: number;
  level: 'safe' | 'caution' | 'high_risk';
  summary: string;
  deductions?: ScoreDeduction[];
}

export interface BrowserSignals {
  webrtcLeak: boolean;
  webrtcIps?: string[];
  timezone?: string;
  language?: string;
  timezoneMismatch: boolean;
  notes?: string;
}

export interface FullDiagnosticReport {
  runId: number;
  timestamp: string;
  proxyMode: string;
  proxyAddr: string;
  proxyChannel: ChannelResult;
  directChannel: ChannelResult;
  tunModeActive: boolean;
  proxyBypassed: boolean;
  ipv6Leak: boolean;
  dnsLeak: DNSLeakResult;
  intel?: IPIntel;
  aiPlatforms: AIPlatformCheck[];
  browser?: BrowserSignals;
  scoreReport: ScoreReport;
}

export interface HistoryItem {
  runId: number;
  timestamp: string;
  proxyMode: string;
  proxyAddr: string;
  mainIp: string;
  mainCountry: string;
  score: number;
  riskLevel: string;
  platforms?: AIPlatformCheck[];
}

export interface DriftEvent {
  id: number;
  scope: string;
  prevIp: string;
  prevCountry: string;
  newIp: string;
  newCountry: string;
  eventType: string;
  createdAt: string;
}

export interface UserSettings {
  proxyMode: 'system' | 'manual' | 'direct';
  proxyUrl: string;
  watchIntervalSec: number;
  notifyOnDrift: boolean;
  abuseIpdbKey?: string;
  ipqsKey?: string;
  geminiApiKey?: string;
}
