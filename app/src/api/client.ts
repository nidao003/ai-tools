import type {
  AIPlatformCheck,
  BrowserSignals,
  DriftEvent,
  FullDiagnosticReport,
  HistoryItem,
  UserSettings,
} from '../types';

export interface SentinelAPIClient {
  runFullProbe(params: {
    proxyMode: string;
    proxyUrl: string;
    forceRefresh?: boolean;
  }): Promise<FullDiagnosticReport>;
  mergeChromiumSignals(params: {
    runId: number;
    browser?: BrowserSignals;
    platforms?: Partial<AIPlatformCheck>[];
  }): Promise<FullDiagnosticReport>;
  getHistory(): Promise<HistoryItem[]>;
  getDrifts(): Promise<DriftEvent[]>;
  getSettings(): Promise<UserSettings>;
  saveSettings(settings: UserSettings): Promise<UserSettings>;
  getHealth(): Promise<{ ok: boolean; systemProxy: string }>;
}

export function createClient(baseUrl: string, token: string): SentinelAPIClient {
  async function request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(init?.headers || {}),
      },
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `HTTP ${res.status}`);
    }
    return res.json() as Promise<T>;
  }

  return {
    runFullProbe(params) {
      return request<FullDiagnosticReport>('/api/probe', {
        method: 'POST',
        body: JSON.stringify(params),
      });
    },
    mergeChromiumSignals(params) {
      return request<FullDiagnosticReport>('/api/probe/chromium', {
        method: 'POST',
        body: JSON.stringify(params),
      });
    },
    async getHistory() {
      const data = await request<{ items: HistoryItem[] | null }>('/api/history');
      return data.items ?? [];
    },
    async getDrifts() {
      const data = await request<{ items: DriftEvent[] | null }>('/api/drifts');
      return data.items ?? [];
    },
    getSettings() {
      return request<UserSettings>('/api/settings');
    },
    saveSettings(settings) {
      return request<UserSettings>('/api/settings', {
        method: 'POST',
        body: JSON.stringify(settings),
      });
    },
    getHealth() {
      return request<{ ok: boolean; systemProxy: string }>('/api/health');
    },
  };
}
