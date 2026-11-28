/// <reference types="vite/client" />

export interface SentinelAPI {
  getRuntime: () => Promise<{ baseUrl: string; token: string }>;
  runChromiumProbe: (
    proxyMode: string,
    proxyUrl: string,
  ) => Promise<
    Array<{
      platform: 'claude' | 'chatgpt' | 'gemini';
      webStatus: 'ok' | 'challenge' | 'blocked' | 'unsupported_region' | 'error';
      httpCode: number;
      notes: string;
    }>
  >;
  updateTray: (level: string, country: string, score: number) => Promise<void>;
  exportReport: (content: string) => Promise<boolean>;
  openExternal: (url: string) => Promise<void>;
  onTriggerProbe: (cb: () => void) => () => void;
  onDriftEvent: (cb: (ev: unknown) => void) => () => void;
}

declare global {
  interface Window {
    sentinelAPI?: SentinelAPI;
  }
}
