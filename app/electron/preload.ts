import { contextBridge, ipcRenderer } from 'electron';

export interface SentinelRuntime {
  baseUrl: string;
  token: string;
}

contextBridge.exposeInMainWorld('sentinelAPI', {
  getRuntime: (): Promise<SentinelRuntime> => ipcRenderer.invoke('sentinel:get-runtime'),
  runChromiumProbe: (proxyMode: string, proxyUrl: string) =>
    ipcRenderer.invoke('sentinel:chromium-probe', { proxyMode, proxyUrl }),
  updateTray: (level: string, country: string, score: number) =>
    ipcRenderer.invoke('sentinel:update-tray', { level, country, score }),
  exportReport: (content: string) => ipcRenderer.invoke('sentinel:export-report', content),
  openExternal: (url: string) => ipcRenderer.invoke('sentinel:open-external', url),
  onTriggerProbe: (cb: () => void) => {
    const handler = () => cb();
    ipcRenderer.on('sentinel:trigger-probe', handler);
    return () => ipcRenderer.removeListener('sentinel:trigger-probe', handler);
  },
  onDriftEvent: (cb: (ev: unknown) => void) => {
    const handler = (_e: unknown, ev: unknown) => cb(ev);
    ipcRenderer.on('sentinel:drift-event', handler);
    return () => ipcRenderer.removeListener('sentinel:drift-event', handler);
  },
});
