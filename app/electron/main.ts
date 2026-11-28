import {
  app,
  BrowserWindow,
  ipcMain,
  Menu,
  nativeImage,
  Notification,
  session,
  shell,
  Tray,
  dialog,
} from 'electron';
import { ChildProcess, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

interface CoreRuntime {
  baseUrl: string;
  token: string;
  proc: ChildProcess | null;
}

interface ChromiumPlatformResult {
  platform: 'claude' | 'chatgpt' | 'gemini';
  webStatus: 'ok' | 'challenge' | 'blocked' | 'unsupported_region' | 'error';
  httpCode: number;
  notes: string;
}

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
const authToken = crypto.randomBytes(24).toString('hex');
let coreRuntime: CoreRuntime = {
  baseUrl: '',
  token: authToken,
  proc: null,
};

function createTrayIcon(): Electron.NativeImage {
  // 16x16 minimal radar glyph PNG (white/template friendly)
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="none" stroke="black" stroke-width="1.6"/><circle cx="8" cy="8" r="2.2" fill="black"/></svg>`;
  const img = nativeImage.createFromDataURL(
    `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`,
  );
  img.setTemplateImage(true);
  return img;
}

function resolveCoreBinary(): { cmd: string; args: string[]; cwd?: string } {
  if (app.isPackaged) {
    return {
      cmd: path.join(process.resourcesPath, 'sentinel-core'),
      args: ['--addr', '127.0.0.1:0'],
    };
  }
  const builtBin = path.resolve(__dirname, '../../core/bin/sentinel-core');
  if (fs.existsSync(builtBin)) {
    return {
      cmd: builtBin,
      args: ['--addr', '127.0.0.1:0'],
    };
  }
  const coreDir = path.resolve(__dirname, '../../core');
  return {
    cmd: 'go',
    args: ['run', './cmd/sentinel', '--addr', '127.0.0.1:0'],
    cwd: coreDir,
  };
}

function startCoreProcess(): Promise<string> {
  return new Promise((resolve, reject) => {
    const spec = resolveCoreBinary();
    const proc = spawn(spec.cmd, spec.args, {
      cwd: spec.cwd,
      env: {
        ...process.env,
        SENTINEL_TOKEN: authToken,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    coreRuntime.proc = proc;

    let settled = false;
    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error('sentinel-core startup timed out'));
      }
    }, 15000);

    let buffer = '';
    proc.stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith('SENTINEL_READY ')) {
          const url = trimmed.slice('SENTINEL_READY '.length).trim();
          coreRuntime.baseUrl = url;
          if (!settled) {
            settled = true;
            clearTimeout(timeout);
            resolve(url);
          }
        }
      }
    });

    proc.stderr.on('data', (chunk: Buffer) => {
      console.error('[sentinel-core]', chunk.toString('utf8'));
    });

    proc.on('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(new Error(`sentinel-core exited prematurely with code ${code}`));
      }
    });
  });
}

function classifyChromiumResponse(
  platform: 'claude' | 'chatgpt' | 'gemini',
  status: number,
  headers: { get(name: string): string | null },
  finalUrl: string,
  body: string,
): ChromiumPlatformResult {
  const lowerUrl = finalUrl.toLowerCase();
  const lowerBody = body.toLowerCase();
  const cfMitigated = (headers.get('cf-mitigated') || '').toLowerCase();

  if (platform === 'gemini') {
    if (
      lowerUrl.includes('faq') ||
      lowerBody.includes("isn't currently supported in your country") ||
      lowerBody.includes('not available in your country')
    ) {
      return { platform, webStatus: 'unsupported_region', httpCode: status, notes: 'Chromium: Gemini 当前地区不支持' };
    }
    if (status === 403 || lowerBody.includes('unusual traffic')) {
      return { platform, webStatus: 'blocked', httpCode: status, notes: 'Chromium: Google 风控拦截' };
    }
    if (status >= 200 && status < 400) {
      return { platform, webStatus: 'ok', httpCode: status, notes: 'Chromium: Gemini Web 可直达' };
    }
    return { platform, webStatus: 'error', httpCode: status, notes: `Chromium HTTP ${status}` };
  }

  if (
    lowerUrl.includes('unavailable') ||
    lowerBody.includes('unsupported_country') ||
    lowerBody.includes('not available in your country') ||
    lowerBody.includes('app-unavailable')
  ) {
    return { platform, webStatus: 'unsupported_region', httpCode: status, notes: 'Chromium: 地区不支持' };
  }
  if (
    cfMitigated === 'challenge' ||
    lowerBody.includes('cf-turnstile') ||
    lowerBody.includes('just a moment...')
  ) {
    return { platform, webStatus: 'challenge', httpCode: status, notes: 'Chromium: 触发 Cloudflare 盾' };
  }
  if (status === 403 || lowerBody.includes('error 1020') || lowerBody.includes('access denied')) {
    return { platform, webStatus: 'blocked', httpCode: status, notes: 'Chromium: IP 被拦截 (403/1020)' };
  }
  if (status >= 200 && status < 400) {
    return { platform, webStatus: 'ok', httpCode: status, notes: 'Chromium: 真实浏览器可直达（无盾）' };
  }
  return { platform, webStatus: 'error', httpCode: status, notes: `Chromium HTTP ${status}` };
}

async function runChromiumProbe(proxyMode: string, proxyUrl: string): Promise<ChromiumPlatformResult[]> {
  const probeSession = session.fromPartition('persist:ip-sentinel-probe');
  if (proxyMode === 'direct') {
    await probeSession.setProxy({ mode: 'direct' });
  } else if (proxyMode === 'manual' && proxyUrl.trim()) {
    await probeSession.setProxy({ mode: 'fixed_servers', proxyRules: proxyUrl.trim() });
  } else {
    await probeSession.setProxy({ mode: 'system' });
  }

  const targets: Array<{ platform: 'claude' | 'chatgpt' | 'gemini'; url: string }> = [
    { platform: 'claude', url: 'https://claude.ai/login' },
    { platform: 'chatgpt', url: 'https://chatgpt.com/' },
    { platform: 'gemini', url: 'https://gemini.google.com/app' },
  ];

  return Promise.all(
    targets.map(async (t) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 9000);
      try {
        const resp = await probeSession.fetch(t.url, {
          redirect: 'follow',
          signal: controller.signal,
          headers: {
            Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
          },
        });
        const text = (await resp.text()).slice(0, 32768);
        return classifyChromiumResponse(t.platform, resp.status, resp.headers, resp.url || t.url, text);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          platform: t.platform,
          webStatus: 'error',
          httpCode: 0,
          notes: `Chromium 探测失败: ${msg}`,
        };
      } finally {
        clearTimeout(timer);
      }
    }),
  );
}

function subscribeDriftEvents(baseUrl: string): void {
  const target = new URL('/api/events', baseUrl);
  target.searchParams.set('token', authToken);
  http.get(target, (res) => {
    let buf = '';
    res.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8');
      const blocks = buf.split('\n\n');
      buf = blocks.pop() ?? '';
      for (const block of blocks) {
        if (!block.includes('event: drift')) continue;
        const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
        if (!dataLine) continue;
        try {
          const ev = JSON.parse(dataLine.slice(6));
          handleDriftEvent(ev);
        } catch {
          // ignore malformed event
        }
      }
    });
    res.on('end', () => {
      if (!isQuitting) {
        setTimeout(() => subscribeDriftEvents(baseUrl), 3000);
      }
    });
  }).on('error', () => {
    if (!isQuitting) {
      setTimeout(() => subscribeDriftEvents(baseUrl), 3000);
    }
  });
}

function handleDriftEvent(ev: {
  eventType: string;
  prevIp: string;
  prevCountry: string;
  newIp: string;
  newCountry: string;
}): void {
  if (tray) {
    const icon = ev.eventType === 'proxy_bypassed' ? '🔴' : '🟡';
    tray.setTitle(` ${icon} ${ev.newCountry || '--'}`);
  }
  if (Notification.isSupported()) {
    let title = 'IP-Sentinel 出口变化';
    let body = `${ev.prevIp} (${ev.prevCountry}) → ${ev.newIp} (${ev.newCountry})`;
    if (ev.eventType === 'proxy_bypassed') {
      title = '⚠️ 代理掉线告警：疑似回退直连';
      body = `当前出口已回退至直连 IP ${ev.newIp} (${ev.newCountry})，请暂停操作 AI 网页端`;
    } else if (ev.eventType === 'country_drift') {
      title = '⚠️ 出口国家发生跨区漂移';
      body = `从 ${ev.prevCountry} (${ev.prevIp}) 切换至 ${ev.newCountry} (${ev.newIp})`;
    }
    new Notification({ title, body }).show();
  }
  mainWindow?.webContents.send('sentinel:drift-event', ev);
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 960,
    minHeight: 680,
    titleBarStyle: 'hiddenInset',
    backgroundColor: '#0b101b',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  if (process.env.VITE_DEV_SERVER_URL) {
    mainWindow.loadURL(process.env.VITE_DEV_SERVER_URL);
  } else {
    mainWindow.loadFile(path.join(__dirname, '../dist/index.html'));
  }

  mainWindow.on('close', (e) => {
    if (!isQuitting && process.platform === 'darwin') {
      e.preventDefault();
      mainWindow?.hide();
    }
  });
}

function setupTray(): void {
  tray = new Tray(createTrayIcon());
  tray.setTitle(' ⚪ 检测中');
  tray.setToolTip('IP-Sentinel — AI 出口安全检测');

  const menu = Menu.buildFromTemplate([
    {
      label: '打开主面板',
      click: () => {
        mainWindow?.show();
        mainWindow?.focus();
      },
    },
    {
      label: '立即重新检测',
      click: () => {
        mainWindow?.show();
        mainWindow?.webContents.send('sentinel:trigger-probe');
      },
    },
    { type: 'separator' },
    {
      label: '退出 IP-Sentinel',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
  tray.on('double-click', () => {
    mainWindow?.show();
    mainWindow?.focus();
  });
}

app.whenReady().then(async () => {
  try {
    const baseUrl = await startCoreProcess();
    subscribeDriftEvents(baseUrl);
  } catch (err) {
    console.error('Failed to start sentinel-core:', err);
  }

  setupTray();
  createWindow();

  ipcMain.handle('sentinel:get-runtime', () => ({
    baseUrl: coreRuntime.baseUrl,
    token: coreRuntime.token,
  }));

  ipcMain.handle('sentinel:chromium-probe', async (_ev, payload: { proxyMode: string; proxyUrl: string }) => {
    return runChromiumProbe(payload?.proxyMode || 'system', payload?.proxyUrl || '');
  });

  ipcMain.handle('sentinel:update-tray', (_ev, payload: { level: string; country: string; score: number }) => {
    if (!tray) return;
    const dot = payload.level === 'safe' ? '🟢' : payload.level === 'caution' ? '🟡' : '🔴';
    tray.setTitle(` ${dot} ${payload.country || '--'} · ${payload.score}分`);
  });

  ipcMain.handle('sentinel:export-report', async (_ev, content: string) => {
    if (!mainWindow) return false;
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '导出诊断报告',
      defaultPath: `ip-sentinel-report-${Date.now()}.json`,
      filters: [{ name: 'JSON', extensions: ['json'] }],
    });
    if (res.canceled || !res.filePath) return false;
    fs.writeFileSync(res.filePath, content, 'utf8');
    return true;
  });

  ipcMain.handle('sentinel:open-external', (_ev, url: string) => shell.openExternal(url));
});

app.on('activate', () => {
  mainWindow?.show();
});

app.on('before-quit', () => {
  isQuitting = true;
  if (coreRuntime.proc) {
    coreRuntime.proc.kill('SIGTERM');
    coreRuntime.proc = null;
  }
});
