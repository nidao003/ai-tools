<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Globe,
  History,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  X,
} from 'lucide-vue-next';
import { createClient, type SentinelAPIClient } from './api/client';
import type {
  AIPlatformCheck,
  DriftEvent,
  FullDiagnosticReport,
  HistoryItem,
  UserSettings,
} from './types';
import { gatherBrowserSignals, isPrivateOrLocalIP } from './utils/browserProbe';

const client = ref<SentinelAPIClient | null>(null);
const loading = ref(false);
const errorMsg = ref('');
const systemProxyDetected = ref('');
const report = ref<FullDiagnosticReport | null>(null);
const history = ref<HistoryItem[]>([]);
const drifts = ref<DriftEvent[]>([]);
const activeTab = ref<'overview' | 'history' | 'drifts'>('overview');
const showSettings = ref(false);

const settings = ref<UserSettings>({
  proxyMode: 'system',
  proxyUrl: 'http://127.0.0.1:7890',
  watchIntervalSec: 180,
  notifyOnDrift: true,
  abuseIpdbKey: '',
  ipqsKey: '',
  geminiApiKey: '',
});

const scoreColorClass = computed(() => {
  const level = report.value?.scoreReport.level;
  if (level === 'safe') return 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10';
  if (level === 'caution') return 'text-amber-400 border-amber-500/40 bg-amber-500/10';
  return 'text-rose-400 border-rose-500/40 bg-rose-500/10';
});

const scoreBadgeText = computed(() => {
  const level = report.value?.scoreReport.level;
  if (level === 'safe') return '安全可用';
  if (level === 'caution') return '谨慎使用';
  return '高风险';
});

const mainIP = computed(
  () => report.value?.proxyChannel.ipv4 || report.value?.proxyChannel.ipv6 || '--',
);
const mainIPLabel = computed(() =>
  report.value?.proxyChannel.ipv4 ? '主出口 IPv4' : '主出口 IPv6',
);
const mainCountry = computed(
  () =>
    report.value?.intel?.country ||
    report.value?.proxyChannel.ipv4Country ||
    report.value?.proxyChannel.trace?.loc ||
    '--',
);

const platformIPSplit = computed(() => {
  const ips = (report.value?.aiPlatforms || []).map((p) => p.exitIp).filter(Boolean);
  return new Set(ips).size > 1;
});

const leakedPublicWebRTCIPs = computed(() =>
  (report.value?.browser?.webrtcIps || []).filter((ip) => !isPrivateOrLocalIP(ip)),
);

const platformLabels: Record<AIPlatformCheck['platform'], string> = {
  claude: 'Claude (Anthropic)',
  chatgpt: 'ChatGPT (OpenAI)',
  gemini: 'Gemini (Google)',
};

function formatIP(ip?: string): string {
  if (!ip) return '--';
  if (ip.includes(':') && ip.length > 22) {
    return `${ip.slice(0, 14)}…${ip.slice(-6)}`;
  }
  return ip;
}

function statusLabel(status: string): string {
  switch (status) {
    case 'ok':
      return '正常可达';
    case 'challenge':
      return 'CF 盾质询';
    case 'blocked':
      return 'IP 被拦截';
    case 'unsupported_region':
      return '地区不支持';
    default:
      return '异常/超时';
  }
}

function statusPillClass(status: string): string {
  switch (status) {
    case 'ok':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'challenge':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'blocked':
    case 'unsupported_region':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    default:
      return 'bg-slate-700/40 text-slate-300 border-slate-600';
  }
}

function asnTypeLabel(asnType?: string, isResidential?: boolean): string {
  if (isResidential === true) return '原生住宅 / ISP';
  if (isResidential === false && (!asnType || asnType === 'unknown')) return '非住宅 / 商用或机房';
  switch ((asnType || '').toLowerCase()) {
    case 'isp':
      return '住宅 / ISP 原生';
    case 'business':
      return '商业宽带';
    case 'hosting':
      return '机房 / Hosting';
    case 'education':
      return '教育网';
    default:
      return '未知类型';
  }
}

async function runProbe(forceRefresh = false) {
  if (!client.value || loading.value) return;
  loading.value = true;
  errorMsg.value = '';
  try {
    const baseReport = await client.value.runFullProbe({
      proxyMode: settings.value.proxyMode,
      proxyUrl: settings.value.proxyUrl,
      forceRefresh,
    });
    report.value = baseReport;

    const knownExitIPs = [
      baseReport.proxyChannel.ipv4 || '',
      baseReport.proxyChannel.ipv6 || '',
      ...baseReport.aiPlatforms.map((p) => p.exitIp || ''),
    ].filter(Boolean);

    const [browserSignals, chromiumPlatforms] = await Promise.all([
      gatherBrowserSignals(
        knownExitIPs,
        baseReport.intel?.country ||
          baseReport.proxyChannel.ipv4Country ||
          baseReport.proxyChannel.trace?.loc,
        baseReport.intel?.timezone,
      ),
      window.sentinelAPI
        ? window.sentinelAPI.runChromiumProbe(settings.value.proxyMode, settings.value.proxyUrl)
        : Promise.resolve([]),
    ]);

    const merged = await client.value.mergeChromiumSignals({
      runId: baseReport.runId,
      browser: browserSignals,
      platforms: chromiumPlatforms,
    });
    report.value = merged;

    if (window.sentinelAPI) {
      await window.sentinelAPI.updateTray(
        merged.scoreReport.level,
        merged.intel?.country || merged.proxyChannel.ipv4Country || merged.proxyChannel.trace?.loc || '--',
        merged.scoreReport.score,
      );
    }

    await refreshHistoryAndDrifts();
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function refreshHistoryAndDrifts() {
  if (!client.value) return;
  const [h, d] = await Promise.all([client.value.getHistory(), client.value.getDrifts()]);
  history.value = h;
  drifts.value = d;
}

async function saveUserSettings() {
  if (!client.value) return;
  settings.value = await client.value.saveSettings(settings.value);
  showSettings.value = false;
  await runProbe(false);
}

async function exportCurrentReport() {
  if (!report.value) return;
  const json = JSON.stringify(report.value, null, 2);
  if (window.sentinelAPI) {
    await window.sentinelAPI.exportReport(json);
  } else {
    await navigator.clipboard.writeText(json);
  }
}

let unsubTrigger: (() => void) | undefined;
let unsubDrift: (() => void) | undefined;

onMounted(async () => {
  try {
    let baseUrl = 'http://127.0.0.1:17890';
    let token = '';
    if (window.sentinelAPI) {
      const rt = await window.sentinelAPI.getRuntime();
      if (rt.baseUrl) baseUrl = rt.baseUrl;
      token = rt.token;
    }
    const c = createClient(baseUrl, token);
    client.value = c;

    const [health, savedSettings] = await Promise.all([c.getHealth(), c.getSettings()]);
    systemProxyDetected.value = health.systemProxy || '';
    settings.value = { ...settings.value, ...savedSettings };

    if (window.sentinelAPI) {
      unsubTrigger = window.sentinelAPI.onTriggerProbe(() => {
        runProbe(false);
      });
      unsubDrift = window.sentinelAPI.onDriftEvent(() => {
        refreshHistoryAndDrifts();
      });
    }

    await runProbe(false);
  } catch (err) {
    errorMsg.value = `无法连接探测引擎: ${err instanceof Error ? err.message : String(err)}`;
  }
});

onUnmounted(() => {
  unsubTrigger?.();
  unsubDrift?.();
});
</script>

<template>
  <div class="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
    <!-- Top Titlebar & Controls -->
    <header
      class="titlebar-drag sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur px-5 pt-3 pb-3 pl-20 flex flex-wrap items-center justify-between gap-3"
    >
      <div class="flex items-center gap-2.5">
        <Shield class="w-5 h-5 text-emerald-400" />
        <span class="font-semibold tracking-tight text-slate-100">IP-Sentinel</span>
        <span class="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-400">
          AI 出口安全体检
        </span>
      </div>

      <div class="titlebar-no-drag flex flex-wrap items-center gap-2">
        <select
          v-model="settings.proxyMode"
          class="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
        >
          <option value="system">
            系统代理{{ systemProxyDetected ? ` (${systemProxyDetected})` : ' (未检测到)' }}
          </option>
          <option value="manual">手动指定代理</option>
          <option value="direct">强制直连 (Direct)</option>
        </select>

        <input
          v-if="settings.proxyMode === 'manual'"
          v-model="settings.proxyUrl"
          placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:7891"
          class="w-60 bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
        />

        <button
          @click="runProbe(false)"
          :disabled="loading"
          class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-500 hover:bg-emerald-400 text-slate-950 disabled:opacity-50 transition cursor-pointer"
        >
          <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': loading }" />
          {{ loading ? '探测中...' : '立即检测' }}
        </button>

        <button
          @click="runProbe(true)"
          :disabled="loading"
          title="忽略本地缓存，重新查询第三方情报库"
          class="px-2.5 py-1.5 rounded-lg text-xs border border-slate-700 hover:border-slate-500 text-slate-300 disabled:opacity-50 cursor-pointer"
        >
          强刷情报
        </button>

        <button
          v-if="report"
          @click="exportCurrentReport"
          title="导出诊断报告 JSON"
          class="p-1.5 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-300 cursor-pointer"
        >
          <Download class="w-4 h-4" />
        </button>

        <button
          @click="showSettings = true"
          title="设置"
          class="p-1.5 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-300 cursor-pointer"
        >
          <Settings class="w-4 h-4" />
        </button>
      </div>
    </header>

    <main class="flex-1 max-w-6xl w-full mx-auto px-5 py-5 space-y-5">
      <div
        v-if="errorMsg"
        class="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 flex items-center gap-2"
      >
        <AlertTriangle class="w-4 h-4 shrink-0 text-rose-400" />
        <span>{{ errorMsg }}</span>
      </div>

      <div
        v-if="report?.proxyBypassed"
        class="rounded-xl border border-rose-500/60 bg-rose-500/15 px-4 py-3 text-sm text-rose-200 flex items-center gap-2.5"
      >
        <ShieldAlert class="w-5 h-5 text-rose-400 shrink-0" />
        <div>
          <strong class="font-semibold">代理掉线告警：</strong>
          代理通道出口 ({{ report.proxyChannel.ipv4 }}) 与直连出口 ({{ report.directChannel.ipv4 }}) 一致且归属本地运营商，请勿在此状态下访问 AI 网页端！
        </div>
      </div>

      <!-- Navigation Tabs -->
      <div class="flex items-center justify-between border-b border-slate-800 pb-2 text-xs">
        <div class="flex items-center gap-2">
          <button
            @click="activeTab = 'overview'"
            :class="activeTab === 'overview' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'"
            class="px-3 py-1.5 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Activity class="w-3.5 h-3.5" /> 实时诊断面板
          </button>
          <button
            @click="activeTab = 'history'"
            :class="activeTab === 'history' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'"
            class="px-3 py-1.5 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            <History class="w-3.5 h-3.5" /> 检测历史 ({{ history.length }})
          </button>
          <button
            @click="activeTab = 'drifts'"
            :class="activeTab === 'drifts' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'"
            class="px-3 py-1.5 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer"
          >
            <AlertTriangle class="w-3.5 h-3.5" /> 出口漂移事件 ({{ drifts.length }})
          </button>
        </div>

        <div v-if="platformIPSplit" class="text-amber-300 flex items-center gap-1.5">
          <AlertTriangle class="w-3.5 h-3.5" />
          <span>检测到三家 AI 出口 IP 不一致（分流或 IPv4/IPv6 偏好差异）</span>
        </div>
      </div>

      <!-- OVERVIEW TAB -->
      <template v-if="activeTab === 'overview'">
        <!-- Hero IPPure + Score Card -->
        <section
          v-if="report"
          class="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 grid grid-cols-1 md:grid-cols-12 gap-5 items-center"
        >
          <div class="md:col-span-4 flex items-center gap-4">
            <div
              :class="scoreColorClass"
              class="w-20 h-20 rounded-2xl border flex flex-col items-center justify-center shrink-0"
            >
              <span class="text-2xl font-bold leading-none">{{ report.scoreReport.score }}</span>
              <span class="text-[11px] mt-1 opacity-85">{{ scoreBadgeText }}</span>
            </div>
            <div class="min-w-0">
              <div class="text-xs text-slate-400">综合评价</div>
              <div class="text-sm font-medium text-slate-100 mt-0.5 leading-snug">
                {{ report.scoreReport.summary }}
              </div>
              <div class="text-[11px] text-slate-500 mt-1 flex flex-wrap items-center gap-1.5">
                <span>{{ report.proxyMode }}</span>
                <span v-if="report.proxyAddr" class="truncate">({{ report.proxyAddr }})</span>
                <span
                  v-if="report.tunModeActive"
                  class="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30"
                >
                  TUN 全局接管
                </span>
              </div>
            </div>
          </div>

          <div class="md:col-span-4 space-y-1.5 border-t md:border-t-0 md:border-l border-slate-800 pt-3 md:pt-0 md:pl-5 min-w-0">
            <div class="flex items-center gap-2 text-xs text-slate-400">
              <Globe class="w-3.5 h-3.5 text-emerald-400" /> {{ mainIPLabel }}
              <span
                v-if="report.intel?.fromCache"
                class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400"
                >情报缓存</span
              >
            </div>
            <div class="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <span class="text-xl font-mono font-semibold text-white tracking-tight" :title="mainIP">
                {{ formatIP(mainIP) }}
              </span>
              <span class="text-xs text-slate-300 whitespace-nowrap">
                {{ mainCountry }}<template v-if="report.intel?.city"> · {{ report.intel.city }}</template>
              </span>
            </div>
            <div class="text-xs text-slate-400 flex flex-wrap items-center gap-1.5">
              <span v-if="report.intel?.asn" class="truncate max-w-full" :title="`${report.intel.asn} ${report.intel.asOrg}`">
                {{ report.intel.asn }} · {{ report.intel.asOrg }}
              </span>
              <span
                class="px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700 whitespace-nowrap"
              >
                {{ asnTypeLabel(report.intel?.asnType, report.intel?.isResidential) }}
              </span>
            </div>
          </div>

          <div class="md:col-span-4 space-y-1.5 border-t md:border-t-0 md:border-l border-slate-800 pt-3 md:pt-0 md:pl-5 text-xs">
            <div class="flex justify-between gap-2">
              <span class="text-slate-400 shrink-0">直连对照 IP：</span>
              <span class="font-mono text-slate-300 truncate" :title="report.directChannel.ipv4 || report.directChannel.ipv6">
                {{ report.tunModeActive ? 'TUN 已接管直连' : formatIP(report.directChannel.ipv4 || report.directChannel.ipv6) }}
              </span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="text-slate-400 shrink-0">代理 IPv6：</span>
              <span
                class="font-mono truncate"
                :class="report.ipv6Leak ? 'text-rose-400' : 'text-slate-300'"
                :title="report.proxyChannel.ipv6"
              >
                {{ formatIP(report.proxyChannel.ipv6) }}
              </span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="text-slate-400 shrink-0">IPPure 风险分：</span>
              <span class="font-mono text-slate-200">
                {{ report.intel?.fraudScore !== undefined ? `${report.intel.fraudScore} / 100` : '--' }}
              </span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="text-slate-400 shrink-0">CF Colo / 延迟：</span>
              <span class="font-mono text-slate-300">
                {{ report.proxyChannel.trace?.colo || '--' }} · {{ report.proxyChannel.latencyMs }} ms
              </span>
            </div>
          </div>
        </section>

        <!-- AI 3-Platform Exit Matrix (Net.Coffee style) -->
        <section v-if="report" class="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div
            v-for="p in report.aiPlatforms"
            :key="p.platform"
            class="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-3"
          >
            <div class="flex items-start justify-between gap-2">
              <div>
                <h3 class="text-sm font-semibold text-white">{{ platformLabels[p.platform] }}</h3>
                <div class="text-[11px] text-slate-400 mt-0.5">
                  探针源：{{ p.source === 'chromium_probe' ? 'Chromium 真实栈' : 'Go 内核' }}
                </div>
              </div>
              <span class="text-xs font-mono text-slate-400">{{ p.latencyMs }} ms</span>
            </div>

            <div class="rounded-xl bg-slate-950/70 border border-slate-800/80 px-3 py-2 text-xs space-y-1">
              <div class="flex justify-between gap-2">
                <span class="text-slate-400 shrink-0">实际出口 IP</span>
                <span class="font-mono text-slate-100 truncate" :title="p.exitIp">{{ formatIP(p.exitIp) }}</span>
              </div>
              <div class="flex justify-between gap-2">
                <span class="text-slate-400 shrink-0">归属地 / Colo</span>
                <span class="font-mono text-slate-200 whitespace-nowrap">
                  {{ p.exitCountry || '--' }}<template v-if="p.colo"> · {{ p.colo }}</template>
                </span>
              </div>
            </div>

            <div class="grid grid-cols-2 gap-2 text-xs">
              <div class="space-y-1">
                <div class="text-[11px] text-slate-400">Web 网页端</div>
                <div
                  :class="statusPillClass(p.webStatus)"
                  class="px-2 py-1 rounded-lg border text-center font-medium"
                >
                  {{ statusLabel(p.webStatus) }}
                </div>
              </div>
              <div class="space-y-1">
                <div class="text-[11px] text-slate-400">API 接口端</div>
                <div
                  :class="statusPillClass(p.apiStatus)"
                  class="px-2 py-1 rounded-lg border text-center font-medium"
                >
                  {{ statusLabel(p.apiStatus) }}
                </div>
              </div>
            </div>

            <div class="text-[11px] text-slate-400 truncate" :title="p.notes">
              {{ p.notes || '状态正常' }}
            </div>
          </div>
        </section>

        <!-- Deductions + Intel Cross Check + Leaks -->
        <section v-if="report" class="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div class="lg:col-span-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold text-white flex items-center gap-2">
                <ShieldCheck class="w-4 h-4 text-emerald-400" /> 风险画像与透明扣分明细
              </h3>
            </div>

            <div v-if="report.intel" class="flex flex-wrap gap-2 text-xs">
              <span
                class="px-2.5 py-1 rounded-full border"
                :class="report.intel.isResidential === true ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-amber-500/40 bg-amber-500/10 text-amber-300'"
              >
                原生住宅: {{ report.intel.isResidential === true ? '是' : report.intel.isResidential === false ? '否' : '未知' }}
              </span>
              <span
                class="px-2.5 py-1 rounded-full border"
                :class="report.intel.isBroadcast ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-slate-700 bg-slate-800/50 text-slate-400'"
              >
                广播 IP: {{ report.intel.isBroadcast ? '是' : '否' }}
              </span>
              <span
                class="px-2.5 py-1 rounded-full border"
                :class="report.intel.isProxy || report.intel.isVpn ? 'border-amber-500/40 bg-amber-500/10 text-amber-300' : 'border-slate-700 bg-slate-800/50 text-slate-400'"
              >
                代理/VPN标记: {{ report.intel.isProxy || report.intel.isVpn ? '是' : '否' }}
              </span>
              <span
                class="px-2.5 py-1 rounded-full border"
                :class="report.intel.isAbuser ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : 'border-slate-700 bg-slate-800/50 text-slate-400'"
              >
                滥用历史: {{ report.intel.isAbuser ? '是' : '否' }}
              </span>
            </div>

            <div v-if="report.scoreReport.deductions?.length" class="space-y-2">
              <div
                v-for="item in report.scoreReport.deductions"
                :key="item.code"
                class="rounded-xl border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs flex items-start justify-between gap-3"
              >
                <div>
                  <div class="font-medium text-slate-200">{{ item.label }}</div>
                  <div class="text-slate-400 mt-0.5">{{ item.reason }}</div>
                </div>
                <span class="font-mono font-semibold text-rose-400 shrink-0">{{ item.delta }}</span>
              </div>
            </div>
            <div v-else class="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-300 flex items-center gap-2">
              <CheckCircle2 class="w-4 h-4 shrink-0" /> 无任何风险扣分项
            </div>
          </div>

          <div class="lg:col-span-6 space-y-4">
            <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
              <h3 class="text-sm font-semibold text-white flex items-center gap-2">
                <Wifi class="w-4 h-4 text-sky-400" /> 泄漏与环境一致性体检
              </h3>
              <div class="space-y-2 text-xs">
                <div class="flex items-center justify-between rounded-xl bg-slate-950/60 px-3 py-2 border border-slate-800">
                  <div>
                    <div class="text-slate-200 font-medium">DNS 出口解析</div>
                    <div class="text-slate-400 mt-0.5">{{ report.dnsLeak.description }}</div>
                  </div>
                  <span
                    :class="report.dnsLeak.leaked ? 'text-rose-400' : 'text-emerald-400'"
                    class="font-medium shrink-0 ml-2"
                  >
                    {{ report.dnsLeak.leaked ? '疑似泄漏' : '正常' }}
                  </span>
                </div>

                <div class="flex items-center justify-between rounded-xl bg-slate-950/60 px-3 py-2 border border-slate-800">
                  <div class="min-w-0">
                    <div class="text-slate-200 font-medium">WebRTC 真实 IP 探针</div>
                    <div class="text-slate-400 mt-0.5 break-all">
                      <template v-if="leakedPublicWebRTCIPs.length">
                        <span class="text-rose-300">发现公网 srflx 泄漏：{{ leakedPublicWebRTCIPs.join(', ') }}</span>
                      </template>
                      <template v-else>
                        STUN 已阻断 · 无公网 srflx 暴露{{ report.browser?.webrtcIps?.length ? `（仅本地: ${report.browser.webrtcIps.join(', ')}）` : '' }}
                      </template>
                    </div>
                  </div>
                  <span
                    :class="report.browser?.webrtcLeak ? 'text-rose-400' : 'text-emerald-400'"
                    class="font-medium shrink-0 ml-2"
                  >
                    {{ report.browser?.webrtcLeak ? '发现泄漏' : '安全' }}
                  </span>
                </div>

                <div class="flex items-center justify-between rounded-xl bg-slate-950/60 px-3 py-2 border border-slate-800">
                  <div>
                    <div class="text-slate-200 font-medium">系统时区 / 语言对齐</div>
                    <div class="text-slate-400 mt-0.5">
                      {{ report.browser?.timezone || '--' }} · {{ report.browser?.language || '--' }}
                    </div>
                  </div>
                  <span
                    :class="report.browser?.timezoneMismatch ? 'text-amber-400' : 'text-emerald-400'"
                    class="font-medium shrink-0 ml-2"
                  >
                    {{ report.browser?.timezoneMismatch ? '不匹配' : '一致' }}
                  </span>
                </div>
              </div>
            </div>

            <div v-if="report.intel?.sources" class="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 space-y-2.5">
              <div class="flex items-center justify-between">
                <h3 class="text-sm font-semibold text-white">多情报库地理交叉验证</h3>
                <span v-if="report.intel.geoMismatch" class="text-xs text-amber-400">
                  ⚠ 各库归属地存在差异（疑似广播 IP）
                </span>
              </div>
              <div class="overflow-x-auto">
                <table class="w-full text-xs text-left">
                  <thead class="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th class="py-1.5 pr-3">情报源</th>
                      <th class="py-1.5 pr-3">国家</th>
                      <th class="py-1.5 pr-3">城市 / 地区</th>
                      <th class="py-1.5">ASN / 组织</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-800/70">
                    <tr v-for="(src, name) in report.intel.sources" :key="name">
                      <td class="py-1.5 pr-3 font-medium text-slate-200">{{ name }}</td>
                      <td class="py-1.5 pr-3 font-mono text-slate-300">{{ src.country || '--' }}</td>
                      <td class="py-1.5 pr-3 text-slate-400 whitespace-nowrap">{{ src.city || src.region || '--' }}</td>
                      <td class="py-1.5 text-slate-400 truncate max-w-[200px]" :title="`${src.asn} ${src.asOrg}`">
                        {{ src.asn }} {{ src.asOrg }}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        <section v-else class="rounded-2xl border border-slate-800 bg-slate-900/50 p-12 text-center text-slate-400 text-sm">
          {{ loading ? '正在并发探测代理通道、AI 三平台出口与 IP 纯净度...' : '点击右上角「立即检测」开始评估当前网络出口' }}
        </section>
      </template>

      <!-- HISTORY TAB -->
      <section v-if="activeTab === 'history'" class="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div v-if="!history.length" class="text-sm text-slate-400 py-8 text-center">暂无检测记录</div>
        <div v-else class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="text-slate-400 border-b border-slate-800">
              <tr>
                <th class="py-2 pr-3">时间</th>
                <th class="py-2 pr-3">模式</th>
                <th class="py-2 pr-3">主出口 IP</th>
                <th class="py-2 pr-3">评分</th>
                <th class="py-2">AI 平台 Web 状态</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/70">
              <tr v-for="item in history" :key="item.runId">
                <td class="py-2 pr-3 text-slate-400">{{ new Date(item.timestamp).toLocaleString() }}</td>
                <td class="py-2 pr-3 text-slate-300">{{ item.proxyMode }}</td>
                <td class="py-2 pr-3 font-mono text-slate-200">{{ formatIP(item.mainIp) }} ({{ item.mainCountry || '--' }})</td>
                <td class="py-2 pr-3 font-semibold">{{ item.score }} ({{ item.riskLevel }})</td>
                <td class="py-2 flex flex-wrap gap-1.5">
                  <span
                    v-for="p in item.platforms || []"
                    :key="p.platform"
                    :class="statusPillClass(p.webStatus)"
                    class="px-2 py-0.5 rounded border"
                  >
                    {{ p.platform }}: {{ p.webStatus }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- DRIFTS TAB -->
      <section v-if="activeTab === 'drifts'" class="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div v-if="!drifts.length" class="text-sm text-slate-400 py-8 text-center">暂无出口漂移或掉线事件</div>
        <div v-else class="space-y-2">
          <div
            v-for="ev in drifts"
            :key="ev.id"
            class="rounded-xl border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs flex items-center justify-between"
          >
            <div>
              <span class="font-semibold text-amber-300 mr-2">{{ ev.eventType }}</span>
              <span class="font-mono text-slate-300">
                {{ formatIP(ev.prevIp) }} ({{ ev.prevCountry || '--' }}) → {{ formatIP(ev.newIp) }} ({{ ev.newCountry || '--' }})
              </span>
            </div>
            <span class="text-slate-500">{{ new Date(ev.createdAt).toLocaleString() }}</span>
          </div>
        </div>
      </section>
    </main>

    <!-- Settings Modal -->
    <div
      v-if="showSettings"
      class="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
    >
      <div class="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 space-y-4">
        <div class="flex items-center justify-between">
          <h2 class="text-sm font-semibold text-white">探测与告警设置</h2>
          <button @click="showSettings = false" class="text-slate-400 hover:text-white cursor-pointer">
            <X class="w-4 h-4" />
          </button>
        </div>

        <div class="space-y-3 text-xs">
          <label class="block space-y-1">
            <span class="text-slate-300">后台静默巡检间隔（秒，最小 30 秒）</span>
            <input
              v-model.number="settings.watchIntervalSec"
              type="number"
              min="30"
              class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100"
            />
          </label>

          <label class="flex items-center gap-2 text-slate-200 cursor-pointer">
            <input v-model="settings.notifyOnDrift" type="checkbox" class="rounded" />
            <span>IP 跨区漂移或代理掉线时弹出 macOS 系统通知</span>
          </label>

          <hr class="border-slate-800" />
          <div class="text-slate-400">可选增强 API Key（仅存本地 SQLite，留空即可免费使用 IPPure + 多库探测）</div>

          <label class="block space-y-1">
            <span class="text-slate-300">AbuseIPDB API Key</span>
            <input
              v-model="settings.abuseIpdbKey"
              type="password"
              placeholder="可选"
              class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100"
            />
          </label>

          <label class="block space-y-1">
            <span class="text-slate-300">IPQualityScore Key</span>
            <input
              v-model="settings.ipqsKey"
              type="password"
              placeholder="可选"
              class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100"
            />
          </label>

          <label class="block space-y-1">
            <span class="text-slate-300">Google Gemini API Key（用于真实模型列表验活）</span>
            <input
              v-model="settings.geminiApiKey"
              type="password"
              placeholder="可选"
              class="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100"
            />
          </label>
        </div>

        <div class="flex justify-end gap-2 pt-2">
          <button
            @click="showSettings = false"
            class="px-3 py-1.5 rounded-lg text-xs border border-slate-700 text-slate-300 cursor-pointer"
          >
            取消
          </button>
          <button
            @click="saveUserSettings"
            class="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-emerald-500 text-slate-950 hover:bg-emerald-400 cursor-pointer"
          >
            保存并重新检测
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
