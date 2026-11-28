# IP-Sentinel (`ai-tools`)

本地 macOS 桌面应用，用于检测 **Claude / ChatGPT / Gemini** 的真实出口 IP、分流路由一致性、IP 纯净度与浏览器侧泄漏风险。

## 核心能力

- **AI 三平台分路出口检测**：分别探测 `claude.ai/cdn-cgi/trace`、`chatgpt.com/cdn-cgi/trace` 与 Gemini 入口，一眼识别分流规则下各平台是否走了不同节点或漏回直连。
- **双栈与代理对照**：对比「当前系统代理 / 手动指定代理（HTTP / SOCKS5）」与「强制直连（Direct）」，秒级发现代理掉线或 IPv6 泄漏。
- **Go + Chromium 双重验证**：Go 1.25 内核负责多通道拨号、DNS 泄漏（`edns.ip-api.com`）与多源情报缓存；Electron Chromium 真实栈负责 Web 端 Cloudflare 盾检测、WebRTC STUN 泄漏与系统时区/语言一致性检查。
- **透明 100 分制评分**：聚合 `ipapi.is`、`ipinfo.io`、`ip-api.com`（可选接入 AbuseIPDB / IPQualityScore / Gemini Key），每项扣分均透明可解释，并通过 SQLite 缓存节省免费配额。
- **macOS 菜单栏常驻与漂移告警**：后台定时轻量巡检（不消耗情报库配额），发现跨区跳 IP 或代理掉线即触发系统通知。

## 技术边界声明

- 本工具评估的是**网络出口层与浏览器环境一致性**，无法 100% 预测由账号注册权重、支付方式或高频并发引起的账号级封号。

## 本地开发与构建

### 1. 运行 Go 内核测试与编译

```bash
npm run test:core
npm run build:core
```

### 2. 安装桌面端依赖并启动开发模式

```bash
npm --prefix app install
npm run dev:app
```

### 3. 运行前端测试与打包 macOS 应用

```bash
npm run test:app
npm run typecheck:app
npm run package:mac
```
