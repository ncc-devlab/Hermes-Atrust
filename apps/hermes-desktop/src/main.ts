import { invoke, isTauri } from '@tauri-apps/api/core';
import './style.css';

interface Profile {
  name: string;
  address: string;
  domain: string;
  auto_proxy: boolean;
  enable_tun: boolean;
  socks_port: number;
  http_port: number;
  insecure_tls: boolean;
  insecure_node_tls: boolean;
}

interface ResourceEntry {
  kind: 'domain' | 'ip' | string;
  target: string;
  ports: string;
  protocol: string;
  app_id: string;
  tcp_prefers_l3: boolean;
}

interface Snapshot {
  phase: string;
  auto_proxy: boolean;
  enable_tun: boolean;
  message: string;
  is_error?: boolean;
  login_open: boolean;
  listeners: { socks5: string | null; http: string | null; pac_url: string | null };
  tun: { name: string; vip: string; route_count: number } | null;
  connected_since_ms: number | null;
  rx_bps: number;
  tx_bps: number;
  rx_bytes: number;
  tx_bytes: number;
  resource_total: number;
  resources: ResourceEntry[];
}

interface Method {
  login_domain: string;
  auth_type: string;
  auth_name: string;
}

interface LogEntry {
  id: number;
  timestamp_ms: number;
  level: 'info' | 'warn' | 'error' | string;
  source: 'desktop' | 'core' | 'auth' | string;
  message: string;
}

interface AppInfo {
  version: string;
  repo_url: string;
  license: string;
}

type ActiveTab = 'resources' | 'config' | 'ports' | 'logs';
type ResourceFilter = 'all' | 'domain' | 'ip';
type LogLevelFilter = 'all' | 'info' | 'warn' | 'error';

const icon = (name: string, size = 16) => {
  const paths: Record<string, string> = {
    shield: '<path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z"/><path d="m8.5 12 2.5 2.5L15.5 10"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    chevron: '<path d="m6 9 6 6 6-6"/>',
    check: '<path d="m5 12 4 4L19 6"/>',
    power: '<path d="M12 3v9M6.5 5.5a9 9 0 1 0 11 0"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    arrow: '<path d="M5 12h14m-5-5 5 5-5 5"/>',
    close: '<path d="M18 6 6 18M6 6l12 12"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  };
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] ?? paths.shield}</svg>`;
};

document.querySelector<HTMLDivElement>('#app')!.innerHTML = `
  <header class="topbar">
    <button id="about-trigger" type="button" class="brand-btn" title="关于 Hermes" aria-haspopup="dialog" aria-controls="about-modal">
      <div class="brand-mark">${icon('shield', 16)}</div>
      <span class="brand-name">Hermes</span>
    </button>
    <div class="gateway-picker">
      <button id="gateway-trigger" type="button" class="gateway-trigger" aria-haspopup="listbox" aria-expanded="false">
        <span id="top-dot" class="dot"></span>
        <span id="gateway-name" class="gateway-trigger-name">默认网关</span>
        ${icon('chevron', 14)}
      </button>
      <div id="gateway-menu" class="gateway-menu" role="listbox" aria-label="切换网关" hidden></div>
      <button id="add" type="button" class="circle-btn" aria-label="新增网关" title="新增网关">${icon('plus', 16)}</button>
    </div>
    <span id="version-pill" class="version-pill">v0.1.0</span>
  </header>

  <main class="workspace">
    <section class="hero-card" aria-label="连接状态与控制">
      <div class="hero-top">
        <div class="hero-identity">
          <div id="hero-icon" class="hero-icon">${icon('shield', 20)}</div>
          <div class="hero-text">
            <h1 id="hero-title" class="hero-title">准备连接 · 默认网关</h1>
            <p id="hero-subtitle" class="hero-subtitle">尚未配置网关地址</p>
          </div>
        </div>
        <button id="connect" type="button" class="btn btn-primary">${icon('power', 15)}<span>连接</span></button>
      </div>

      <div id="telemetry-bar" class="telemetry-bar" role="status" aria-live="polite">
        <div id="telemetry-live" class="telemetry-group" hidden>
          <span class="dot online"></span>
          <span>连接时长 <span id="duration-val" class="telemetry-val">00:00:00</span></span>
          <span class="telemetry-sep">|</span>
          <span class="telemetry-rate">↓ <strong id="rx-rate">0 B/s</strong></span>
          <span class="telemetry-sep">|</span>
          <span class="telemetry-rate">↑ <strong id="tx-rate">0 B/s</strong></span>
        </div>
        <span id="telemetry-notice" class="telemetry-msg">选择网关，登录后即可连接</span>
      </div>

      <div class="toggle-grid">
        <div class="toggle-card">
          <div class="toggle-meta">
            <div class="toggle-title">系统自动代理 (PAC)</div>
            <div id="auto-proxy-desc" class="toggle-desc active">默认开启 · 授权域名自动分流</div>
          </div>
          <button id="toggle-auto-proxy" type="button" class="switch" role="switch" aria-checked="true" aria-label="系统自动代理">
            <span class="switch-knob"></span>
          </button>
        </div>

        <div class="toggle-card">
          <div class="toggle-meta">
            <div class="toggle-title">TUN 虚拟网卡路由</div>
            <div id="tun-desc" class="toggle-desc">按需开启 · 可与自动代理共存</div>
          </div>
          <button id="toggle-tun" type="button" class="switch" role="switch" aria-checked="false" aria-label="TUN 虚拟网卡路由">
            <span class="switch-knob"></span>
          </button>
        </div>
      </div>

      <div id="endpoints" class="endpoints-row" hidden>
        <button type="button" class="endpoint-chip" id="chip-socks" title="点击复制 SOCKS5 地址">
          <span class="endpoint-label">SOCKS5</span><code id="socks-address">—</code>
        </button>
        <button type="button" class="endpoint-chip" id="chip-http" title="点击复制 HTTP 地址">
          <span class="endpoint-label">HTTP</span><code id="http-address">—</code>
        </button>
        <button type="button" class="endpoint-chip" id="chip-pac" title="点击复制 PAC 地址" hidden>
          <span class="endpoint-label">PAC</span><code id="pac-address">—</code>
        </button>
      </div>
    </section>

    <nav class="tabs" role="tablist" aria-label="工作区视图">
      <button type="button" class="tab-btn" id="tab-resources" data-tab="resources" role="tab" aria-selected="false">
        <span>授权资源</span><span id="resource-count" class="tab-badge">0</span>
      </button>
      <button type="button" class="tab-btn active" id="tab-config" data-tab="config" role="tab" aria-selected="true">
        <span>连接配置</span>
      </button>
      <button type="button" class="tab-btn" id="tab-ports" data-tab="ports" role="tab" aria-selected="false">
        <span>端口设置</span>
      </button>
      <button type="button" class="tab-btn" id="tab-logs" data-tab="logs" role="tab" aria-selected="false">
        <span>连接日志</span>
      </button>
    </nav>

    <section id="panel-resources" class="panel-card" role="tabpanel" hidden>
      <div class="resources-toolbar">
        <div class="search-wrap">
          ${icon('search', 14)}
          <input id="resource-search" class="search-input" type="search" placeholder="筛选域名、IP 网段或端口…" autocomplete="off" />
        </div>
        <div class="filter-pills" role="group" aria-label="资源类型筛选">
          <button type="button" class="filter-pill active" data-filter="all">全部</button>
          <button type="button" class="filter-pill" data-filter="domain">域名</button>
          <button type="button" class="filter-pill" data-filter="ip">IP 网段</button>
        </div>
      </div>
      <div id="resource-empty" class="empty-state">连接网关后，这里将自动同步并展示当前账号生效的授权资源列表。</div>
      <div id="resource-list" class="resource-list" hidden></div>
      <div id="resource-summary" class="resource-summary" hidden>
        <span id="resource-summary-text"></span>
        <span>仅授权流量经隧道转发</span>
      </div>
    </section>

    <form id="profile-form">
      <section id="panel-config" class="panel-card" role="tabpanel">
        <div class="field-grid">
          <label class="field">
            <span>配置名称</span>
            <input id="name" name="name" maxlength="100" placeholder="例如：西电校园网" autocomplete="off" />
          </label>
          <label class="field">
            <span>网关地址</span>
            <input id="address" name="address" class="mono" placeholder="https://gateway.example" spellcheck="false" autocomplete="off" />
          </label>
        </div>

        <div class="inline-row">
          <label class="field">
            <span>登录域</span>
            <input id="domain" name="domain" class="mono" list="domains" placeholder="读取后选择，或填写登录域 ID" autocomplete="off" />
            <datalist id="domains"></datalist>
          </label>
          <button id="discover" type="button" class="btn btn-soft">读取登录域</button>
        </div>
        <p id="method-hint" class="hint">支持 CAS 网页认证，验证码与 MFA 均在独立窗口中完成。</p>

        <div class="divider-row">
          <div class="session-status">
            <span id="login-dot" class="dot"></span>
            <span id="login-hint">使用网关原有登录页面进行认证</span>
          </div>
          <button id="login" type="button" class="btn btn-soft"><span>网页登录</span>${icon('arrow', 14)}</button>
        </div>

        <div id="login-actions" class="login-actions" hidden>
          <p>完成账号登录和 MFA 后将自动保存会话；也可点击「立即检查」手动重试。</p>
          <div class="login-actions-btns">
            <button id="finish-login" type="button" class="btn btn-primary">${icon('check', 15)}<span>立即检查</span></button>
            <button id="cancel-login" type="button" class="btn btn-soft">取消</button>
          </div>
        </div>

        <div class="cert-box">
          <div class="cert-box-title">证书信任设置</div>
          <div class="cert-checks">
            <label class="check-row"><input id="insecure_tls" type="checkbox" />允许网关自签证书</label>
            <label class="check-row"><input id="insecure_node_tls" type="checkbox" />允许数据节点自签证书</label>
          </div>
          <p class="hint">仅在管理员确认部署使用相应自签证书时启用。</p>
        </div>

        <div class="panel-footer">
          <div class="footer-left">
            <button id="delete" type="button" class="btn-ghost-danger">删除当前网关</button>
            <span id="save-hint" class="hint">配置仅保存在本地设备</span>
          </div>
          <button id="save" type="submit" class="btn btn-primary">保存配置</button>
        </div>
      </section>

      <section id="panel-ports" class="panel-card" role="tabpanel" hidden>
        <div class="field-grid">
          <label class="field">
            <span>SOCKS5 端口</span>
            <input id="socks_port" name="socks_port" class="mono" type="number" min="0" max="65535" required />
          </label>
          <label class="field">
            <span>HTTP 端口</span>
            <input id="http_port" name="http_port" class="mono" type="number" min="0" max="65535" required />
          </label>
        </div>
        <p class="hint">默认使用 5 位高位端口（21080 / 21081），填 0 表示自动分配可用端口。本地代理端口在连接后始终开放。</p>

        <div class="panel-footer">
          <span id="save-hint-ports" class="hint">配置仅保存在本地设备</span>
          <button id="save-ports" type="submit" class="btn btn-primary">保存配置</button>
        </div>
      </section>
    </form>

    <section id="panel-logs" class="panel-card" role="tabpanel" hidden>
      <div class="logs-toolbar">
        <div class="search-wrap">
          ${icon('search', 14)}
          <input id="log-search" class="search-input" type="search" placeholder="筛选日志关键词…" autocomplete="off" />
        </div>
        <div class="filter-pills" role="group" aria-label="日志级别筛选">
          <button type="button" class="filter-pill log-filter-pill active" data-log-level="all">全部</button>
          <button type="button" class="filter-pill log-filter-pill" data-log-level="info">信息</button>
          <button type="button" class="filter-pill log-filter-pill" data-log-level="warn">警告</button>
          <button type="button" class="filter-pill log-filter-pill" data-log-level="error">错误</button>
        </div>
        <div class="logs-actions">
          <button id="copy-logs" type="button" class="btn btn-soft btn-xs">复制</button>
          <button id="clear-logs" type="button" class="btn btn-soft btn-xs">清空</button>
        </div>
      </div>
      <div id="log-empty" class="empty-state">暂无连接日志。发起登录或连接后，这里将实时显示核心与客户端日志。</div>
      <div id="log-list" class="log-list" hidden></div>
      <div class="resource-summary">
        <span id="log-summary-text">共 0 条日志</span>
        <span>仅保留最近 500 条运行记录</span>
      </div>
    </section>
  </main>

  <div id="about-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="about-title" hidden>
    <div class="about-card">
      <div class="about-header">
        <div class="about-brand">
          <div class="about-icon">${icon('shield', 20)}</div>
          <div>
            <h2 id="about-title" class="about-title">Hermes aTrust 桌面客户端</h2>
            <p id="about-meta" class="about-meta">版本 v0.1.0 · MIT 开源许可证</p>
          </div>
        </div>
        <button id="about-close" type="button" class="modal-close" aria-label="关闭关于窗口">${icon('close', 16)}</button>
      </div>

      <p class="about-desc">
        轻量、现代的 aTrust 兼容零信任桌面客户端，基于 Rust 与 Tauri 构建，支持原生 WebView 网页认证、本地代理、系统自动代理 (PAC) 与 TUN 虚拟网卡分流。
      </p>

      <div class="about-repo">
        <div class="about-repo-info">
          <span class="about-repo-label">开源仓库地址</span>
          <button id="about-repo-url" type="button" class="about-repo-url" title="在浏览器中打开开源仓库">https://github.com/ncc-devlab/Hermes-Atrust</button>
        </div>
        <button id="about-copy-url" type="button" class="icon-btn" aria-label="复制仓库地址" title="复制仓库地址">${icon('copy', 14)}</button>
      </div>

      <div>
        <div class="about-libs-title">主要使用的开源库</div>
        <div class="about-libs">
          <div class="about-lib-row"><span class="about-lib-name">Tauri v2</span><span class="about-lib-role">跨平台桌面外壳与原生 WebView</span></div>
          <div class="about-lib-row"><span class="about-lib-name">Tokio</span><span class="about-lib-role">Rust 异步网络与并发运行时</span></div>
          <div class="about-lib-row"><span class="about-lib-name">Reqwest &amp; Rustls</span><span class="about-lib-role">HTTP 客户端与纯 Rust TLS 协议栈</span></div>
          <div class="about-lib-row"><span class="about-lib-name">tokio-tungstenite</span><span class="about-lib-role">WebSocket 隧道传输层</span></div>
          <div class="about-lib-row"><span class="about-lib-name">tun-rs</span><span class="about-lib-role">跨平台 TUN 虚拟网卡封装</span></div>
          <div class="about-lib-row"><span class="about-lib-name">Serde &amp; Tracing</span><span class="about-lib-role">数据序列化与结构化日志</span></div>
          <div class="about-lib-row"><span class="about-lib-name">Vite &amp; TypeScript</span><span class="about-lib-role">前端构建与静态类型检查</span></div>
        </div>
      </div>
    </div>
  </div>
`;

const element = <T extends HTMLElement = HTMLElement>(id: string): T => document.getElementById(id) as T;
const input = (id: string) => element<HTMLInputElement>(id);

const defaultProfile = (): Profile => ({
  name: '默认网关',
  address: '',
  domain: '',
  auto_proxy: true,
  enable_tun: false,
  socks_port: 21080,
  http_port: 21081,
  insecure_tls: false,
  insecure_node_tls: false,
});

let profiles: Profile[] = [defaultProfile()];
let selected = 0;
let autoProxy = true;
let enableTun = false;
let activeTab: ActiveTab = 'config';
let resourceFilter: ResourceFilter = 'all';
let resourceQuery = '';
let logLevelFilter: LogLevelFilter = 'all';
let logQuery = '';
let logs: LogEntry[] = [];
let lastLogId = 0;
let logError = '';
let appInfo: AppInfo = {
  version: '0.1.0',
  repo_url: 'https://github.com/ncc-devlab/Hermes-Atrust',
  license: 'MIT',
};
let menuOpen = false;
let autoSwitchedToResources = false;

let snapshot: Snapshot = {
  phase: 'idle',
  auto_proxy: true,
  enable_tun: false,
  message: '选择网关，登录后即可连接',
  login_open: false,
  listeners: { socks5: null, http: null, pac_url: null },
  tun: null,
  connected_since_ms: null,
  rx_bps: 0,
  tx_bps: 0,
  rx_bytes: 0,
  tx_bytes: 0,
  resource_total: 0,
  resources: [],
};

let busy = false;
let error = '';
let polling = false;
let configLoaded = false;
let lastPhase = '';
let unsaved = false;

function formatDuration(sinceMs: number | null): string {
  if (!sinceMs) return '00:00:00';
  const totalSec = Math.max(0, Math.floor((Date.now() - sinceMs) / 1000));
  const h = String(Math.floor(totalSec / 3600)).padStart(2, '0');
  const m = String(Math.floor((totalSec % 3600) / 60)).padStart(2, '0');
  const s = String(totalSec % 60).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

function formatRate(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  if (bps < 1024 * 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(bps / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

function hostLabel(address: string): string {
  const trimmed = address.trim();
  if (!trimmed) return '尚未配置网关地址';
  return trimmed.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
}

function capture(): Profile {
  return {
    name: input('name').value.trim() || '默认网关',
    address: input('address').value.trim(),
    domain: input('domain').value.trim(),
    auto_proxy: autoProxy,
    enable_tun: enableTun,
    socks_port: input('socks_port').valueAsNumber,
    http_port: input('http_port').valueAsNumber,
    insecure_tls: input('insecure_tls').checked,
    insecure_node_tls: input('insecure_node_tls').checked,
  };
}

function setTab(next: ActiveTab) {
  activeTab = next;
  for (const tab of ['resources', 'config', 'ports', 'logs'] as const) {
    const btn = element(`tab-${tab}`);
    const panel = element(`panel-${tab}`);
    const isCurrent = tab === next;
    btn.classList.toggle('active', isCurrent);
    btn.setAttribute('aria-selected', String(isCurrent));
    panel.hidden = !isCurrent;
  }
  if (next === 'logs') {
    void refreshLogs();
  }
}

function formatLogTime(tsMs: number): string {
  const d = new Date(tsMs);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function logSourceLabel(source: string): string {
  if (source === 'core') return '核心';
  if (source === 'auth') return '认证';
  return '桌面';
}

function filteredLogs(): LogEntry[] {
  const q = logQuery.trim().toLowerCase();
  return logs.filter((entry) => {
    if (logLevelFilter !== 'all' && entry.level !== logLevelFilter) return false;
    if (!q) return true;
    return (
      entry.message.toLowerCase().includes(q) ||
      entry.source.toLowerCase().includes(q) ||
      entry.level.toLowerCase().includes(q)
    );
  });
}

function renderLogs() {
  const list = element('log-list');
  const empty = element('log-empty');
  const wasNearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 36;
  const items = filteredLogs();

  if (items.length === 0) {
    list.hidden = true;
    empty.hidden = false;
    empty.textContent = logError
      ? `无法读取日志：${logError}（如刚更新代码，请重启桌面端进程）`
      : logs.length === 0
        ? '暂无连接日志。发起登录或连接后，这里将实时显示核心与客户端日志。'
        : '没有匹配当前筛选条件的日志。';
  } else {
    empty.hidden = true;
    list.hidden = false;
    list.replaceChildren(
      ...items.map((entry) => {
        const row = document.createElement('div');
        row.className = 'log-row';

        const time = document.createElement('span');
        time.className = 'log-time';
        time.textContent = formatLogTime(entry.timestamp_ms);

        const level = document.createElement('span');
        const levelClass = entry.level === 'error' ? 'error' : entry.level === 'warn' ? 'warn' : 'info';
        level.className = `log-level log-level-${levelClass}`;
        level.textContent = levelClass.toUpperCase();

        const source = document.createElement('span');
        source.className = 'log-source';
        source.textContent = logSourceLabel(entry.source);

        const msg = document.createElement('span');
        msg.className = 'log-msg';
        msg.textContent = entry.message;

        row.append(time, level, source, msg);
        return row;
      }),
    );
    if (wasNearBottom) {
      list.scrollTop = list.scrollHeight;
    }
  }

  element('log-summary-text').textContent = items.length === logs.length
    ? `共 ${logs.length} 条日志`
    : `显示 ${items.length} / 共 ${logs.length} 条日志`;
}

async function refreshLogs() {
  if (!isTauri()) return;
  try {
    const incoming = await invoke<LogEntry[]>('get_logs', { sinceId: lastLogId > 0 ? lastLogId : null });
    const hadError = Boolean(logError);
    logError = '';
    if (incoming.length > 0) {
      if (incoming[0].id <= lastLogId) {
        logs = [...incoming];
      } else {
        logs.push(...incoming);
      }
      if (logs.length > 500) {
        logs = logs.slice(-500);
      }
      lastLogId = incoming[incoming.length - 1].id;
      renderLogs();
    } else if (hadError) {
      renderLogs();
    }
  } catch (cause) {
    logError = typeof cause === 'string' ? cause : String(cause ?? '未知错误');
    renderLogs();
  }
}

function openAboutModal() {
  closeMenu();
  element('about-meta').textContent = `版本 v${appInfo.version} · ${appInfo.license} 开源许可证`;
  element('about-repo-url').textContent = appInfo.repo_url;
  element('about-modal').hidden = false;
}

function closeAboutModal() {
  element('about-modal').hidden = true;
}

function closeMenu() {
  menuOpen = false;
  element('gateway-menu').hidden = true;
  element('gateway-trigger').setAttribute('aria-expanded', 'false');
}

function renderGatewayMenu() {
  const idle = snapshot.phase === 'idle';
  const menu = element('gateway-menu');
  menu.replaceChildren(
    ...profiles.map((profile, index) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `gateway-menu-item ${index === selected ? 'selected' : ''}`;
      btn.setAttribute('role', 'option');
      btn.setAttribute('aria-selected', String(index === selected));
      btn.disabled = busy || !idle || !configLoaded;
      btn.innerHTML = `<span class="gateway-menu-item-main"><span class="gateway-menu-item-name"></span><span class="gateway-menu-item-host"></span></span>${index === selected ? icon('check', 14) : ''}`;
      btn.querySelector('.gateway-menu-item-name')!.textContent = profile.name;
      btn.querySelector('.gateway-menu-item-host')!.textContent = hostLabel(profile.address);
      btn.addEventListener('click', () => {
        closeMenu();
        if (index === selected) return;
        void run(async () => {
          await save();
          selected = index;
          showProfile();
        });
      });
      return btn;
    }),
  );
  element('gateway-name').textContent = profiles[selected].name;
}

function renderResources() {
  const connected = snapshot.phase === 'connected';
  const list = element('resource-list');
  const empty = element('resource-empty');
  const summary = element('resource-summary');
  element('resource-count').textContent = String(snapshot.resource_total || snapshot.resources.length);

  if (!connected) {
    list.hidden = true;
    summary.hidden = true;
    empty.hidden = false;
    empty.textContent = '连接网关后，这里将自动同步并展示当前账号生效的授权资源列表。';
    return;
  }

  const q = resourceQuery.trim().toLowerCase();
  const filtered = snapshot.resources.filter((item) => {
    if (resourceFilter !== 'all' && item.kind !== resourceFilter) return false;
    if (!q) return true;
    return (
      item.target.toLowerCase().includes(q) ||
      item.ports.toLowerCase().includes(q) ||
      item.protocol.toLowerCase().includes(q) ||
      item.app_id.toLowerCase().includes(q)
    );
  });

  if (filtered.length === 0) {
    list.hidden = true;
    empty.hidden = false;
    empty.textContent = snapshot.resources.length === 0
      ? '网关暂未下发授权资源，或正在同步中…'
      : '没有匹配当前筛选条件的授权资源。';
  } else {
    empty.hidden = true;
    list.hidden = false;
    list.replaceChildren(
      ...filtered.map((item) => {
        const row = document.createElement('div');
        row.className = 'resource-row';

        const main = document.createElement('div');
        main.className = 'resource-main';
        const target = document.createElement('div');
        target.className = 'resource-target';
        target.textContent = item.ports && item.ports !== '*' ? `${item.target}:${item.ports}` : item.target;
        const sub = document.createElement('div');
        sub.className = 'resource-sub';
        sub.textContent = item.kind === 'domain' ? '授权域名' : '授权 IP 网段';
        main.append(target, sub);

        const tags = document.createElement('div');
        tags.className = 'resource-tags';
        const protoTag = document.createElement('span');
        protoTag.className = 'tag';
        protoTag.textContent = item.protocol.toUpperCase();

        const routeTag = document.createElement('span');
        routeTag.className = 'tag tag-accent';
        if (snapshot.auto_proxy && snapshot.enable_tun) {
          routeTag.textContent = item.kind === 'domain' ? 'PAC + TUN' : 'TUN + 代理';
        } else if (snapshot.enable_tun) {
          routeTag.textContent = 'TUN';
        } else if (snapshot.auto_proxy) {
          routeTag.textContent = 'PAC';
        } else {
          routeTag.textContent = '本地代理';
        }
        tags.append(protoTag, routeTag);

        row.append(main, tags);
        return row;
      }),
    );
  }

  summary.hidden = false;
  const total = snapshot.resource_total || snapshot.resources.length;
  element('resource-summary-text').textContent =
    filtered.length === total
      ? `已同步 ${total} 条网关授权策略`
      : `显示 ${filtered.length} / 共 ${total} 条网关授权策略`;
}

function showProfile() {
  const profile = profiles[selected];
  autoProxy = profile.auto_proxy ?? true;
  enableTun = profile.enable_tun ?? false;
  for (const key of ['name', 'address', 'domain', 'socks_port', 'http_port'] as const) {
    input(key).value = String(profile[key]);
  }
  for (const key of ['insecure_tls', 'insecure_node_tls'] as const) {
    input(key).checked = profile[key];
  }
  element('domains').replaceChildren();
  element('method-hint').textContent = '支持 CAS 网页认证，验证码与 MFA 均在独立窗口中完成。';
  renderGatewayMenu();
  update();
}

function update() {
  const idle = snapshot.phase === 'idle';
  const connected = snapshot.phase === 'connected';
  const running = ['starting', 'connected', 'stopping'].includes(snapshot.phase);
  const effectiveAutoProxy = running ? snapshot.auto_proxy : autoProxy;
  const effectiveTun = running ? snapshot.enable_tun : enableTun;
  const currentName = profiles[selected]?.name || '默认网关';
  const currentHost = hostLabel(input('address').value || profiles[selected]?.address || '');

  const topDot = element('top-dot');
  topDot.className = `dot ${connected ? 'online' : error || snapshot.is_error ? 'error' : running ? 'busy' : ''}`;
  element('hero-icon').classList.toggle('online', connected);
  element('gateway-name').textContent = currentName;

  const phaseTitle: Record<string, string> = {
    idle: `准备连接 · ${currentName}`,
    discovering: `正在读取登录域 · ${currentName}`,
    login_preparing: `准备网页登录 · ${currentName}`,
    login: `等待网页登录 · ${currentName}`,
    login_verifying: `正在验证会话 · ${currentName}`,
    starting: `正在连接 · ${currentName}`,
    connected: `已连接 · ${currentName}`,
    stopping: `正在断开 · ${currentName}`,
  };
  element('hero-title').textContent = phaseTitle[snapshot.phase] ?? currentName;
  element('hero-subtitle').textContent = connected
    ? `${currentHost} · 会话有效`
    : currentHost;

  const hasError = Boolean(error || snapshot.is_error);
  const telemetryBar = element('telemetry-bar');
  telemetryBar.classList.toggle('error', hasError);
  const showLive = connected && !hasError;
  element('telemetry-live').hidden = !showLive;
  element('telemetry-notice').hidden = showLive;
  if (showLive) {
    element('duration-val').textContent = formatDuration(snapshot.connected_since_ms);
    element('rx-rate').textContent = formatRate(snapshot.rx_bps);
    element('tx-rate').textContent = formatRate(snapshot.tx_bps);
  } else {
    element('telemetry-notice').textContent = error || snapshot.message;
  }

  const autoSwitch = element<HTMLButtonElement>('toggle-auto-proxy');
  autoSwitch.setAttribute('aria-checked', String(effectiveAutoProxy));
  autoSwitch.disabled = busy || !idle || !configLoaded;
  const autoDesc = element('auto-proxy-desc');
  autoDesc.classList.toggle('active', effectiveAutoProxy);
  autoDesc.textContent = connected && effectiveAutoProxy
    ? '已接管系统 PAC 自动分流'
    : effectiveAutoProxy
      ? '默认开启 · 授权域名自动分流'
      : '已关闭 · 仅使用本地代理端口';

  const tunSwitch = element<HTMLButtonElement>('toggle-tun');
  tunSwitch.setAttribute('aria-checked', String(effectiveTun));
  tunSwitch.disabled = busy || !idle || !configLoaded;
  const tunDesc = element('tun-desc');
  tunDesc.classList.toggle('active', effectiveTun);
  tunDesc.textContent = connected && snapshot.tun
    ? `${snapshot.tun.name} · VIP ${snapshot.tun.vip} (${snapshot.tun.route_count} 条路由)`
    : effectiveTun
      ? '已开启 · 需管理员权限（与 PAC 共存）'
      : '按需开启 · 可与自动代理共存';

  element('endpoints').hidden = !connected;
  element('socks-address').textContent = snapshot.listeners.socks5 ?? '未启用';
  element('http-address').textContent = snapshot.listeners.http ?? '未启用';
  const pacChip = element('chip-pac');
  pacChip.hidden = !snapshot.listeners.pac_url;
  element('pac-address').textContent = snapshot.listeners.pac_url
    ? snapshot.listeners.pac_url.replace(/^http:\/\/127\.0\.0\.1/, '')
    : '—';

  const connect = element<HTMLButtonElement>('connect');
  connect.disabled = busy || (!idle && !running) || snapshot.phase === 'stopping' || !configLoaded;
  connect.className = `btn ${running ? 'btn-disconnect' : 'btn-primary'}`;
  connect.querySelector('span')!.textContent = running
    ? snapshot.phase === 'stopping'
      ? '正在停止'
      : '断开连接'
    : '连接';

  element<HTMLButtonElement>('gateway-trigger').disabled = busy || !idle || !configLoaded;
  for (const id of [
    'name',
    'address',
    'domain',
    'socks_port',
    'http_port',
    'insecure_tls',
    'insecure_node_tls',
    'discover',
    'login',
    'save',
    'save-ports',
    'add',
    'delete',
  ]) {
    (element(id) as HTMLInputElement | HTMLButtonElement).disabled = busy || !idle || !configLoaded;
  }
  element<HTMLButtonElement>('delete').disabled ||= profiles.length <= 1;

  element('login-actions').hidden = !snapshot.login_open;
  element<HTMLButtonElement>('finish-login').disabled = busy || snapshot.phase === 'login_verifying';
  element<HTMLButtonElement>('cancel-login').disabled = busy;
  element('login-dot').className = `dot ${connected ? 'online' : snapshot.login_open ? 'busy' : ''}`;
  element('login-hint').textContent = snapshot.login_open
    ? '完成验证后会自动保存登录会话'
    : connected
      ? '当前会话有效，每 5 秒自动检测更新'
      : '使用网关原有登录页面进行认证';

  const saveText = unsaved ? '有尚未保存的修改' : '配置仅保存在本地设备';
  element('save-hint').textContent = saveText;
  element('save-hint-ports').textContent = saveText;

  renderGatewayMenu();
  renderResources();
  document.documentElement.dataset.phase = snapshot.phase;
}

async function refresh() {
  snapshot = await invoke<Snapshot>('status');
  if (snapshot.phase !== lastPhase) {
    error = '';
    if (snapshot.phase === 'connected' && !autoSwitchedToResources) {
      autoSwitchedToResources = true;
      setTab('resources');
    }
    if (snapshot.phase === 'idle') {
      autoSwitchedToResources = false;
    }
    lastPhase = snapshot.phase;
  }
  update();
}

async function run(action: () => Promise<void>) {
  if (busy) return;
  busy = true;
  error = '';
  update();
  try {
    await action();
  } catch (cause) {
    error = typeof cause === 'string' ? cause : '操作失败，请重试';
  } finally {
    busy = false;
    const commandError = error;
    try {
      await refresh();
    } catch {
      if (!commandError) error = '无法获取客户端状态';
    }
    error = commandError || error;
    update();
  }
}

async function save() {
  const form = element<HTMLFormElement>('profile-form');
  if (!form.reportValidity()) {
    setTab('ports');
    throw '请检查配置中的端口范围';
  }
  profiles[selected] = capture();
  await invoke('save_profiles', { profiles });
  unsaved = false;
  renderGatewayMenu();
}

function bindCopyChip(chipId: string, getter: () => string | null) {
  const chip = element<HTMLButtonElement>(chipId);
  let timer: number | undefined;
  chip.addEventListener('click', () => {
    const value = getter();
    if (!value) return;
    void navigator.clipboard?.writeText(value).catch(() => {});
    chip.classList.add('copied');
    const code = chip.querySelector('code')!;
    const prev = code.textContent;
    code.textContent = '已复制';
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      chip.classList.remove('copied');
      code.textContent = prev;
    }, 1100);
  });
}

bindCopyChip('chip-socks', () => snapshot.listeners.socks5);
bindCopyChip('chip-http', () => snapshot.listeners.http);
bindCopyChip('chip-pac', () => snapshot.listeners.pac_url);

element('gateway-trigger').addEventListener('click', (event) => {
  event.stopPropagation();
  menuOpen = !menuOpen;
  element('gateway-menu').hidden = !menuOpen;
  element('gateway-trigger').setAttribute('aria-expanded', String(menuOpen));
});
document.addEventListener('click', () => {
  if (menuOpen) closeMenu();
});

document.querySelectorAll<HTMLButtonElement>('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const next = btn.dataset.tab as ActiveTab;
    if (next) setTab(next);
  });
});

document.querySelectorAll<HTMLButtonElement>('.filter-pill[data-filter]').forEach((btn) => {
  btn.addEventListener('click', () => {
    resourceFilter = (btn.dataset.filter as ResourceFilter) ?? 'all';
    document.querySelectorAll('.filter-pill[data-filter]').forEach((p) => p.classList.toggle('active', p === btn));
    renderResources();
  });
});

element<HTMLInputElement>('resource-search').addEventListener('input', (event) => {
  resourceQuery = (event.target as HTMLInputElement).value;
  renderResources();
});

document.querySelectorAll<HTMLButtonElement>('.filter-pill[data-log-level]').forEach((btn) => {
  btn.addEventListener('click', () => {
    logLevelFilter = (btn.dataset.logLevel as LogLevelFilter) ?? 'all';
    document.querySelectorAll('.filter-pill[data-log-level]').forEach((p) => p.classList.toggle('active', p === btn));
    renderLogs();
  });
});

element<HTMLInputElement>('log-search').addEventListener('input', (event) => {
  logQuery = (event.target as HTMLInputElement).value;
  renderLogs();
});

element('copy-logs').addEventListener('click', () => {
  const btn = element<HTMLButtonElement>('copy-logs');
  const lines = filteredLogs().map(
    (entry) => `[${formatLogTime(entry.timestamp_ms)}] [${entry.level.toUpperCase()}] [${entry.source}] ${entry.message}`,
  );
  if (lines.length === 0) return;
  void navigator.clipboard?.writeText(lines.join('\n')).catch(() => {});
  const prev = btn.textContent;
  btn.textContent = '已复制';
  window.setTimeout(() => {
    btn.textContent = prev;
  }, 1100);
});

element('clear-logs').addEventListener('click', () => {
  logs = [];
  renderLogs();
  if (isTauri()) {
    void invoke('clear_logs').catch(() => {});
  }
});

element('about-trigger').addEventListener('click', () => {
  openAboutModal();
});
element('about-close').addEventListener('click', () => {
  closeAboutModal();
});
element('about-modal').addEventListener('click', (event) => {
  if (event.target === element('about-modal')) {
    closeAboutModal();
  }
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !element('about-modal').hidden) {
    closeAboutModal();
  }
});
let aboutCopyTimer: number | undefined;
element('about-copy-url').addEventListener('click', () => {
  const btn = element<HTMLButtonElement>('about-copy-url');
  void navigator.clipboard?.writeText(appInfo.repo_url).catch(() => {});
  btn.classList.add('copied');
  btn.innerHTML = icon('check', 14);
  btn.title = '已复制';
  window.clearTimeout(aboutCopyTimer);
  aboutCopyTimer = window.setTimeout(() => {
    btn.classList.remove('copied');
    btn.innerHTML = icon('copy', 14);
    btn.title = '复制仓库地址';
  }, 1100);
});
element('about-repo-url').addEventListener('click', () => {
  if (isTauri()) {
    void invoke('open_repo_url').catch(() => {});
  } else {
    window.open(appInfo.repo_url, '_blank', 'noopener,noreferrer');
  }
});

element('toggle-auto-proxy').addEventListener('click', () => {
  autoProxy = !autoProxy;
  unsaved = true;
  update();
  if (configLoaded && element<HTMLFormElement>('profile-form').checkValidity()) {
    void run(save);
  }
});

element('toggle-tun').addEventListener('click', () => {
  enableTun = !enableTun;
  unsaved = true;
  update();
  if (configLoaded && element<HTMLFormElement>('profile-form').checkValidity()) {
    void run(save);
  }
});

element('profile-form').addEventListener('input', () => {
  unsaved = true;
  update();
});
element('profile-form').addEventListener('submit', (event) => {
  event.preventDefault();
  void run(save);
});

element('add').addEventListener('click', () =>
  run(async () => {
    closeMenu();
    await save();
    profiles.push({ ...defaultProfile(), name: `网关 ${profiles.length + 1}` });
    await invoke('save_profiles', { profiles });
    selected = profiles.length - 1;
    setTab('config');
    showProfile();
  }),
);

element('delete').addEventListener('click', () =>
  run(async () => {
    const remaining = profiles.filter((_, index) => index !== selected);
    await invoke('save_profiles', { profiles: remaining });
    profiles = remaining;
    selected = Math.min(selected, profiles.length - 1);
    unsaved = false;
    showProfile();
  }),
);

element('discover').addEventListener('click', () =>
  run(async () => {
    await save();
    const methods = await invoke<Method[]>('discover', { profile: profiles[selected] });
    const cas = methods.filter((method) => method.auth_type === 'auth/cas');
    element('domains').replaceChildren(
      ...cas.map((method) => {
        const option = document.createElement('option');
        option.value = method.login_domain;
        option.label = method.auth_name;
        return option;
      }),
    );
    if (!cas.some((method) => method.login_domain === input('domain').value) && cas[0]) {
      input('domain').value = cas[0].login_domain;
    }
    element('method-hint').textContent = cas.length
      ? `发现 ${cas.length} 个 CAS 登录域：${cas.map((method) => method.auth_name).join('、')}`
      : '该网关未提供 CAS 登录域，暂不支持其登录方式。';
    unsaved = true;
  }),
);

element('login').addEventListener('click', () =>
  run(async () => {
    await save();
    await invoke('start_login', { profile: profiles[selected] });
  }),
);
element('finish-login').addEventListener('click', () =>
  run(async () => {
    await invoke('finish_login');
  }),
);
element('cancel-login').addEventListener('click', () =>
  run(async () => {
    await invoke('cancel_login');
  }),
);

element('connect').addEventListener('click', () =>
  run(async () => {
    if (['starting', 'connected'].includes(snapshot.phase)) {
      await invoke('stop_core');
    } else {
      await save();
      await invoke('start_core', { profile: profiles[selected] });
    }
  }),
);

async function start() {
  setTab('config');
  showProfile();
  renderLogs();
  if (!isTauri()) {
    error = '请通过 Hermes 桌面程序打开此界面。';
    update();
    return;
  }
  try {
    appInfo = await invoke<AppInfo>('app_info');
    element('version-pill').textContent = `v${appInfo.version}`;
  } catch {
    // Keep fallback version info.
  }
  try {
    profiles = await invoke<Profile[]>('load_profiles');
    selected = Math.max(
      0,
      profiles.findIndex((profile) => profile.address.trim()),
    );
    configLoaded = true;
    showProfile();
    await refresh();
    await refreshLogs();
  } catch (cause) {
    error = typeof cause === 'string' ? cause : '无法读取配置';
    update();
  }
  window.setInterval(async () => {
    if (polling) return;
    polling = true;
    try {
      await refresh();
      await refreshLogs();
    } catch {
      error = '无法获取客户端状态';
      update();
    } finally {
      polling = false;
    }
  }, 700);
}

void start();
