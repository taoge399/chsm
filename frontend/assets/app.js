/* CHSM 前端（内部精简版）
   单文件 SPA：登录 / 首页 / 主机管理 / 体检与修复 / 漏洞扫描 / 脚本部署 / 安全报告 / 设置
   无第三方依赖，所有图标为内联 SVG。 */

const S = {
  user: null, csrf: '', page: 'home', assets: [], bps: [],
  ver: null, dash: null,
  hostId: null, state: null, task: null, poll: null, checkTab: 'all', bpId: '',
  selHosts: [], batch: null, batchView: 'single', fromBatch: false, batchSel: [],
  scripts: [], scriptRuns: [], scriptRun: null, scriptPoll: null, scriptPollGen: 0, scriptPollKick: null,
  scriptHostSel: [], scriptRunScriptId: null,
  vuln: null, vulnDb: null, vulnSel: [], vulnInit: false, vulnHistory: [], vulnBusy: false, vulnSyncPoll: null,
  vulnTab: 'sys', appMeta: null, appSel: [], appInit: false, appHistory: [], appBusy: false, appResult: null, appSyncPoll: null,
  appTarget: 'business',
  report: null, hostQ: '', hostEnv: 'all', confirmCb: null,
  cloudCfg: null, cloudInstances: null, cloudBusy: false, cloudHostCheck: {},
};

/* ---------------- 基础工具 ---------------- */

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function pad2(n) { return String(n).padStart(2, '0'); }

function fmtTime(ts, full) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (isNaN(d.getTime())) return String(ts).replace('T', ' ').slice(0, 19);
  const s = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return full ? `${s}:${pad2(d.getSeconds())}` : s;
}

function relTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  if (isNaN(d.getTime())) return String(ts).slice(0, 16);
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 0) return fmtTime(ts);
  if (diff < 60) return '刚刚';
  if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
  if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
  if (diff < 86400 * 7) return Math.floor(diff / 86400) + ' 天前';
  return fmtTime(ts);
}

function toast(msg, isErr = false) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = 'toast'; }, 3400);
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: 'same-origin' };
  if (method === 'GET') opt.cache = 'no-store';
  if (method !== 'GET') {
    opt.headers['Content-Type'] = 'application/json';
    if (S.csrf) opt.headers['X-CSRF-Token'] = S.csrf;
    opt.body = JSON.stringify(body || {});
  }
  const res = await fetch(path, opt);
  let data = null;
  try { data = await res.json(); } catch (_) { data = null; }
  if (res.status === 401) {
    S.user = null;
    S.csrf = '';
    render();
    throw new Error('未登录或登录已过期');
  }
  if (!res.ok || !data || data.code !== 0) {
    const err = new Error((data && data.message) || ('请求失败（' + res.status + '）'));
    err.hint = data && data.hint;
    throw err;
  }
  return data.data;
}

function showErr(e) {
  toast(e.message + (e.hint ? '：' + e.hint : ''), true);
}

function can(perm) {
  return !!(S.user && S.user.permissions && S.user.permissions.includes(perm));
}

function initials(name) {
  const s = String(name || '?').trim();
  return s.slice(0, 1).toUpperCase();
}

function hostInitials(name) {
  const parts = String(name || '?').split(/[-_.\s]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return String(name || '?').slice(0, 2).toUpperCase();
}

/* ---------------- 图标 ---------------- */

const ICONS = {
  shield: '<path d="M12 3l7 2.8v5.4c0 4.6-3 8.4-7 9.8-4-1.4-7-5.2-7-9.8V5.8L12 3z"/><path d="M9 12l2 2 4-4"/>',
  home: '<path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/><path d="M10 20v-5h4v5"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  tool: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
  fileText: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/>',
  sliders: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5"/><path d="M12 3v12"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
  refresh: '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 21v-5h5"/><path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>',
  check: '<path d="M20 6L9 17l-5-5"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.8"/>',
  x: '<path d="M18 6L6 18M6 6l12 12"/>',
  xCircle: '<circle cx="12" cy="12" r="9"/><path d="M15 9l-6 6M9 9l6 6"/>',
  alert: '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L20 3M16 7l3 3M13 10l2 2"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v5M14 11v5"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
  play: '<path d="M6 4l14 8-14 8V4z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chevronRight: '<path d="M9 18l6-6-6-6"/>',
  dot: '<circle cx="12" cy="12" r="3.5" fill="currentColor" stroke="none"/>',
  layers: '<path d="M12 2l10 5-10 5L2 7l10-5z"/><path d="M2 12l10 5 10-5"/><path d="M2 17l10 5 10-5"/>',
  eye: '<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>',
  terminal: '<path d="M4 17l6-6-6-6"/><path d="M12 19h8"/>',
  bug: '<path d="M8 6l-2-2M16 6l2-2M9 4h6"/><path d="M7 10h10v5a5 5 0 0 1-10 0v-5z"/><path d="M4 13h3M17 13h3M5 19l2.2-1.6M19 19l-2.2-1.6"/>',
  chevronLeft: '<path d="M15 18l-6-6 6-6"/>',
  cloud: '<path d="M18 10a5 5 0 0 0-9.6-1.5A4 4 0 0 0 6 16h11a3.5 3.5 0 0 0 1-6.9z"/>',
};

function ico(name, cls = '') {
  return `<svg class="ic${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}

function logoMark() {
  return `<div class="brand-mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 2.8v5.4c0 4.6-3 8.4-7 9.8-4-1.4-7-5.2-7-9.8V5.8L12 3z"/><path d="M9 12l2 2 4-4"/></svg></div>`;
}

/* ---------------- 语义映射 ---------------- */

const ENV_META = {
  production: { badge: 'err', ava: 'red' },
  staging: { badge: 'warn', ava: 'amber' },
  test: { badge: 'info', ava: '' },
  delivery: { badge: 'violet', ava: 'violet' },
  '': { badge: 'warn', ava: '' },
};

function envBadgeCls(env) { return (ENV_META[env] || {}).badge || 'slate'; }
function envAvaCls(env) { return (ENV_META[env] || {}).ava || ''; }

function statusMeta(status) {
  if (status === 'online') return { cls: 'ok', label: '在线' };
  if (status === 'offline') return { cls: 'err', label: '不可达' };
  return { cls: 'slate', label: '未知' };
}

const RUN_STATUS = {
  checked: { cls: 'info', label: '已体检' },
  executing: { cls: 'warn', label: '修复中' },
  fixed: { cls: 'ok', label: '已修复' },
  verified: { cls: 'ok', label: '已复验' },
  failed: { cls: 'err', label: '修复失败' },
};

const TASK_STATUS = {
  running: { cls: 'info', label: '执行中' },
  success: { cls: 'ok', label: '成功' },
  partial: { cls: 'warn', label: '部分成功' },
  failed: { cls: 'err', label: '失败' },
  stopped: { cls: 'warn', label: '已急停' },
  skipped: { cls: 'slate', label: '已跳过' },
};

const ACTIONS = {
  'run.checked': ['完成体检', 'shield', 'green'],
  'run.batch_checked': ['批量体检', 'shield', 'green'],
  'run.verified': ['完成复验', 'checkCircle', 'green'],
  'script.created': ['新增脚本', 'terminal', 'blue'],
  'script.updated': ['修改脚本', 'terminal', 'slate'],
  'script.deleted': ['删除脚本', 'trash', 'red'],
  'script.run_started': ['执行脚本', 'play', 'blue'],
  'script.run_finished': ['脚本执行结束', 'terminal', 'green'],
  'script.run_stopped': ['急停脚本任务', 'stop', 'amber'],
  'vuln.scan': ['漏洞扫描', 'bug', 'amber'],
  'appscan.scan': ['应用漏洞扫描', 'bug', 'amber'],
  'order.plan_built': ['生成修复计划', 'fileText', 'slate'],
  'order.precheck': ['执行预检', 'search', 'slate'],
  'task.created': ['创建修复任务', 'tool', 'blue'],
  'task.finished': ['修复任务结束', 'checkCircle', 'green'],
  'task.emergency_stop': ['急停修复任务', 'stop', 'red'],
  'task.host_failed': ['主机修复失败', 'xCircle', 'red'],
  'task.interrupted': ['任务中断', 'alert', 'amber'],
  'report.generated': ['生成安全报告', 'fileText', 'violet'],
  'asset.created': ['新增主机', 'plus', 'blue'],
  'asset.updated': ['修改主机', 'tool', 'slate'],
  'asset.detached': ['移除主机', 'trash', 'red'],
  'asset.imported': ['批量导入主机', 'upload', 'blue'],
  'asset.trust_host': ['登记主机指纹', 'key', 'amber'],
  'asset.connection_test': ['连通性测试', 'activity', 'blue'],
  'auth.login': ['登录控制台', 'user', 'slate'],
  'auth.login_failed': ['登录失败', 'lock', 'red'],
  'auth.logout': ['退出登录', 'logout', 'slate'],
  'auth.password_changed': ['修改口令', 'lock', 'amber'],
  'user.created': ['创建用户', 'user', 'blue'],
  'user.unlocked': ['解锁用户', 'key', 'amber'],
  'system.rules_reloaded': ['重新加载规则包', 'refresh', 'blue'],
};

function actionInfo(action) {
  const hit = ACTIONS[action];
  if (hit) return hit;
  return [action || '操作', 'activity', 'slate'];
}

/* ---------------- 路由 ---------------- */

function go(page) {
  S.page = page;
  if (location.hash !== '#/' + page) location.hash = '#/' + page;
  window.scrollTo(0, 0);
  render();
}

function pageFromHash() {
  const m = (location.hash || '').match(/^#\/([a-z]+)/);
  const p = m ? m[1] : 'home';
  return ['home', 'hosts', 'check', 'vuln', 'scripts', 'report', 'settings'].includes(p) ? p : 'home';
}

window.addEventListener('hashchange', () => {
  const p = pageFromHash();
  if (p !== S.page) { S.page = p; window.scrollTo(0, 0); render(); }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
});

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) kickScriptPoll();
});
window.addEventListener('focus', () => kickScriptPoll());

/* ---------------- 外壳 ---------------- */

const NAV_MAIN = [
  { id: 'home', icon: 'home', label: '安全总览' },
  { id: 'hosts', icon: 'server', label: '主机管理' },
  { id: 'check', icon: 'shield', label: '体检与修复' },
  { id: 'vuln', icon: 'bug', label: '漏洞扫描' },
  { id: 'scripts', icon: 'terminal', label: '脚本部署' },
  { id: 'report', icon: 'fileText', label: '安全报告' },
];
const NAV_SYS = [{ id: 'settings', icon: 'sliders', label: '系统设置' }];
const TITLES = { home: '安全总览', hosts: '主机管理', check: '体检与修复', vuln: '漏洞扫描', scripts: '脚本部署', report: '安全报告', settings: '系统设置' };

function navLink(n) {
  return `<a href="#/${n.id}" class="${S.page === n.id ? 'active' : ''}" title="${n.label}">${ico(n.icon)}<span class="txt">${n.label}</span></a>`;
}

function shell(inner) {
  const u = S.user;
  const ex = S.ver && S.ver.executor;
  const simulated = !ex || ex.simulated;
  const chip = ex
    ? `<span class="chip" title="当前执行通道"><span class="dot ${simulated ? 'warn' : ''}"></span>${simulated ? '仿真模式' : 'SSH 真实执行'}</span>`
    : '';
  return `
  <div class="app">
    <aside class="sidebar">
      <div class="brand">${logoMark()}<div class="brand-text"><b>CHSM</b><span>主机安全体检与修复</span></div></div>
      <div class="nav-label">工作台</div>
      <nav class="nav">${NAV_MAIN.map(navLink).join('')}</nav>
      <div class="nav-label">系统</div>
      <nav class="nav">${NAV_SYS.map(navLink).join('')}</nav>
      <div class="side-spacer"></div>
      <div class="side-status">
        <span class="dot ${simulated ? 'warn' : ''}"></span>
        <div>${ex ? (simulated ? '仿真执行通道' : 'SSH 真实执行') : '平台运行中'}
          <small>${S.ver && S.ver.rules_pack && S.ver.rules_pack.active ? '规则包 ' + esc(S.ver.rules_pack.active) : '内部精简版'}</small>
        </div>
      </div>
      <div class="side-user">
        <div class="avatar">${esc(initials(u.display || u.username))}</div>
        <div class="u-txt"><div class="nm">${esc(u.display || u.username)}</div><div class="rl">${esc(u.role_label || u.role)}</div></div>
        <button class="icon-dark" title="退出登录" aria-label="退出登录" onclick="doLogout()">${ico('logout')}</button>
      </div>
    </aside>
    <div class="main">
      <header class="topbar">
        <div class="crumb"><span>CHSM</span><span class="sep">/</span><b>${esc(TITLES[S.page] || '')}</b></div>
        <div class="top-right">${chip}</div>
      </header>
      <div class="page" id="page">${inner}</div>
    </div>
    <div id="modalRoot"></div>
  </div>`;
}

function pageHead(title, sub, actions) {
  return `<div class="page-head">
    <div><h1 class="page-title">${esc(title)}</h1>${sub ? `<p class="page-sub">${esc(sub)}</p>` : ''}</div>
    ${actions ? `<div class="page-actions">${actions}</div>` : ''}
  </div>`;
}

function render() {
  const app = document.getElementById('app');
  if (!S.user) { app.innerHTML = loginView(); return; }
  if (S.page !== 'check') stopPoll();
  if (S.page !== 'scripts') stopScriptPoll();
  if (S.page !== 'vuln') stopVulnSyncPoll();
  if (S.page === 'home') return renderHome();
  if (S.page === 'hosts') return renderHosts();
  if (S.page === 'check') return renderCheck();
  if (S.page === 'vuln') return renderVuln();
  if (S.page === 'scripts') return renderScripts();
  if (S.page === 'report') return renderReport();
  if (S.page === 'settings') return renderSettings();
  renderHome();
}

/* ---------------- 弹窗 ---------------- */

function openModal(innerHtml, wide) {
  const root = document.getElementById('modalRoot');
  if (!root) return;
  root.innerHTML = `<div class="mask" id="mask" onclick="if(event.target.id==='mask')closeModal()">
    <div class="modal${wide ? ' wide' : ''}" role="dialog" aria-modal="true">${innerHtml}</div></div>`;
  const f = root.querySelector('.modal-body input, .modal-body textarea, .modal-body select');
  if (f) setTimeout(() => { try { f.focus(); } catch (_) { /* ignore */ } }, 30);
}

function closeModal() {
  const root = document.getElementById('modalRoot');
  if (root) root.innerHTML = '';
  S.confirmCb = null;
}

function modalHead(title, sub) {
  return `<div class="modal-head"><div><h3 class="modal-title">${esc(title)}</h3>${sub ? `<p class="modal-sub">${esc(sub)}</p>` : ''}</div>
    <button class="modal-x" onclick="closeModal()" aria-label="关闭">${ico('x')}</button></div>`;
}

function confirmDialog(opts) {
  S.confirmCb = opts.onOk || null;
  openModal(`
    ${modalHead(opts.title || '请确认', opts.sub || '')}
    <div class="modal-body">${opts.html || ''}</div>
    <div class="modal-foot">
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn ${opts.danger === false ? 'primary' : 'danger-solid'}" onclick="confirmDialogOk()">${esc(opts.okText || '确认')}</button>
    </div>`);
}

async function confirmDialogOk() {
  const cb = S.confirmCb;
  S.confirmCb = null;
  closeModal();
  if (cb) { try { await cb(); } catch (e) { showErr(e); } }
}

/* ---------------- 登录 ---------------- */

function loginHero() {
  const points = [
    ['shield', '基线体检', '按蓝图规则逐项采集、判定合规，不改动主机'],
    ['tool', '一键修复', '自动执行可修项，支持逐项修复与急停'],
    ['refresh', '失败回滚', '执行前采集快照，单机失败自动还原'],
    ['fileText', '复验报告', '按真实读数复验，导出 HTML / Markdown 报告'],
  ];
  return `
  <section class="login-hero">
    <div class="hero-top"><div class="hero-brand">${logoMark()} CHSM</div></div>
    <div class="hero-mid">
      <h1 class="hero-title">主机安全<br><em>体检与修复</em>平台</h1>
      <p class="hero-sub">把主机基线加固从手工操作变成一次清晰的向导：体检、修复、复验、报告。</p>
      <ul class="hero-list">${points.map((p) => `
        <li class="hero-item"><div class="hi-ico">${ico(p[0])}</div>
          <div><div class="hi-t">${p[1]}</div><div class="hi-d">${p[2]}</div></div></li>`).join('')}
      </ul>
    </div>
    <div class="hero-foot"><span>CHSM · 内部精简版</span><span class="seq"><i></i> 选主机 → 体检 → 修复 → 复验 → 报告</span></div>
  </section>`;
}

function loginView() {
  return `
  <div class="login">
    ${loginHero()}
    <section class="login-panel">
      <form class="login-card" onsubmit="event.preventDefault();doLogin();">
        <div class="login-mobile-brand">${logoMark()} CHSM</div>
        <h2>登录控制台</h2>
        <p class="lead">使用平台账号进入主机安全体检与修复平台</p>
        <div class="login-err" id="loginErr"></div>
        <div class="field"><label for="lgUser">用户名</label>
          <div class="input-ico">${ico('user')}<input id="lgUser" autocomplete="username" placeholder="请输入用户名" value="admin"></div></div>
        <div class="field"><label for="lgPass">口令</label>
          <div class="input-ico">${ico('lock')}<input id="lgPass" type="password" autocomplete="current-password" placeholder="请输入口令"></div></div>
        <button class="btn primary block lg" type="submit">登录 ${ico('arrowRight')}</button>
      </form>
    </section>
  </div>`;
}

async function doLogin() {
  const uEl = document.getElementById('lgUser');
  const pEl = document.getElementById('lgPass');
  const errEl = document.getElementById('loginErr');
  const username = (uEl && uEl.value || '').trim();
  const password = (pEl && pEl.value) || '';
  if (errEl) errEl.textContent = '';
  if (!username || !password) { if (errEl) errEl.textContent = '请输入用户名和口令'; return; }
  try {
    await api('POST', '/api/v1/auth/login', { username, password });
    await refreshMe();
    await loadVersion();
    S.page = pageFromHash() || 'home';
    render();
  } catch (e) {
    if (errEl) errEl.textContent = e.message + (e.hint ? '（' + e.hint + '）' : '');
  }
}

async function doLogout() {
  try { await api('POST', '/api/v1/auth/logout', {}); } catch (_) { /* ignore */ }
  S.user = null; S.csrf = ''; S.dash = null; S.state = null; S.task = null; S.report = null;
  try { localStorage.removeItem('chsm_host'); } catch (_) { /* ignore */ }
  if (location.hash) location.hash = '';
  S.page = 'home';
  render();
}

async function refreshMe() {
  try {
    const me = await api('GET', '/api/v1/auth/me');
    S.user = me;
    S.csrf = me.csrf || '';
    return true;
  } catch (_) { S.user = null; return false; }
}

async function loadVersion() {
  try { S.ver = await api('GET', '/api/v1/health/version'); } catch (_) { /* ignore */ }
}

/* ---------------- 通用小组件 ---------------- */

function ringHtml(rate, small, label) {
  const R = 50, C = 2 * Math.PI * R;
  const has = rate != null && !isNaN(rate);
  const pct = has ? Math.max(0, Math.min(100, Number(rate))) : 0;
  const color = !has ? '#94a3b8' : pct >= 80 ? '#10b981' : pct >= 60 ? '#f59e0b' : '#ef4444';
  const cls = small ? 'score' : 'ring';
  const bg = small ? 'bg' : 'ring-bg';
  const fg = small ? 'fg' : 'ring-fg';
  const txt = small ? 'score-txt' : 'ring-center';
  return `<div class="${cls}">
    <svg viewBox="0 0 120 120" aria-hidden="true">
      <circle class="${bg}" cx="60" cy="60" r="${R}" fill="none" stroke-width="10"/>
      <circle class="${fg}" cx="60" cy="60" r="${R}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"
        stroke-dasharray="${C.toFixed(1)}" stroke-dashoffset="${(C * (1 - pct / 100)).toFixed(1)}"/>
    </svg>
    <div class="${txt}"><b>${has ? pct + '<small style="font-size:.5em;font-weight:600;color:var(--faint)">%</small>' : '—'}</b><span>${esc(label || '')}</span></div>
  </div>`;
}

function rateCls(rate) {
  if (rate == null) return '';
  return rate >= 80 ? 'ok' : rate >= 60 ? 'warn' : 'err';
}

function badge(cls, text, dot) {
  return `<span class="badge ${cls}">${dot === false ? '' : '<span class="dot"></span>'}${esc(text)}</span>`;
}

function progressBar(rate, cls) {
  const pct = Math.max(0, Math.min(100, Number(rate) || 0));
  return `<div class="prog ${cls || ''}"><i style="width:${pct}%"></i></div>`;
}

function skeletonKpi(n) {
  let out = '';
  for (let i = 0; i < n; i++) {
    out += '<div class="kpi"><div class="kpi-top"><div class="skel sk-line" style="width:46%"></div><div class="skel" style="width:38px;height:38px;border-radius:11px"></div></div><div class="skel" style="height:28px;width:42%;margin-top:12px"></div><div class="skel sk-line" style="width:64%;margin-top:10px"></div></div>';
  }
  return `<div class="kpi-grid">${out}</div>`;
}

function skeletonPage(title, sub) {
  return pageHead(title, sub) + skeletonKpi(4) + `
    <div class="grid grid-2b mt16">
      <div class="card pad"><div class="skel sk-line" style="width:28%;height:16px"></div>
        ${Array(5).fill('<div class="skel sk-line" style="margin-top:14px"></div>').join('')}</div>
      <div class="card pad"><div class="skel sk-line" style="width:36%;height:16px"></div>
        <div class="skel" style="height:120px;margin-top:14px"></div></div>
    </div>`;
}

function timelineHtml(acts) {
  if (!acts || !acts.length) {
    return `<div class="empty"><div class="empty-ico">${ico('activity')}</div><div class="empty-title">暂无操作记录</div>
      <div class="empty-text">体检、修复、登录等操作都会记录在这里。</div></div>`;
  }
  return `<div class="timeline">${acts.map((x) => {
    const a = actionInfo(x.action);
    return `<div class="tl-item">
      <div class="tl-ico ${a[2]}">${ico(a[1])}</div>
      <div class="tl-body">
        <div class="tl-title"><b>${esc(x.actor || '系统')}</b> <span class="act">${esc(a[0])}</span></div>
        <div class="tl-meta">${esc(x.target && x.target !== 'session' ? x.target : (x.action || ''))}${x.result ? ' · ' + esc(x.result) : ''}</div>
      </div>
      <div class="tl-time" title="${esc(fmtTime(x.ts, true))}">${esc(relTime(x.ts))}</div>
    </div>`;
  }).join('')}</div>`;
}

/* ---------------- 首页 ---------------- */

async function renderHome() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('安全总览', '查看资产合规态势与待处理风险'));
  let d;
  try { d = await api('GET', '/api/v1/system/dashboard'); S.dash = d; } catch (e) {
    showErr(e);
    app.innerHTML = shell(pageHead('安全总览', '') + `<div class="card pad"><div class="banner err">${ico('alert')}<div>加载失败：${esc(e.message)}</div></div></div>`);
    return;
  }
  const a = d.assets || {};
  const sec = d.security || {};
  const total = a.total ?? 0;
  const online = a.online ?? 0;
  const offline = a.offline ?? 0;
  const onlineRate = total ? Math.round(online * 100 / total) : null;
  const risk = sec.noncompliant_items ?? 0;
  const rate = sec.compliance_rate;

  const kpis = `
  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-top"><div class="kpi-label">主机总数</div><div class="kpi-ico blue">${ico('server')}</div></div>
      <div class="kpi-value">${total}</div>
      <div class="kpi-sub">在线 ${online} 台 · 不可达 ${offline} 台</div>
    </div>
    <div class="kpi">
      <div class="kpi-top"><div class="kpi-label">在线率</div><div class="kpi-ico green">${ico('activity')}</div></div>
      <div class="kpi-value ${onlineRate == null ? '' : (onlineRate >= 80 ? 'ok' : 'warn')}">${onlineRate == null ? '—' : onlineRate + '<small>%</small>'}</div>
      <div class="kpi-sub">${online} 台在线 / 共 ${total} 台纳管</div>
    </div>
    <div class="kpi">
      <div class="kpi-top"><div class="kpi-label">待处理风险</div><div class="kpi-ico ${risk > 0 ? 'red' : 'green'}">${ico('alert')}</div></div>
      <div class="kpi-value ${risk > 0 ? 'err' : 'ok'}">${risk}</div>
      <div class="kpi-sub">来自 ${sec.rated_hosts ?? 0} 台已体检主机</div>
    </div>
    <div class="kpi">
      <div class="kpi-top"><div class="kpi-label">平均合规率</div><div class="kpi-ico ${rate == null ? 'amber' : (rate >= 80 ? 'green' : 'amber')}">${ico('shield')}</div></div>
      <div class="kpi-value ${rate == null ? '' : rateCls(rate)}">${rate == null ? '—' : rate + '<small>%</small>'}</div>
      <div class="kpi-sub">${rate == null ? '尚无体检数据' : '按已体检主机最近一次结果统计'}</div>
    </div>
  </div>`;

  const riskRows = (sec.top_risk && sec.top_risk.length) ? sec.top_risk.map((r) => `
    <tr>
      <td><div class="host-cell">
        <div class="host-ava ${envAvaCls(r.environment)}">${esc(hostInitials(r.hostname))}</div>
        <div><div class="host-name">${esc(r.hostname)}</div><div class="host-sub">${esc(r.environment_label || r.environment)}</div></div>
      </div></td>
      <td><span class="badge err"><span class="dot"></span>${r.noncompliant} 项</span></td>
      <td><div class="prog-row">${progressBar(r.rate, rateCls(r.rate))}<b>${r.rate == null ? '—' : r.rate + '%'}</b></div></td>
      <td class="col-actions"><button class="btn sm soft" onclick="openCheck('${esc(r.asset_id)}', { skipProbe: true })">去处理 ${ico('arrowRight')}</button></td>
    </tr>`).join('') : '';

  const envs = a.by_environment || [];
  const maxEnv = Math.max(1, ...envs.map((e) => e.count || 0));
  const envBars = envs.length ? envs.map((e) => `
    <div class="env-bar"><span>${esc(e.label)}</span>
      <div class="track"><i style="width:${Math.round((e.count || 0) * 100 / maxEnv)}%"></i></div>
      <b>${e.count}</b></div>`).join('') : '<div class="small muted">暂无环境分布数据</div>';

  const steps = [
    ['添加主机', '录入或批量导入主机'],
    ['连通测试', 'SSH 可达与指纹登记'],
    ['一键体检', '按基线规则检查'],
    ['一键修复', '自动修复可修项'],
    ['安全报告', '查看 / 导出报告'],
  ];
  const flowHrefs = ['hosts', 'hosts', 'check', 'check', 'report'];

  const html = `
    ${pageHead('安全总览', '查看资产合规态势与待处理风险', `
      <button class="btn" onclick="renderHome()">${ico('refresh')}刷新</button>
      <button class="btn" onclick="go('hosts')">${ico('server')}主机管理</button>
      <button class="btn primary" onclick="go('check')">${ico('shield')}一键体检</button>`)}
    ${kpis}
    <div class="grid grid-2b mt16">
      <div class="card pad">
        <div class="card-head">
          <div><h3 class="card-title">${ico('alert')}待处理风险主机</h3>
            <p class="card-desc">按未达标项数量排序，点击去处理进入体检修复</p></div>
          <span class="small muted">Top ${(sec.top_risk || []).length}</span>
        </div>
        ${riskRows ? `<div class="tbl-wrap"><table class="tbl">
          <thead><tr><th>主机</th><th>未达标</th><th style="width:34%">合规率</th><th></th></tr></thead>
          <tbody>${riskRows}</tbody></table></div>` :
          `<div class="empty"><div class="empty-ico">${ico('checkCircle')}</div><div class="empty-title">暂无风险主机</div>
            <div class="empty-text">先对主机做一次体检，未达标项会出现在这里。</div>
            <button class="btn primary" onclick="go('check')">${ico('shield')}去体检</button></div>`}
      </div>
      <div class="card pad">
        <div class="card-head"><div><h3 class="card-title">${ico('shield')}合规概览</h3></div></div>
        <div class="row" style="gap:20px;align-items:center;flex-wrap:nowrap">
          ${ringHtml(rate, false, '平均合规率')}
          <div class="legend">
            <div class="legend-item"><span class="l"><i class="sw" style="background:#10b981"></i>已体检主机</span><b>${sec.rated_hosts ?? 0} 台</b></div>
            <div class="legend-item"><span class="l"><i class="sw" style="background:#f59e0b"></i>待处理风险</span><b>${risk} 项</b></div>
            <div class="legend-item"><span class="l"><i class="sw" style="background:#2563eb"></i>主机总数</span><b>${total} 台</b></div>
          </div>
        </div>
        <div class="divider"></div>
        <div class="card-title" style="font-size:13px;margin-bottom:10px">环境分布</div>
        <div class="env-bars">${envBars}</div>
      </div>
    </div>
    <div class="card pad mt16">
      <div class="card-head">
        <div><h3 class="card-title">${ico('layers')}工作流程</h3>
          <p class="card-desc">从纳管主机到导出报告的五个步骤</p></div>
      </div>
      <div class="flow">
        ${steps.map((s, i) => `<button type="button" class="flow-step" onclick="go('${flowHrefs[i]}')">
          <div class="n">${i + 1}</div><div class="t">${s[0]}</div><div class="d">${s[1]}</div></button>`).join('')}
      </div>
    </div>
    <div class="card pad mt16">
      <div class="card-head">
        <div><h3 class="card-title">${ico('clock')}最近操作</h3></div>
        <button class="btn sm ghost" onclick="go('settings')">查看全部 ${ico('chevronRight')}</button>
      </div>
      ${timelineHtml((d.recent_activity || []).slice(0, 8))}
    </div>`;
  app.innerHTML = shell(html);
}

/* ---------------- 主机管理 ---------------- */

async function loadAssets() {
  S.assets = await api('GET', '/api/v1/assets');
}

function filteredAssets() {
  const q = (S.hostQ || '').trim().toLowerCase();
  return S.assets.filter((a) => {
    if (S.hostEnv !== 'all' && a.environment !== S.hostEnv) return false;
    if (!q) return true;
    return [a.hostname, a.management_ip, a.os_label, a.os_name, a.owner].some((v) => String(v || '').toLowerCase().includes(q));
  });
}

async function renderHosts() {
  const app = document.getElementById('app');
  app.innerHTML = shell(pageHead('主机管理', '纳管需要体检与修复的主机', '') + '<div class="card pad"><div class="skel sk-line" style="width:40%"></div>' +
    Array(4).fill('<div class="skel sk-line" style="margin-top:12px"></div>').join('') + '</div>');
  try { await loadAssets(); } catch (e) { showErr(e); return; }

  const canWrite = can('asset.write');
  const canRun = can('order.write');
  const actions = `
    <button class="btn" title="刷新" onclick="renderHosts()">${ico('refresh')}</button>
    <a class="btn ghost" href="/api/v1/assets/import/template" target="_blank">${ico('download')}CSV 模板</a>
    ${canWrite ? `<button class="btn" id="btnCloudSync" onclick="syncCloudHosts()" title="调用天翼云只读 OpenAPI 识别并关联云主机">${ico('cloud')}识别天翼云主机</button>
    <button class="btn" onclick="openImportModal()">${ico('upload')}批量导入</button>
    <button class="btn primary" onclick="openHostModal()">${ico('plus')}新增主机</button>` : ''}`;

  const envCounts = { all: S.assets.length };
  S.assets.forEach((a) => { envCounts[a.environment] = (envCounts[a.environment] || 0) + 1; });
  const envOrder = ['production', 'staging', 'test', 'delivery', ''];
  const envLabelMap = { production: '生产', staging: '预生产', test: '测试', delivery: '初始交付', '': '待补充' };
  const present = envOrder.filter((k) => envCounts[k]);
  const segHtml = [['all', '全部']].concat(present.map((k) => [k, envLabelMap[k] || k])).map(([k, label]) =>
    `<button class="${S.hostEnv === k ? 'on' : ''}" onclick="setHostEnv('${k}')">${esc(label)} <span class="cnt">${envCounts[k] || 0}</span></button>`).join('');

  const html = `
    ${pageHead('主机管理', '输入 IP、SSH 用户名和密码即可纳管，操作系统等信息由系统自动识别', actions)}
    <div class="card pad">
      <div class="toolbar">
        <div class="search">${ico('search')}<input id="hostSearch" type="text" placeholder="搜索主机名 / IP / 系统" value="${esc(S.hostQ)}" oninput="onHostSearch(this.value)"></div>
        <div class="seg" id="envSeg">${segHtml}</div>
        <span class="small muted right" id="hostCount"></span>
      </div>
    </div>
    <div class="card pad mt16" id="hostTableCard"></div>`;
  app.innerHTML = shell(html);
  paintHostTable();
}

function setHostEnv(env) {
  S.hostEnv = env;
  const seg = document.getElementById('envSeg');
  if (seg) seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.getAttribute('data-env') === env));
  paintHostTable();
}

function onHostSearch(v) {
  S.hostQ = v;
  paintHostTable();
}

function paintHostTable() {
  const card = document.getElementById('hostTableCard');
  if (!card) return;
  // 同步分段控件选中态（首次渲染时给按钮补 data-env）
  const seg = document.getElementById('envSeg');
  if (seg) {
    seg.querySelectorAll('button').forEach((b) => {
      const m = (b.getAttribute('onclick') || '').match(/setHostEnv\('([^']+)'\)/);
      if (m) b.setAttribute('data-env', m[1]);
    });
  }
  const rows = filteredAssets();
  const cnt = document.getElementById('hostCount');
  if (cnt) cnt.textContent = `共 ${rows.length} 台${rows.length !== S.assets.length ? '（已筛选 / 总计 ' + S.assets.length + ' 台）' : ''}`;
  if (!S.assets.length) {
    card.innerHTML = `<div class="empty"><div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">点击「新增主机」输入 IP、SSH 用户名和密码，系统自动识别并纳管。</div>
      ${can('asset.write') ? `<button class="btn primary" onclick="openHostModal()">${ico('plus')}新增主机</button>` : ''}</div>`;
    return;
  }
  if (!rows.length) {
    card.innerHTML = `<div class="empty"><div class="empty-ico">${ico('search')}</div><div class="empty-title">没有匹配的主机</div>
      <div class="empty-text">换个关键词或环境筛选试试。</div>
      <button class="btn" onclick="clearHostFilter()">清空筛选</button></div>`;
    return;
  }
  const canWrite = can('asset.write');
  const canRun = can('order.write');
  const body = rows.map((a) => {
    const comp = a.compliance || {};
    const rate = comp.rate;
    const st = statusMeta(a.status);
    const compHtml = rate == null
      ? '<span class="small muted">未体检</span>'
      : `<div class="prog-row">${progressBar(rate, rateCls(rate))}<b>${rate}%</b></div>
         ${comp.noncompliant ? `<div class="cell-sub" style="color:var(--danger-ink)">${comp.noncompliant} 项未达标</div>` : '<div class="cell-sub">全部达标</div>'}`;
    const cl = a.cloud;
    const cloudHtml = (cl && cl.instance_id)
      ? `<div><span class="tag blue">${esc(cl.provider_label || '天翼云')}</span> <span class="small" title="${esc(cl.instance_id)}">${esc(cl.instance_name || cl.instance_id)}</span></div>
         <div class="cell-sub">${esc(cl.region_name || '')}${cl.vpc_name ? ' · VPC ' + esc(cl.vpc_name) : ''}</div>
         <div class="cell-sub">${(cl.security_groups || []).length ? '安全组 ' + esc((cl.security_groups || []).map((g) => g.name || g.id).join('、')) : '未绑定安全组'}</div>`
      : `<span class="small muted">未关联</span>`;
    return `<tr>
      <td><div class="host-cell">
        <div class="host-ava ${envAvaCls(a.environment)}">${esc(hostInitials(a.hostname))}</div>
        <div><div class="host-name">${esc(a.hostname)}</div>
        <div class="host-sub mono">${esc(a.management_ip)}${a.ssh_port && a.ssh_port !== 22 ? ':' + esc(a.ssh_port) : ''}<span class="host-status-sm ${st.cls}"><i></i>${st.label}</span></div></div>
      </div></td>
      <td class="tbl-col-os"><div>${esc(a.os_label || '—')}${a.compat === 'pending' ? ' <span class="tag amber">兼容待验证</span>' : a.compat === 'eol' ? ' <span class="tag">EOL</span>' : ''}</div><div class="cell-sub">${esc(a.arch || '')}${a.privilege && a.privilege !== 'none' ? ' · ' + esc(a.privilege_label || a.privilege) : ''}</div></td>
      <td class="tbl-col-cloud">${cloudHtml}</td>
      <td class="tbl-col-env">${badge(envBadgeCls(a.environment), a.environment_label || a.environment)}</td>
      <td class="tbl-col-status">${badge(st.cls, st.label)}</td>
      <td>${compHtml}</td>
      <td class="col-actions"><div class="acts">
        ${canRun ? `<button class="btn sm soft" onclick="openCheck('${esc(a.id)}')">${ico('shield')}体检</button>` : ''}
        <button class="btn sm icon act-secondary" title="连通测试" aria-label="连通测试" onclick="hostAction('${esc(a.id)}','test')">${ico('activity')}</button>
        ${canWrite ? `<button class="btn sm icon act-secondary" title="编辑主机" aria-label="编辑主机" onclick="openHostEdit('${esc(a.id)}')">${ico('edit')}</button>
        <button class="btn sm icon danger act-secondary" title="删除主机" aria-label="删除主机" onclick="hostDelete('${esc(a.id)}')">${ico('trash')}</button>` : ''}
      </div></td>
    </tr>`;
  }).join('');
  card.innerHTML = `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>主机</th><th class="tbl-col-os">操作系统</th><th class="tbl-col-cloud">云主机</th><th class="tbl-col-env">环境</th><th class="tbl-col-status">状态</th><th style="width:18%">合规率</th><th></th></tr></thead>
    <tbody>${body}</tbody></table></div>`;
}

function clearHostFilter() {
  S.hostQ = '';
  S.hostEnv = 'all';
  const s = document.getElementById('hostSearch');
  if (s) s.value = '';
  const seg = document.getElementById('envSeg');
  if (seg) seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.getAttribute('data-env') === 'all'));
  paintHostTable();
}

/* 体检前置条件：环境已补充 + 连通性正常，二者同时满足才允许体检 */
function showEnvMissing(rows, batch) {
  const list = rows || [];
  if (!list.length) return;
  const multi = batch && list.length > 1;
  const items = list.map((a) => `<tr><td><b>${esc(a.hostname || a.id || '')}</b><div class="cell-sub mono">${esc(a.management_ip || '')}</div></td><td><span class="tag amber">待补充</span></td></tr>`).join('');
  const only = list.length === 1 ? list[0] : null;
  openModal(`
    ${modalHead('无法体检：主机环境待补充', only ? `${only.hostname || only.id} · ${only.management_ip || ''}` : `${list.length} 台主机`)}
    <div class="modal-body">
      <div class="banner warn">${ico('alert')}<div><b>${multi ? `以下 ${list.length} 台主机环境待补充，已取消体检：` : '主机环境待补充，无法开始体检。'}</b>环境为必填项，请先补充环境（生产环境 / 预生产 / 测试环境 / 初始交付）。</div></div>
      <div class="tbl-wrap mt12"><table class="tbl"><thead><tr><th>主机</th><th>环境</th></tr></thead><tbody>${items}</tbody></table></div>
      <div class="small muted mt12">环境还会决定体检默认推荐的蓝图（生产/预生产 → L2 加固，测试/初始交付 → L1 基础合规）与修复并发策略。</div>
    </div>
    <div class="modal-foot">
      ${only && can('asset.write') ? `<button class="btn" onclick="closeModal();openHostEdit('${esc(only.id || '')}')">${ico('edit')}编辑主机 / 补充环境</button>` : ''}
      <button class="btn primary" onclick="closeModal()">知道了</button>
    </div>`, true);
}

function envMissingRows(ids) {
  return ids.map((id) => (S.assets || []).find((x) => x.id === id) || { id, hostname: id, management_ip: '', environment: '' })
    .filter((a) => !a.environment);
}

/* 体检前先检查主机连通性：连通性异常只提示，不进入体检/不下发体检 */
S.connPass = {};

async function probeHostForCheck(assetId, opts) {
  const o = opts || {};
  if (o.reuseOnline !== false) {
    const a = (S.assets || []).find((x) => x.id === assetId);
    if (a && a.status === 'online') return { ok: true, reused: true, r: { reachable: true, reused: true } };
    // 主机状态「不可达」表示最近一次连通性探测已失败：体检直接复用该结论与原因，不重复探测
    if (a && a.status === 'offline') {
      return {
        ok: false, reused: true, offline: true,
        r: { reachable: false, reused: true, detail: a.status_detail || '主机当前状态为不可达（最近一次连通性检查未通过）' },
      };
    }
  }
  const cached = S.connPass && S.connPass[assetId];
  if (o.useCache && cached && Date.now() - cached.at < 30000) return { ok: true, r: cached.r };
  try {
    const r = await api('POST', `/api/v1/assets/${encodeURIComponent(assetId)}/test`, {});
    const ok = r.reachable !== false && r.ok !== false;
    if (ok) S.connPass[assetId] = { at: Date.now(), r };
    else if (S.connPass) delete S.connPass[assetId];
    return { ok, r };
  } catch (e) {
    if (S.connPass) delete S.connPass[assetId];
    return { ok: false, error: e };
  }
}

function connFailDetail(pr) {
  if (pr.error) return (pr.error.message || '连通性检查失败') + (pr.error.hint ? '（' + pr.error.hint + '）' : '');
  return (pr.r && pr.r.detail) || '主机不可达';
}

function showConnFail(rows, batch) {
  const list = rows || [];
  if (!list.length) return;
  const multi = batch && list.length > 1;
  const items = list.map(({ asset, pr }) => {
    const a = asset || {};
    return `<tr>
      <td><b>${esc(a.hostname || a.id || '')}</b><div class="cell-sub mono">${esc(a.management_ip || '')}</div></td>
      <td class="small">${esc(connFailDetail(pr))}</td>
    </tr>`;
  }).join('');
  const only = list.length === 1 ? list[0].asset || {} : null;
  const needCred = only && only.cloud && only.cloud.instance_id && !only.credential_ref && !only.has_password;
  openModal(`
    ${modalHead(multi ? '无法体检：主机连通性异常' : '无法体检：主机连通性异常', only ? `${only.hostname || only.id} · ${only.management_ip || ''}` : `${list.length} 台主机`)}
    <div class="modal-body">
      <div class="banner err">${ico('xCircle')}<div><b>${multi ? `以下 ${list.length} 台主机连通性检查未通过，已取消体检：` : '连通性检查未通过，无法开始体检。'}</b></div></div>
      <div class="tbl-wrap mt12"><table class="tbl"><thead><tr><th>主机</th><th>失败原因</th></tr></thead><tbody>${items}</tbody></table></div>
      <div class="small muted mt12">请先确认目标主机网络可达、SSH 用户名/密码正确，并在主机管理「信任主机指纹」登记指纹；连通性恢复后再进行体检。${list.some((x) => x.pr && x.pr.offline) ? '主机状态「不可达」表示最近一次连通性检查已失败，本次体检直接复用已有结论，未重复探测；如网络或口令已恢复，请先点击行内「连通测试」更新主机状态。' : ''}</div>
      ${needCred ? `<div class="banner info mt12">${ico('cloud')}<div>该主机为天翼云云主机，尚未录入 SSH 登录凭据：主机侧体检需先点击「编辑主机」补全 SSH 用户名和密码；云侧只读检查（VPC 子网、安全组入方向）可在体检页下方「天翼云云资源只读检查」查看，不受 SSH 连通性影响。</div></div>` : ''}
    </div>
    <div class="modal-foot">
      ${only && can('asset.write') ? `<button class="btn" onclick="closeModal();openHostEdit('${esc(only.id || '')}')">${ico('edit')}编辑主机 / 补全凭据</button>` : ''}
      <button class="btn primary" onclick="closeModal()">知道了</button>
    </div>`, true);
}

async function openCheck(assetId, opts) {
  const o = opts || {};
  if (!o.skipProbe) {
    const a = (S.assets || []).find((x) => x.id === assetId) || { id: assetId, hostname: assetId, management_ip: '', environment: '' };
    if (!a.environment) { showEnvMissing([a], false); return; }
    if (a.status === 'offline') {
      // 已校验为不可达：直接提示失败原因，不再提示「正在检查连通性」也不重复探测
      const pr = await probeHostForCheck(assetId, {});
      showConnFail([{ asset: a, pr }], false);
      return;
    }
    if (a.status !== 'online') {
      toast('正在检查主机连通性…');
      const pr = await probeHostForCheck(assetId, { useCache: true });
      if (!pr.ok) {
        showConnFail([{ asset: a, pr }], false);
        try { await loadAssets(); if (S.page === 'hosts') paintHostTable(); } catch (_) { /* ignore */ }
        return;
      }
    }
  }
  S.hostId = assetId;
  S.selHosts = [assetId];
  S.fromBatch = false;
  try { localStorage.setItem('chsm_host', assetId); } catch (_) { /* ignore */ }
  S.state = null; S.task = null; S.checkTab = 'all';
  go('check');
}

async function hostAction(assetId, action) {
  try {
    const r = await api('POST', `/api/v1/assets/${assetId}/${action}`, {});
    if (action === 'test') {
      const ok = r.reachable !== false && r.ok !== false;
      openModal(`
        ${modalHead('连通测试结果', S.assets.find((x) => x.id === assetId)?.hostname || assetId)}
        <div class="modal-body">
          <div class="banner ${ok ? 'ok' : 'err'}">${ico(ok ? 'checkCircle' : 'xCircle')}<div><b>${ok ? '探测通过' : '探测失败'}</b>${r.detail ? ' · ' + esc(r.detail) : ''}</div></div>
          <dl class="kv mt16">
            <dt>执行通道</dt><dd>${esc(r.executor || '—')}${r.simulated ? '（仿真）' : ''}</dd>
            <dt>主机指纹</dt><dd class="mono">${esc(r.fingerprint || '—')}</dd>
          </dl>
        </div>
        <div class="modal-foot"><button class="btn primary" onclick="closeModal()">知道了</button></div>`);
      await renderHosts();
      return;
    }
    if (action === 'trust-host') {
      if (r.ok === false) { toast(r.detail || '未能登记主机指纹', true); return; }
      if (r.pending) {
        const host = S.assets.find((x) => x.id === assetId) || {};
        confirmDialog({
          title: '核对并登记主机指纹',
          sub: host.hostname || assetId,
          danger: false,
          okText: '指纹一致，确认登记',
          html: `<div class="banner warn">${ico('key')}<div>请与云控制台 / 机房登记的指纹逐字核对，<b>一致才确认</b>；不一致说明可能被中间人替换。</div></div>
            <dl class="kv mt16">
              <dt>扫描到的指纹</dt><dd class="mono" style="word-break:break-all">${esc(r.fingerprint || '—')}</dd>
              <dt>公钥条数</dt><dd>${esc(r.keys ?? '—')}</dd>
              <dt>说明</dt><dd>${esc(r.detail || '')}</dd>
            </dl>`,
          onOk: async () => {
            const cr = await api('POST', `/api/v1/assets/${assetId}/trust-host`, { confirm: true, fingerprint: r.fingerprint });
            if (cr.ok === false) { toast(cr.detail || '指纹登记失败', true); return; }
            toast('指纹已核对并登记');
            await renderHosts();
          },
        });
        return;
      }
      toast('指纹已登记');
      await renderHosts();
      return;
    }
    await renderHosts();
  } catch (e) { showErr(e); }
}

function hostDelete(assetId) {
  const a = S.assets.find((x) => x.id === assetId) || {};
  confirmDialog({
    title: '删除主机',
    sub: '软删除，不会改动目标主机本身',
    html: `<div class="banner err">${ico('alert')}<div>确认移除主机 <b>${esc(a.hostname || assetId)}</b>（${esc(a.management_ip || '')}）？历史运行记录与报告会保留。</div></div>`,
    okText: '确认删除',
    onOk: async () => {
      await api('DELETE', `/api/v1/assets/${assetId}`);
      toast('主机已移除');
      await renderHosts();
    },
  });
}

/* ---------------- 天翼云云主机与云资源只读检查 ---------------- */

async function loadCloudCfg() {
  try { S.cloudCfg = await api('GET', '/api/v1/cloud/ctyun'); } catch (_) { /* ignore */ }
  return S.cloudCfg;
}

function cloudScanHtml(scan) {
  if (!scan) return '<div class="small muted">尚未执行账号级只读扫描。点击「账号级只读扫描」调用天翼云 OpenAPI 扫描所选资源池下的全部 VPC 子网与安全组。</div>';
  const sm = scan.summary || {};
  const vpcs = scan.noncompliant_vpcs || [];
  const sgs = scan.noncompliant_security_groups || [];
  const errors = scan.errors || [];
  const chips = `<div class="chip-grid">
    <div class="stat-chip"><b>${sm.vpcs_total ?? 0}</b>VPC 总数</div>
    <div class="stat-chip ${vpcs.length ? 'err' : 'ok'}"><b>${vpcs.length}</b>不符合 VPC</div>
    <div class="stat-chip"><b>${sm.security_groups_total ?? 0}</b>安全组总数</div>
    <div class="stat-chip ${sgs.length ? 'err' : 'ok'}"><b>${sgs.length}</b>不合规安全组</div>
    <div class="stat-chip"><b>${scan.region_count ?? 0}</b>扫描资源池</div>
    <div class="stat-chip"><b>${errors.length}</b>接口错误</div>
  </div>
  <div class="small muted" style="margin-top:8px">检查时间 ${esc(fmtTime(scan.scanned_at, true))} · 只读检查，不修改任何云资源${scan.region_names ? ' · 资源池：' + esc((scan.region_names || []).join('、')) : ''}</div>`;
  const vpcHtml = vpcs.length ? vpcs.map((v) => `<div class="cloud-finding">
      <div class="row-between" style="gap:8px;align-items:flex-start">
        <div><b>${esc(v.region_name || '')} · ${esc(v.name || v.vpc_id)}</b> <span class="tag amber">${v.subnet_count ? '单子网与 VPC 全等' : '无子网'}</span></div>
        <span class="small muted mono">${esc(v.vpc_id)}</span>
      </div>
      <div class="cell-sub mono">VPC 网段 ${esc(v.cidr || '—')}</div>
      <div class="small" style="margin-top:4px">现有子网：${(v.subnets || []).length ? (v.subnets || []).map((x) => `${esc(x.name || x.subnet_id)}（${esc(x.cidr || '—')}）`).join('、') : '无子网'}</div>
      <div class="small muted" style="margin-top:4px">${esc(v.reason || '建议：VPC 内至少规划 2 个子网，或确保单子网小于 VPC 网段（真子集），保留后续扩展子网与接入防火墙的空间。')}</div>
      ${(v.linked_assets || []).length ? `<div class="small muted" style="margin-top:4px">已关联主机：${esc((v.linked_assets || []).map((a) => a.hostname).join('、'))}</div>` : ''}
    </div>`).join('') : `<div class="banner ok">${ico('checkCircle')}<div>未发现不符合要求的 VPC（所有已扫描 VPC 均有 2 个子网以上，或仅有 1 个为 VPC 真子集的子网）。</div></div>`;
  const sgHtml = sgs.length ? sgs.map((sg) => `<div class="cloud-finding">
      <div class="row-between" style="gap:8px;align-items:flex-start">
        <div><b>${esc(sg.region_name || '')} · ${esc(sg.security_group_name || sg.security_group_id)}</b> <span class="tag red">不合规</span></div>
        <span class="small muted mono">${esc(sg.security_group_id)}</span>
      </div>
      <div class="cell-sub">VPC ${esc(sg.vpc_name || sg.vpc_id || '—')} · 共 ${sg.rule_count ?? 0} 条规则（入方向 ${sg.ingress_rule_count ?? 0} 条）</div>
      <ul class="cloud-rules">${(sg.violations || []).map((v) => `<li><span class="sev ${v.severity === 'high' ? 'high' : 'medium'}">${v.severity === 'high' ? '高危' : '中危'}</span> <span class="mono">${esc(v.protocol)} ${esc(v.port_range)}</span> 来源 <span class="mono">${esc(v.source)}</span>：${esc((v.reasons || []).join('；'))}</li>`).join('')}</ul>
      ${(sg.linked_assets || []).length ? `<div class="small muted" style="margin-top:4px">同资源池已关联主机：${esc((sg.linked_assets || []).map((a) => a.hostname).join('、'))}</div>` : ''}
    </div>`).join('') : `<div class="banner ok">${ico('checkCircle')}<div>未发现入方向规则不合规的安全组。</div></div>`;
  return `${chips}
    <div class="cloud-section-title">${ico('layers')}不符合要求的 VPC（无子网，或单子网与 VPC 网段全等） <span class="tag ${vpcs.length ? 'amber' : 'green'}">${vpcs.length}</span></div>
    <div class="cloud-list">${vpcHtml}</div>
    <div class="cloud-section-title" style="margin-top:12px">${ico('shield')}不符合最小化要求的安全组 <span class="tag ${sgs.length ? 'red' : 'green'}">${sgs.length}</span></div>
    <div class="cloud-list">${sgHtml}</div>
    ${errors.length ? `<details class="mt12"><summary class="small muted">部分资源池调用失败（${errors.length}）</summary><ul class="cloud-rules">${errors.slice(0, 20).map((e) => `<li>${esc(e.region_name || e.region_id || '')}：${esc(e.error || '')}</li>`).join('')}</ul></details>` : ''}`;
}

function paintCloudScanBoxes() {
  document.querySelectorAll('.cloud-scan-box').forEach((el) => {
    el.innerHTML = cloudScanHtml((S.cloudCfg || {}).last_scan);
  });
  paintCloudPanel();
}

async function runCloudScan(btnId) {
  if (S.cloudBusy) return;
  S.cloudBusy = true;
  const btn = btnId ? document.getElementById(btnId) : null;
  const old = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = '正在只读检查云资源…'; }
  try {
    const r = await api('POST', '/api/v1/cloud/ctyun/scan', {});
    if (!S.cloudCfg) S.cloudCfg = {};
    S.cloudCfg.last_scan = r;
    paintCloudScanBoxes();
    const sm = r.summary || {};
    toast(`只读检查完成：${sm.vpcs_noncompliant ?? 0} 个不符合要求的 VPC、${sm.security_groups_noncompliant ?? 0} 个不合规安全组`);
  } catch (e) { showErr(e); }
  finally {
    S.cloudBusy = false;
    if (btn && document.body.contains(btn)) { btn.disabled = false; btn.innerHTML = old; }
    paintCloudPanel();
  }
}

async function ensureHostCloudCheck(assetId, force) {
  const cur = S.cloudHostCheck[assetId];
  if (cur) {
    if (cur.loading) return;
    const ttl = cur.error ? 15000 : 60000;
    if (!force && Date.now() - cur.at < ttl) return;
  }
  S.cloudHostCheck[assetId] = { at: Date.now(), loading: true, data: cur ? cur.data : null, error: null };
  paintCloudPanel();
  try {
    const r = await api('GET', `/api/v1/assets/${assetId}/cloud-check`);
    S.cloudHostCheck[assetId] = { at: Date.now(), loading: false, data: r, error: null };
  } catch (e) {
    S.cloudHostCheck[assetId] = { at: Date.now(), loading: false, data: null, error: { message: e.message || '读取失败', hint: e.hint || '' } };
  }
  paintCloudPanel();
}

function refreshHostCloudCheck(assetId) {
  ensureHostCloudCheck(assetId, true);
}

function cloudHostCheckHtml(asset, st) {
  if (st && st.loading && !st.data) {
    return `<div class="banner info">${ico('activity')}<div>正在实时只读读取该主机所在的 VPC、子网与安全组，请稍候…</div></div>`;
  }
  if (st && st.error && !st.data) {
    return `<div class="banner err">${ico('alert')}<div><b>读取云侧资源失败</b>：${esc(st.error.message || '未知错误')}${st.error.hint ? '（' + esc(st.error.hint) + '）' : ''}</div></div>
      <div class="small muted" style="margin-top:6px">未取得云侧结果时不会按「合规」处理；请排查后点击右上角「刷新检查」重试。</div>`;
  }
  const d = (st && st.data) || null;
  if (!d) return '';
  if (!d.linked) return `<div class="banner info">${ico('info')}<div>${esc(d.message || '当前主机未关联天翼云云主机，云侧只读检查不适用')}</div></div>`;
  const vc = d.vpc_check || {};
  const sc = d.sg_check || {};
  const vpc = d.vpc || {};
  const subs = vpc.subnets || [];
  const sgs = d.security_groups || [];
  const missing = d.missing_security_group_ids || [];
  const vpcTag = vc.compliant ? '<span class="tag green">合规</span>' : '<span class="tag red">不合规</span>';
  const sgTag = sc.compliant ? '<span class="tag green">合规</span>' : '<span class="tag red">不合规</span>';
  const vpcBanner = `<div class="banner ${vc.compliant ? 'ok' : 'err'}" style="margin-top:8px">${ico(vc.compliant ? 'checkCircle' : 'alert')}<div><b>${vc.compliant ? '符合要求' : '不符合要求'}</b>：${esc(vc.summary || '')}</div></div>${vc.compliant ? '' : '<div class="small muted" style="margin-top:4px">建议：在 VPC 内至少规划 2 个子网，或确保单子网小于 VPC 网段（真子集），保留后续扩展子网与接入防火墙的空间。</div>'}`;
  const sgBanner = `<div class="banner ${sc.compliant ? 'ok' : 'err'}" style="margin-top:8px">${ico(sc.compliant ? 'checkCircle' : 'alert')}<div><b>${sc.compliant ? '符合要求' : '不符合要求'}</b>：${esc(sc.summary || '')}</div></div>`;
  const sgRows = sgs.length ? sgs.map((sg) => {
    const viol = sg.violations || [];
    return `<div class="cloud-finding">
      <div class="row-between" style="gap:8px;align-items:flex-start">
        <div><b>${esc(sg.security_group_name || sg.security_group_id)}</b> ${sg.compliant ? '<span class="tag green">合规</span>' : '<span class="tag red">不合规</span>'}
          <div class="cell-sub">VPC ${esc(sg.vpc_name || sg.vpc_id || '—')} · 共 ${sg.rule_count ?? 0} 条规则（入方向 ${sg.ingress_rule_count ?? 0} 条）</div></div>
        <span class="small muted mono">${esc(sg.security_group_id)}</span>
      </div>
      ${viol.length ? `<ul class="cloud-rules">${viol.map((v) => `<li><span class="sev ${v.severity === 'high' ? 'high' : 'medium'}">${v.severity === 'high' ? '高危' : '中危'}</span> 入方向 <span class="mono">${esc(v.protocol)} ${esc(v.port_range)}</span> 来源 <span class="mono">${esc(v.source)}</span>：${esc((v.reasons || []).join('；'))}</li>`).join('')}</ul>` : '<div class="small" style="margin-top:4px">入方向规则符合最小化要求，未发现违规放行。</div>'}
    </div>`;
  }).join('') : `<div class="cloud-finding"><span class="tag red">不合规</span> 云主机未关联任何安全组，入方向未受安全组保护。</div>`;
  const missingHtml = missing.length ? `<div class="banner warn" style="margin-top:8px">${ico('alert')}<div>关联的安全组在云侧不存在：<span class="mono">${esc(missing.join('、'))}</span></div></div>` : '';
  return `<div class="cloud-section-title">${ico('layers')}VPC 与子网 <span class="tag blue">CLOUD-001</span> ${vpcTag}</div>
    <div class="small muted">要求：VPC 内至少 2 个子网；或仅有 1 个子网且该子网是 VPC 网段的真子集（非全等，VPC 内仍可继续扩展子网）。仅有 1 个与 VPC 网段全等的子网或无子网则不符合要求。当前 VPC：<b>${esc(vpc.name || vpc.vpc_id || '—')}</b>，网段 <span class="mono">${esc(vpc.cidr || '—')}</span>，资源池 ${esc(d.region_name || d.region_id || '—')}，共 ${subs.length} 个子网。</div>
    ${vpcBanner}
    <div class="cloud-section-title" style="margin-top:12px">${ico('shield')}安全组入方向 <span class="tag blue">CLOUD-002</span> ${sgTag}</div>
    <div class="small muted">要求：入方向最小化 —— 禁止 22(SSH)/3389(RDP) 等高危端口对 0.0.0.0/0、::/0 放行，禁止所有端口全部放行；仅检查入方向 accept 规则，80/443 等业务端口与平台内网段不视为违规。</div>
    ${sgBanner}
    <div class="cloud-list mt8">${sgRows}</div>
    ${missingHtml}
    <div class="small muted" style="margin-top:8px">检查时间 ${esc(fmtTime(d.checked_at, true))} · 实例 ${esc(d.instance_id || '—')}（${esc(d.instance_name || '—')}）· 资源池 ${esc(d.region_name || d.region_id || '—')} · 只读检查，不修改任何云资源${st && st.loading ? ' · 正在刷新…' : ''}</div>`;
}

function paintCloudPanel() {
  const box = document.getElementById('cloudPanel');
  if (!box) return;
  const sel = S.selHosts || [];
  if (sel.length > 1) {
    box.innerHTML = `<div class="card pad">
      <h3 class="card-title">${ico('cloud')}天翼云云资源只读检查 <span class="tag blue">只读</span></h3>
      <p class="card-desc">当前已选择 ${sel.length} 台主机。请单选一台主机查看其云侧 VPC/子网与安全组的实时只读检查；批量体检时每台主机仍会独立判定 CLOUD-001 / CLOUD-002。</p>
    </div>`;
    return;
  }
  const assetId = sel.length === 1 ? sel[0] : S.hostId;
  const asset = (S.assets || []).find((x) => x.id === assetId);
  if (!asset) { box.innerHTML = ''; return; }
  const linked = !!(asset.cloud_linked || (asset.cloud && asset.cloud.instance_id));
  if (!linked) {
    box.innerHTML = `<div class="card pad">
      <h3 class="card-title">${ico('cloud')}天翼云云资源只读检查 · ${esc(asset.hostname)} <span class="tag slate">不适用</span></h3>
      <p class="card-desc">当前主机 <b>${esc(asset.hostname)}</b>（${esc(asset.management_ip || '')}）未关联天翼云云主机，云侧 VPC/子网与安全组检查不适用。</p>
      <div class="banner info" style="margin-top:8px">${ico('info')}<div>若该主机是天翼云云主机，请到「主机管理」点击「识别天翼云主机」自动识别并关联；关联后本面板与体检项 CLOUD-001 / CLOUD-002 会按该主机实际所在的资源池、VPC、子网和安全组判定。</div></div>
    </div>`;
    return;
  }
  const cfg = S.cloudCfg;
  if (cfg && !cfg.configured) {
    box.innerHTML = `<div class="card pad">
      <h3 class="card-title">${ico('cloud')}天翼云云资源只读检查 · ${esc(asset.hostname)} <span class="tag blue">只读</span></h3>
      <p class="card-desc">该主机已关联天翼云云主机，但尚未配置只读 AK/SK，无法读取其 VPC/子网与安全组。</p>
      <div class="banner info" style="margin-top:8px">${ico('info')}<div>请管理员在「系统设置 → 天翼云只读凭据」配置只读 AK/SK；未配置前不会按「合规」处理。</div></div>
      ${can('system.admin') ? `<div class="mt12"><button class="btn primary" onclick="go('settings')">${ico('sliders')}去配置云凭据</button></div>` : ''}
    </div>`;
    return;
  }
  let st = S.cloudHostCheck[assetId];
  if (!st) { ensureHostCloudCheck(assetId); return; }
  if (!st.loading && Date.now() - st.at > 60000) setTimeout(() => { ensureHostCloudCheck(assetId); }, 0);
  const cloud = asset.cloud || {};
  const meta = [cloud.instance_name || cloud.instance_id, cloud.instance_id, cloud.region_name || cloud.region_id, cloud.vpc_name || cloud.vpc_id].filter(Boolean).map(esc).join(' · ');
  box.innerHTML = `<div class="card pad">
    <div class="row-between" style="gap:10px;flex-wrap:wrap;align-items:flex-start">
      <div><h3 class="card-title">${ico('cloud')}天翼云云资源只读检查 · ${esc(asset.hostname)} <span class="tag blue">只读</span></h3>
        <p class="card-desc">按当前主机实时只读读取云侧 VPC/子网与安全组入方向规则，按 CLOUD-001 / CLOUD-002 判定：符合即显示合规，不符合则列出具体规则。${meta ? '（' + meta + '）' : ''}</p></div>
      <div class="row">
        ${can('system.admin') ? `<button class="btn sm ghost" onclick="go('settings')">${ico('sliders')}云凭据设置</button>` : ''}
        <button class="btn sm" onclick="refreshHostCloudCheck('${esc(assetId)}')" ${st.loading ? 'disabled' : ''}>${ico('refresh')}${st.loading ? '读取中…' : '刷新检查'}</button>
      </div>
    </div>
    <div class="mt12">${cloudHostCheckHtml(asset, st)}</div>
  </div>`;
}

async function syncCloudHosts() {
  if (S.cloudBusy) return;
  S.cloudBusy = true;
  const btn = document.getElementById('btnCloudSync');
  const old = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = '正在调用天翼云 OpenAPI 识别…'; }
  try {
    const r = await api('POST', '/api/v1/cloud/ctyun/sync-hosts', {});
    await renderHosts();
    const matched = r.matched || [];
    const imported = r.imported || [];
    const skipped = r.skipped || [];
    const errors = r.errors || [];
    const done = matched.length + imported.length;
    const allRows = matched.concat(imported);
    openModal(`
      ${modalHead('识别天翼云主机', '只读调用 OpenAPI 拉取云主机实例，自动关联已有主机，未匹配的云主机自动导入主机列表')}
      <div class="modal-body">
        <div class="banner ${done ? 'ok' : 'warn'}">${ico(done ? 'checkCircle' : 'alert')}<div>已扫描 <b>${r.region_count}</b> 个资源池，发现 <b>${r.instance_count}</b> 台云主机：关联已有主机 <b>${matched.length}</b> 台，新增导入主机列表 <b>${imported.length}</b> 台${r.unmatched_count ? `；<b>${r.unmatched_count}</b> 台已纳管主机暂未匹配到云主机` : ''}${skipped.length ? `；<b>${skipped.length}</b> 台未导入` : ''}。</div></div>
        ${allRows.length ? `<div class="tbl-wrap mt12"><table class="tbl"><thead><tr><th>处理</th><th>主机</th><th>云主机实例</th><th>资源池 / VPC</th><th>说明</th></tr></thead><tbody>${allRows.map((m) => `<tr><td>${m.created ? '<span class="tag blue">新增导入</span>' : '<span class="tag">已关联</span>'}</td><td>${esc(m.hostname)}<div class="cell-sub mono">${esc(m.management_ip || '')}</div></td><td>${esc(m.instance_name || m.instance_id)}<div class="cell-sub mono">${esc(m.instance_id)}</div></td><td>${esc(m.region_name || m.region_id)}<div class="cell-sub">${esc(m.vpc_name || m.vpc_id || '')}</div></td><td class="small muted">${esc(m.match || '')}${m.created ? '<div class="cell-sub">环境待补充、SSH 凭据待补全</div>' : ''}</td></tr>`).join('')}</tbody></table></div>` : ''}
        ${skipped.length ? `<div class="banner warn mt12">${ico('alert')}<div>${skipped.length} 台云主机未导入：${esc(skipped.slice(0, 3).map((s) => (s.instance_name || s.instance_id) + ' ' + s.reason).join('；'))}${skipped.length > 3 ? ' 等' : ''}</div></div>` : ''}
        ${errors.length ? `<div class="banner err mt12">${ico('alert')}<div>${errors.length} 个资源池调用失败：${esc(errors.slice(0, 3).map((e) => (e.region_name || e.region_id) + ' ' + e.error).join('；'))}${errors.length > 3 ? ' 等' : ''}</div></div>` : ''}
        ${!r.instance_count && !errors.length ? `<div class="banner info mt12">${ico('info')}<div>所选资源池下没有发现云主机实例，因此没有可自动关联或导入的云主机。如账号下确实没有云主机，可到「系统设置 → 天翼云只读凭据」或体检页下方使用云资源只读检查查看 VPC/安全组是否存在不合规项。</div></div>` : ''}
      </div>
      <div class="modal-foot">
        <button class="btn" onclick="closeModal();go('settings')">云凭据设置</button>
        <button class="btn primary" onclick="closeModal()">知道了</button>
      </div>`, true);
  } catch (e) { showErr(e); }
  finally {
    S.cloudBusy = false;
    if (btn && document.body.contains(btn)) { btn.disabled = false; btn.innerHTML = old; }
  }
}

function cloudBindBodyHtml(a, r) {
  const cl = a.cloud;
  const current = (cl && cl.instance_id) ? `<div class="banner ok">${ico('cloud')}<div><b>当前已关联：</b>${esc(cl.provider_label || '天翼云')} · ${esc(cl.region_name || '')} · ${esc(cl.instance_name || cl.instance_id)}<div class="small" style="margin-top:2px">实例 ${esc(cl.instance_id)} · VPC ${esc(cl.vpc_name || cl.vpc_id || '—')} · 安全组 ${esc((cl.security_groups || []).map((g) => g.name || g.id).join('、') || '未绑定')}</div></div></div>
    <div class="small muted" style="margin-top:6px">关联时间 ${esc(fmtTime(cl.synced_at))} · <a href="javascript:void(0)" onclick="unbindCloud('${esc(a.id)}')">解除关联</a></div>` : '';
  const errs = r.errors || [];
  const insts = r.instances || [];
  const rows = insts.map((it) => `<tr>
      <td><input type="radio" name="cloudInst" value="${esc(it.region_id)}|${esc(it.instance_id)}"></td>
      <td><b>${esc(it.instance_name || it.instance_id)}</b><div class="cell-sub mono">${esc(it.instance_id)}${it.status ? ' · ' + esc(it.status) : ''}</div></td>
      <td>${esc(it.region_name || it.region_id)}<div class="cell-sub">${esc(it.az_name || '')}</div></td>
      <td class="mono small">${esc((it.ips || [it.private_ip]).filter(Boolean).join(', ') || '—')}<div class="cell-sub">VPC ${esc(it.vpc_name || it.vpc_id || '—')}</div></td>
      <td class="small">${esc((it.security_groups || []).map((g) => g.name || g.id).join('、') || '未绑定')}</td>
    </tr>`).join('');
  return `${current}
    <div class="row-between" style="margin-top:10px;gap:8px;flex-wrap:wrap">
      <div class="small muted">目标主机：<b>${esc(a.hostname)}</b>（${esc(a.management_ip)}${a.business_ip ? ' / ' + esc(a.business_ip) : ''}）</div>
      <div class="row">
        <button class="btn sm" onclick="bindCloud('${esc(a.id)}', '', '')">${ico('search')}按 IP 自动匹配</button>
        ${insts.length ? `<button class="btn sm primary" onclick="bindCloudSelected('${esc(a.id)}')">${ico('check')}关联所选实例</button>` : ''}
      </div>
    </div>
    ${errs.length ? `<div class="banner warn mt12">${ico('alert')}<div>${errs.length} 个资源池调用失败：${esc(errs.slice(0, 3).map((e) => (e.region_name || e.region_id) + ' ' + e.error).join('；'))}${errs.length > 3 ? ' 等' : ''}</div></div>` : ''}
    ${insts.length ? `<div class="tbl-wrap mt12" style="max-height:360px;overflow:auto"><table class="tbl"><thead><tr><th>选择</th><th>实例</th><th>资源池</th><th>IP / VPC</th><th>安全组</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="banner info mt12">${ico('info')}<div>已在 <b>${r.region_count || 0}</b> 个资源池中查询，没有发现云主机实例。可点击「按 IP 自动匹配」重试，或在云控制台确认该账号下存在云主机；也可以到「系统设置 → 天翼云只读凭据」检查 AK/SK 与资源池范围。</div></div>`}`;
}

async function openCloudBind(assetId) {
  const a = S.assets.find((x) => x.id === assetId) || { id: assetId, hostname: assetId, management_ip: '' };
  openModal(`
    ${modalHead('关联天翼云云主机', `${a.hostname} · ${a.management_ip || ''}`)}
    <div class="modal-body" id="cloudBindBody"><div class="skel sk-line" style="width:40%"></div><div class="skel" style="height:64px;margin-top:10px"></div><div class="small muted" style="margin-top:8px">正在调用天翼云只读 OpenAPI 查询云主机实例…</div></div>
    <div class="modal-foot"><button class="btn" onclick="closeModal()">关闭</button></div>`, true);
  try {
    const r = await api('GET', '/api/v1/cloud/ctyun/instances');
    S.cloudInstances = r;
    const body = document.getElementById('cloudBindBody');
    if (body) body.innerHTML = cloudBindBodyHtml(a, r);
  } catch (e) {
    const body = document.getElementById('cloudBindBody');
    if (body) body.innerHTML = `<div class="banner err">${ico('alert')}<div><b>无法查询云主机：</b>${esc(e.message)}${e.hint ? '（' + esc(e.hint) + '）' : ''}</div></div><div class="mt12"><button class="btn primary" onclick="closeModal();go('settings')">${ico('sliders')}去配置天翼云只读凭据</button></div>`;
    else showErr(e);
  }
}

async function bindCloud(assetId, regionId, instanceId) {
  try {
    const body = (regionId && instanceId) ? { region_id: regionId, instance_id: instanceId } : {};
    await api('POST', `/api/v1/assets/${assetId}/cloud/bind`, body);
    toast('已关联天翼云云主机');
    closeModal();
    await loadAssets();
    if (S.page === 'hosts') paintHostTable();
  } catch (e) { showErr(e); }
}

function bindCloudSelected(assetId) {
  const sel = document.querySelector('input[name="cloudInst"]:checked');
  if (!sel) { toast('请先选择一个云主机实例', true); return; }
  const [rid, iid] = String(sel.value || '').split('|');
  bindCloud(assetId, rid, iid);
}

async function unbindCloud(assetId) {
  try {
    await api('POST', `/api/v1/assets/${assetId}/cloud/unbind`, {});
    toast('已解除云主机关联（不影响云资源）');
    closeModal();
    await loadAssets();
    if (S.page === 'hosts') paintHostTable();
  } catch (e) { showErr(e); }
}

function cloudSettingsCard(cfg) {
  const c = cfg || {};
  const regs = (c.region_ids || []).join(',');
  const last = c.last_scan;
  return `<div class="card pad">
    <div class="card-head"><div><h3 class="card-title">${ico('cloud')}天翼云只读凭据（AK/SK） <span class="tag blue">只读</span> ${c.configured ? '<span class="tag green">已配置</span>' : '<span class="tag amber">未配置</span>'}</h3>
      <p class="card-desc">仅用于识别云主机与只读检查 VPC 子网、安全组入方向规则；平台只调用查询类 OpenAPI，不会创建、修改或删除任何云资源。AK/SK 经本机密钥加密保存，界面与日志不显示明文。</p></div></div>
    <div class="kv-grid" style="grid-template-columns:repeat(3,minmax(0,1fr));margin-bottom:10px">
      <div class="kv-card"><div class="k">AccessKey</div><div class="v mono">${c.configured ? esc(c.ak_masked || '已配置') : '未配置'}</div></div>
      <div class="kv-card"><div class="k">SecretKey</div><div class="v">${c.sk_configured ? '已加密保存（不显示）' : '未配置'}</div></div>
      <div class="kv-card"><div class="k">资源池范围</div><div class="v">${c.region_scope === 'custom' ? '自定义 ' + (c.region_ids || []).length + ' 个' : '全部 ' + (c.region_count || 48) + ' 个资源池'}</div></div>
    </div>
    <div class="form-grid" style="grid-template-columns:repeat(3,minmax(0,1fr))">
      <div class="field"><label>AccessKey（AK）${c.configured ? '，留空不修改' : ''}</label><input id="cloud_ak" autocomplete="off" placeholder="${c.configured ? esc(c.ak_masked || '已配置') : '只读 AccessKey'}"></div>
      <div class="field"><label>SecretKey（SK）${c.configured ? '，留空不修改' : ''}</label><input id="cloud_sk" type="password" autocomplete="new-password" placeholder="${c.configured ? '已配置，留空不修改' : '只读 SecretKey'}"></div>
      <div class="field"><label>资源池 ID（逗号分隔，留空 = 全部 48 个）</label><input id="cloud_regions" value="${esc(regs)}" placeholder="留空检查全部资源池；可只填如 bb9fdb42056f11eda1610242ac110002"></div>
    </div>
    <div class="row" style="flex-wrap:wrap;gap:8px">
      <button class="btn primary" onclick="saveCloudConfig()">${ico('check')}保存配置</button>
      <button class="btn" onclick="testCloudConfig()">${ico('activity')}测试连通</button>
      <button class="btn" id="btnCloudScanSettings" onclick="runCloudScan('btnCloudScanSettings')" ${c.configured && !S.cloudBusy ? '' : 'disabled'}>${ico('cloud')}${S.cloudBusy ? '检查中…' : '账号级只读扫描（全部 VPC 与安全组）'}</button>
    </div>
    <div id="cloudTestBox" class="mt12"></div>
    <div class="cloud-section-title" style="margin-top:14px">${ico('layers')}账号级扫描（所选资源池下全部 VPC 与安全组，仅用于资产盘点）</div>
    <div class="small muted" style="margin-top:2px">单台主机是否符合要求，以「体检与修复」页当前主机的云侧只读检查（按该主机实际所在资源池、VPC、子网与安全组实时判定）以及体检项 CLOUD-001 / CLOUD-002 为准。</div>
    <div class="cloud-scan-box mt8">${cloudScanHtml(last)}</div>
  </div>`;
}

async function saveCloudConfig() {
  const val = (id) => ((document.getElementById(id) || {}).value || '').trim();
  const ak = val('cloud_ak'), sk = val('cloud_sk');
  const regsText = val('cloud_regions');
  const region_ids = regsText ? regsText.split(/[,\s，]+/).filter(Boolean) : [];
  const body = { region_ids };
  if (ak) body.ak = ak;
  if (sk) body.sk = sk;
  try {
    const r = await api('POST', '/api/v1/cloud/ctyun', body);
    S.cloudCfg = r;
    toast('天翼云只读凭据已保存');
    await renderSettings();
  } catch (e) { showErr(e); }
}

async function testCloudConfig() {
  const val = (id) => ((document.getElementById(id) || {}).value || '').trim();
  const ak = val('cloud_ak'), sk = val('cloud_sk');
  if ((ak && !sk) || (!ak && sk)) { toast('测试新凭据时请同时填写 AK 与 SK；留空则测试已保存的凭据', true); return; }
  const regsText = val('cloud_regions');
  const body = {};
  if (ak && sk) { body.ak = ak; body.sk = sk; }
  if (regsText) body.region_ids = regsText.split(/[,\s，]+/).filter(Boolean);
  const box = document.getElementById('cloudTestBox');
  if (box) box.innerHTML = `<div class="banner info">${ico('activity')}<div>正在调用天翼云 OpenAPI 测试连通性…</div></div>`;
  try {
    const r = await api('POST', '/api/v1/cloud/ctyun/test', body);
    const html = `<div class="banner ${r.ok ? 'ok' : 'err'}">${ico(r.ok ? 'checkCircle' : 'xCircle')}<div><b>${esc(r.message || (r.ok ? '连通成功' : '连通失败'))}</b>${r.errors && r.errors.length ? `；失败示例：${esc(r.errors.slice(0, 3).map((e) => (e.region_name || e.region_id) + ' ' + e.error).join('；'))}` : ''}</div></div>`;
    if (box) box.innerHTML = html;
    toast(r.message || (r.ok ? '连通成功' : '连通失败'), !r.ok);
  } catch (e) {
    if (box) box.innerHTML = `<div class="banner err">${ico('alert')}<div>${esc(e.message)}${e.hint ? '（' + esc(e.hint) + '）' : ''}</div></div>`;
    showErr(e);
  }
}

const OS_FAMILY_LABELS = { debian: 'Debian 系', rhel: 'RHEL 系', openeuler: 'openEuler', kylin: '麒麟', suse: 'SUSE 系', other: '其他' };

function openHostModal() {
  const html = `
    ${modalHead('新增主机', '输入管理 IP、SSH 用户名和密码，系统自动识别操作系统并纳管')}
    <div class="modal-body">
      <div class="form-grid">
        <div class="field"><label>管理 IP *</label><input id="f_ip" placeholder="192.168.1.10"></div>
        <div class="field"><label>SSH 用户名 *</label><input id="f_user" placeholder="root" value="root"></div>
        <div class="field"><label>SSH 密码 *</label><input id="f_pass" type="password" autocomplete="new-password" placeholder="登录口令"></div>
        <div class="field"><label>SSH 端口</label><input id="f_port" value="22"></div>
        <div class="field"><label>环境 *</label><select id="f_env">
          <option value="" selected disabled>请选择环境（必填）</option>
          <option value="delivery">初始交付</option>
          <option value="test">测试环境</option>
          <option value="staging">预生产</option>
          <option value="production">生产环境</option></select></div>
      </div>
      <div class="banner info">${ico('info')}<div>主机名、操作系统名称与版本、系统族、架构、提权方式均由平台连接主机后自动识别。环境决定体检默认推荐的蓝图（生产/预生产 → L2 加固，测试/初始交付 → L1 基础合规）与修复并发策略，纳管后也可在主机列表里随时修改。</div></div>
    </div>
    <div class="modal-foot">
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn primary" id="hostProbeBtn" onclick="submitHost()">${ico('arrowRight')}连接并识别</button>
    </div>`;
  openModal(html, true);
}

async function submitHost() {
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const ip = val('f_ip').trim();
  const username = val('f_user').trim();
  const password = val('f_pass');
  const port = parseInt(val('f_port') || '22', 10) || 22;
  const environment = val('f_env');
  const envLabel = { delivery: '初始交付', test: '测试环境', staging: '预生产', production: '生产环境' }[environment] || environment;
  if (!ip || !username || !password) {
    toast('请填写管理 IP、SSH 用户名和密码', true);
    return;
  }
  if (!environment) {
    toast('请选择主机环境（必填项）', true);
    return;
  }
  const btn = document.getElementById('hostProbeBtn');
  const oldText = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.textContent = '正在连接并识别主机…'; }
  let info;
  try {
    info = await api('POST', '/api/v1/assets/probe', { management_ip: ip, username, password, ssh_port: port });
  } catch (e) {
    if (btn) { btn.disabled = false; btn.innerHTML = oldText; }
    showErr(e);
    return;
  }
  const fam = OS_FAMILY_LABELS[info.os_family] || info.os_family || '其他';
  confirmDialog({
    title: '确认添加主机',
    sub: `${info.hostname} · ${ip}`,
    danger: false,
    okText: '指纹一致，添加主机',
    html: `<div class="banner info">${ico('checkCircle')}<div>系统已自动识别以下信息，确认后完成纳管。</div></div>
      <dl class="kv mt16">
        <dt>主机名</dt><dd>${esc(info.hostname)}</dd>
        <dt>管理 IP</dt><dd class="mono">${esc(ip)}${info.ssh_port && info.ssh_port !== 22 ? ':' + esc(String(info.ssh_port)) : ''}</dd>
        <dt>操作系统</dt><dd>${esc(info.os_name)} ${esc(info.os_version)}（${esc(info.arch)}）</dd>
        <dt>系统族</dt><dd>${esc(fam)}</dd>
        <dt>兼容性</dt><dd>${info.compat === 'verified' ? '已验证（可选 L1 / L2 基线）' : '待验证（仅允许只读核查）'}</dd>
        <dt>SSH 账号</dt><dd>${esc(info.username)}</dd>
        <dt>提权方式</dt><dd>${esc(info.privilege_label || '不提权')}</dd>
        <dt>环境</dt><dd>${esc(envLabel)}</dd>
        <dt>主机指纹</dt><dd class="mono" style="word-break:break-all">${esc(info.fingerprint || '—')}</dd>
      </dl>
      <div class="banner warn mt16">${ico('key')}<div>请确认主机指纹与云控制台 / 机房登记一致，<b>一致才确认</b>；不一致说明可能被中间人替换。</div></div>`,
    onOk: async () => {
      const a = await api('POST', '/api/v1/assets/quick', {
        management_ip: ip, username, password, ssh_port: port, fingerprint: info.fingerprint,
        environment,
      });
      toast(`主机已添加：${a.hostname} · ${a.os_label}`);
      await renderHosts();
    },
  });
}

async function openHostEdit(assetId) {
  let form;
  try {
    form = await api('GET', `/api/v1/assets/${assetId}/edit-form`);
  } catch (e) { showErr(e); return; }
  const a = form.asset || S.assets.find((x) => x.id === assetId) || {};
  const origIp = form.management_ip || '';
  const origUser = form.username || 'root';
  const origPass = form.password || '';
  const origPort = String(form.ssh_port || 22);
  S.editOrig = { ip: origIp, username: origUser, password: origPass, port: origPort };
  const envs = [['delivery', '初始交付'], ['test', '测试环境'], ['staging', '预生产'], ['production', '生产环境']];
  const envOpts = `<option value="" ${form.environment ? '' : 'selected'} disabled>请选择环境（必填）</option>` +
    envs.map(([v, l]) => `<option value="${v}" ${form.environment === v ? 'selected' : ''}>${l}</option>`).join('');
  openModal(`
    ${modalHead('编辑主机', `${a.hostname || ''} · ${origIp}`)}
    <div class="modal-body">
      <div class="form-grid">
        <div class="field"><label>管理 IP *</label><input id="e_ip" value="${esc(origIp)}" placeholder="192.168.1.10"></div>
        <div class="field"><label>SSH 用户名 *</label><input id="e_user" value="${esc(origUser)}" placeholder="root"></div>
        <div class="field"><label>SSH 密码 *</label><input id="e_pass" type="password" autocomplete="new-password" value="${esc(origPass)}" placeholder="登录口令"></div>
        <div class="field"><label>SSH 端口</label><input id="e_port" value="${esc(origPort)}"></div>
        <div class="field"><label>环境 *</label><select id="e_env">${envOpts}</select></div>
        <div class="field" style="grid-column:1/-1"><label>备注</label><input id="e_note" value="${esc(form.note || '')}" placeholder="可选"></div>
      </div>
      <div class="banner info">${ico('info')}<div>${form.has_password ? '该主机已保存 SSH 口令（密码栏已自动填入），状态正常时直接复用现有连接：' : '该主机尚未保存 SSH 口令（如自动导入的云主机），填写后才能连接：'}只改环境或备注会直接保存，<b>不会重新连接校验</b>；只有修改管理 IP、SSH 账号、密码或端口时才重新连接并核对主机指纹，系统兼容性由系统按识别结果自动判断。</div></div>
    </div>
    <div class="modal-foot">
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn primary" id="hostEditBtn" onclick="submitHostEdit('${esc(assetId)}')">${ico('check')}保存</button>
    </div>`, true);
}

async function submitHostEdit(assetId) {
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const a = S.assets.find((x) => x.id === assetId) || {};
  const ip = val('e_ip').trim();
  const username = val('e_user').trim();
  const password = val('e_pass');
  const port = String(parseInt(val('e_port') || '22', 10) || 22);
  const environment = val('e_env');
  const envLabel = { delivery: '初始交付', test: '测试环境', staging: '预生产', production: '生产环境' }[environment] || environment;
  const note = val('e_note').trim();
  if (!ip || !username) { toast('请填写管理 IP 和 SSH 用户名', true); return; }
  if (!password && !(S.editOrig && S.editOrig.password)) { toast('请填写 SSH 密码', true); return; }
  if (!environment) { toast('请选择主机环境（必填项）', true); return; }
  const orig = S.editOrig || {};
  const connChanged = ip !== orig.ip || username !== orig.username || password !== orig.password || port !== String(orig.port || '22');
  const btn = document.getElementById('hostEditBtn');
  if (!connChanged) {
    const payload = {};
    if (environment && environment !== a.environment) payload.environment = environment;
    if (note !== (a.note || '')) payload.note = note || null;
    if (!Object.keys(payload).length) { closeModal(); return; }
    if (btn) btn.disabled = true;
    try {
      await api('POST', `/api/v1/assets/${assetId}`, payload);
      closeModal();
      toast('主机信息已更新');
      await renderHosts();
    } catch (e) {
      if (btn) btn.disabled = false;
      showErr(e);
    }
    return;
  }
  const oldText = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '正在连接并识别主机…'; }
  let info;
  try {
    info = await api('POST', `/api/v1/assets/${assetId}/probe`, { management_ip: ip, username, password, ssh_port: parseInt(port, 10) });
  } catch (e) {
    if (btn) { btn.disabled = false; btn.textContent = oldText; }
    showErr(e);
    return;
  }
  if (btn) { btn.disabled = false; btn.textContent = oldText; }
  const fam = OS_FAMILY_LABELS[info.os_family] || info.os_family || '其他';
  confirmDialog({
    title: '确认保存主机',
    sub: `${info.hostname || ip} · ${ip}`,
    danger: false,
    okText: '指纹一致，保存主机',
    html: `<div class="banner info">${ico('checkCircle')}<div>连接成功并已识别以下信息，确认后保存主机配置。</div></div>
      <dl class="kv mt16">
        <dt>主机名</dt><dd>${esc(info.hostname || a.hostname || ip)}</dd>
        <dt>管理 IP</dt><dd class="mono">${esc(ip)}${info.ssh_port && info.ssh_port !== 22 ? ':' + esc(String(info.ssh_port)) : ''}</dd>
        <dt>操作系统</dt><dd>${esc(info.os_name)} ${esc(info.os_version)}（${esc(info.arch)}）</dd>
        <dt>系统族</dt><dd>${esc(fam)}</dd>
        <dt>系统兼容性</dt><dd>${info.compat === 'verified' ? '已验证（可选 L1 / L2 基线）' : '待验证（仅允许只读核查）'}</dd>
        <dt>SSH 账号</dt><dd>${esc(info.username)}</dd>
        <dt>提权方式</dt><dd>${esc(info.privilege_label || '不提权')}</dd>
        <dt>环境</dt><dd>${esc(envLabel)}</dd>
        <dt>主机指纹</dt><dd class="mono" style="word-break:break-all">${esc(info.fingerprint || '—')}</dd>
      </dl>
      <div class="banner warn mt16">${ico('key')}<div>请确认主机指纹与云控制台 / 机房登记一致，<b>一致才确认</b>；不一致说明可能被中间人替换。</div></div>`,
    onOk: async () => {
      await api('POST', `/api/v1/assets/${assetId}/reconnect`, {
        management_ip: ip, username, password, ssh_port: parseInt(port, 10), fingerprint: info.fingerprint,
        environment, note,
      });
      toast('主机已更新：连接参数与系统信息已刷新');
      await renderHosts();
    },
  });
}

function openImportModal() {
  const html = `
    ${modalHead('批量导入主机', '粘贴 CSV 内容，首行表头；可先下载模板参考')}
    <div class="modal-body">
      <div class="field"><label>CSV 内容</label>
        <textarea id="f_csv" placeholder="hostname,management_ip,os_name,os_version,environment,os_family,ssh_port,privilege,credential_ref,owner"></textarea></div>
      <div class="banner info">${ico('info')}<div>导入结果会逐行校验，格式有误的行会被跳过并列明原因。</div></div>
    </div>
    <div class="modal-foot">
      <a class="btn ghost" href="/api/v1/assets/import/template" target="_blank">${ico('download')}下载模板</a>
      <span class="grow"></span>
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn primary" onclick="submitImport()">${ico('upload')}开始导入</button>
    </div>`;
  openModal(html, true);
}

async function submitImport() {
  const csv = (document.getElementById('f_csv') || {}).value || '';
  if (!csv.trim()) { toast('请粘贴 CSV 内容', true); return; }
  try {
    const r = await api('POST', '/api/v1/assets/import', { csv });
    closeModal();
    toast(`导入完成：新增 ${r.created ?? r.added ?? 0} 台${r.failed ? '，失败 ' + r.failed + ' 行' : ''}`);
    await renderHosts();
  } catch (e) { showErr(e); }
}

/* ---------------- 体检与修复 ---------------- */

function stopPoll() {
  if (S.poll) { clearInterval(S.poll); S.poll = null; }
}

function hostPickHtml(sel, fnName) {
  if (!S.assets.length) return '<div class="pick-empty">还没有纳管主机</div>';
  return S.assets.map((a) => {
    const on = sel.includes(a.id);
    const st = statusMeta(a.status);
    const os = a.os_label || ((a.os_name || '') + ' ' + (a.os_version || '')).trim();
    return `<div class="pick ${on ? 'on' : ''}" role="checkbox" aria-checked="${on}" onclick="${fnName}('${esc(a.id)}')">
      <span class="pick-box">${ico('check')}</span>
      <div class="pick-main">
        <div class="host-name">${esc(a.hostname)}</div>
        <div class="pick-sub">${esc(a.management_ip)}${a.business_ip && a.business_ip !== a.management_ip ? ' / 业务 ' + esc(a.business_ip) : ''} · ${esc(a.environment_label || a.environment || '')} · ${esc(os)}</div>
      </div>
      <span class="badge ${st.cls}"><span class="dot"></span>${esc(st.label)}</span>
    </div>`;
  }).join('');
}

function currentBpValue() {
  const el = document.getElementById('selBp');
  return el ? el.value : (S.bpId || '');
}

function checkBtnLabel() {
  return S.selHosts.length > 1 ? `批量体检（${S.selHosts.length} 台）` : '一键体检';
}

async function renderCheck() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('体检与修复', '选择主机与蓝图，执行体检 → 修复 → 复验'));
  try {
    await loadAssets();
    if (!S.bps.length) S.bps = await api('GET', '/api/v1/blueprints');
    await loadCloudCfg();
  } catch (e) { showErr(e); return; }

  if (!S.hostId) { try { S.hostId = localStorage.getItem('chsm_host'); } catch (_) { S.hostId = null; } }
  const valid = new Set(S.assets.map((a) => a.id));
  if (!valid.has(S.hostId)) {
    S.hostId = S.assets.length ? S.assets[0].id : null;
  }
  S.selHosts = (S.selHosts || []).filter((id) => valid.has(id));
  if (!S.selHosts.length && S.hostId) S.selHosts = [S.hostId];
  if (S.selHosts.length === 1) S.hostId = S.selHosts[0];

  const html = `
    ${pageHead('体检与修复', '选择主机与蓝图，执行体检 → 修复 → 复验', `
      <button class="btn" title="刷新状态" onclick="renderCheck()">${ico('refresh')}刷新</button>`)}
    ${S.assets.length ? `
    <div class="card pad" id="checkPicks"></div>
    <div id="checkProgress" class="mt12" style="display:none"></div>
    <div id="batchBack"></div>
    <div id="checkBody" class="mt16"></div>` : `
    <div class="card pad"><div class="empty" style="padding:56px 20px">
      <div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">先到「主机管理」新增或导入一台主机，再回来做体检。</div>
      <button class="btn primary" onclick="go('hosts')">${ico('plus')}去添加主机</button></div></div>`}
    <div id="cloudPanel" class="mt16"></div>`;
  app.innerHTML = shell(html);
  paintCloudPanel();
  if (!S.assets.length) return;

  paintCheckPicks();
  paintBatchBack();
  const n = S.selHosts.length;
  if (n === 1) {
    try { localStorage.setItem('chsm_host', S.hostId); } catch (_) { /* ignore */ }
    await loadState();
  } else if (n > 1) {
    S.fromBatch = false;
    paintBatchBack();
    renderBatchBody();
  } else {
    paintCheckEmptyBody();
  }
}

function paintCheckPicks() {
  const box = document.getElementById('checkPicks');
  if (!box) return;
  const n = S.selHosts.length;
  const canRun = can('order.write');
  const bpOpts = `<option value="">自动（按系统推荐）</option>` + S.bps.map((b) =>
    `<option value="${esc(b.blueprint_id)}" ${b.blueprint_id === S.bpId ? 'selected' : ''}>${esc(b.name)}</option>`).join('');
  box.innerHTML = `
    <div class="row-between" style="margin-bottom:10px;gap:10px;flex-wrap:wrap">
      <div><h3 class="card-title">${ico('server')}选择主机 <span class="tag">已选 ${n} / ${S.assets.length}</span></h3>
        <p class="card-desc">可单选一台做体检与修复，也可多选后批量体检；体检只读，不改动主机</p></div>
      <div class="row">
        <button class="btn sm ghost" onclick="pickAllHosts()">全选</button>
        <button class="btn sm ghost" onclick="pickNoHosts()">清空</button>
      </div>
    </div>
    <div class="pick-grid" id="pickGrid">${hostPickHtml(S.selHosts, 'toggleHostPick')}</div>
    <div class="pick-bar">
      <div class="field"><label>体检蓝图${n > 1 ? '（多选时统一使用）' : ''}</label><select id="selBp">${bpOpts}</select></div>
      <button class="btn ok lg" id="btnCheck" onclick="doCheckOrBatch()" ${canRun && n >= 1 ? '' : 'disabled'}>${ico('play')}${checkBtnLabel()}</button>
    </div>
    <div id="bpInfo" class="small muted" style="margin-top:8px"></div>`;
  const selBp = document.getElementById('selBp');
  if (selBp) selBp.onchange = () => { S.bpId = selBp.value; paintBpInfo(); };
  paintBpInfo();
}

function paintCheckEmptyBody() {
  const body = document.getElementById('checkBody');
  if (!body) return;
  body.innerHTML = `<div class="card pad"><div class="empty" style="padding:44px 20px">
    <div class="empty-ico">${ico('shield')}</div><div class="empty-title">请选择要体检的主机</div>
    <div class="empty-text">在上方主机卡片中勾选一台或多台，再点击体检按钮。体检为只读检查，不会改动主机配置。</div></div></div>`;
}

function toggleHostPick(id) {
  const idx = S.selHosts.indexOf(id);
  if (idx >= 0) S.selHosts.splice(idx, 1);
  else {
    if (S.selHosts.length >= 50) { toast('一次最多体检 50 台主机', true); return; }
    S.selHosts.push(id);
  }
  afterCheckSelectionChange();
}

function pickAllHosts() {
  S.selHosts = S.assets.slice(0, 50).map((a) => a.id);
  if (S.assets.length > 50) toast('一次最多体检 50 台，已选中前 50 台', true);
  afterCheckSelectionChange();
}

function pickNoHosts() {
  S.selHosts = [];
  afterCheckSelectionChange();
}

function afterCheckSelectionChange() {
  S.fromBatch = false;
  const n = S.selHosts.length;
  stopPoll();
  if (n === 1) {
    const id = S.selHosts[0];
    if (id !== S.hostId || !S.state) {
      S.hostId = id;
      S.state = null; S.task = null; S.checkTab = 'all';
      try { localStorage.setItem('chsm_host', id); } catch (_) { /* ignore */ }
      paintCheckPicks();
      paintBatchBack();
      loadState();
    } else {
      paintCheckPicks();
      paintBatchBack();
    }
  } else if (n > 1) {
    S.state = null; S.task = null;
    paintCheckPicks();
    paintBatchBack();
    renderBatchBody();
  } else {
    S.state = null; S.task = null;
    paintCheckPicks();
    paintBatchBack();
    paintCheckEmptyBody();
  }
  paintCloudPanel();
}

function paintBatchBack() {
  const el = document.getElementById('batchBack');
  if (!el) return;
  if (S.fromBatch && S.batch) {
    el.innerHTML = `<div class="mt12"><button class="btn sm ghost" onclick="backToBatch()">${ico('chevronLeft')}返回批量体检结果</button>
      <span class="small muted" style="margin-left:8px">正在查看单机详情，可继续修复与复验</span></div>`;
  } else el.innerHTML = '';
}

function backToBatch() {
  if (S.batchSel && S.batchSel.length) S.selHosts = S.batchSel.slice();
  else if (S.batch && S.batch.results) S.selHosts = S.batch.results.map((r) => r.asset_id);
  S.fromBatch = false;
  if (S.selHosts.length > 1) {
    S.state = null; S.task = null;
    stopPoll();
    paintCheckPicks();
    paintBatchBack();
    renderBatchBody();
  } else {
    afterCheckSelectionChange();
  }
}

function openBatchHost(id) {
  S.fromBatch = true;
  S.selHosts = [id];
  S.hostId = id;
  S.state = null; S.task = null; S.checkTab = 'all';
  try { localStorage.setItem('chsm_host', id); } catch (_) { /* ignore */ }
  stopPoll();
  paintCheckPicks();
  paintBatchBack();
  paintCloudPanel();
  window.scrollTo(0, 0);
  loadState();
}

function assetName(id) {
  const a = S.assets.find((x) => x.id === id);
  return a ? a.hostname : id;
}

function renderBatchBody() {
  const el = document.getElementById('checkBody');
  if (!el) return;
  const n = S.selHosts.length;
  const b = S.batch;
  if (!b) {
    el.innerHTML = `<div class="card pad"><div class="empty" style="padding:44px 20px">
      <div class="empty-ico">${ico('shield')}</div>
      <div class="empty-title">已选择 ${n} 台主机</div>
      <div class="empty-text">点击上方「批量体检（${n} 台）」，将逐台执行只读体检并各自生成记录；单台失败不会影响其它主机。体检完成后可逐台查看详情再修复与复验。</div>
    </div></div>`;
    return;
  }
  const sm = b.summary || {};
  const results = b.results || [];
  const rows = results.map((r) => {
    if (!r.ok) {
      return `<div class="run-host failed">
        <div class="run-host-head">
          <span class="host-name">${esc(r.hostname || assetName(r.asset_id))}</span>
          ${badge('err', '体检失败')}
          <span class="small muted">${esc(r.asset_id || '')}</span>
        </div>
        <div class="small" style="color:var(--danger-ink);margin-top:6px">${esc(r.error || '体检失败')}${r.hint ? '：' + esc(r.hint) : ''}</div>
      </div>`;
    }
    const s = r.summary || {};
    const rate = r.rate;
    const rs = RUN_STATUS[r.status] || { cls: 'slate', label: r.status_label || r.status };
    return `<div class="run-host">
      <div class="run-host-head">
        <span class="host-name">${esc(r.hostname || assetName(r.asset_id))}</span>
        ${badge(rs.cls, r.status_label || rs.label)}
        ${r.blueprint_name ? `<span class="tag blue">${esc(r.blueprint_name)}</span>` : ''}
        <span class="grow"></span>
        <span class="small muted">${esc(fmtTime(r.created_at))}</span>
        <button class="btn sm soft" onclick="openBatchHost('${esc(r.asset_id)}')">${ico('arrowRight')}查看详情</button>
      </div>
      <div class="chip-grid" style="margin-top:8px">
        <div class="stat-chip"><b>${s.total ?? 0}</b>检查项</div>
        <div class="stat-chip ok"><b>${s.compliant ?? 0}</b>通过</div>
        <div class="stat-chip warn"><b>${s.fixable ?? 0}</b>待修复</div>
        <div class="stat-chip"><b>${s.manual ?? 0}</b>需人工</div>
        <div class="stat-chip err"><b>${s.forbidden ?? 0}</b>禁止自动</div>
        <div class="stat-chip"><b>${rate == null ? '—' : rate + '%'}</b>合规率</div>
      </div>
    </div>`;
  }).join('');
  el.innerHTML = `<div class="card pad">
    <div class="row-between" style="gap:10px;flex-wrap:wrap">
      <div><h3 class="card-title">${ico('layers')}批量体检结果</h3>
        <p class="card-desc">体检于 ${esc(fmtTime(b.checked_at, true))} · 共 ${sm.total ?? results.length} 台 · 成功 ${sm.ok ?? 0} 台 · 失败 ${sm.failed ?? 0} 台 · 有待修复项 ${sm.with_fixable ?? 0} 台</p></div>
    </div>
    <div class="mt12">${rows || '<div class="empty"><div class="empty-title">没有结果</div></div>'}</div>
  </div>`;
}

function paintBpInfo() {
  const box = document.getElementById('bpInfo');
  if (!box) return;
  const cur = S.selHosts.length === 1 ? S.assets.find((a) => a.id === S.selHosts[0]) : null;
  const auto = cur && cur.recommended_blueprint;
  const id = S.bpId || auto;
  const bp = S.bps.find((b) => b.blueprint_id === id);
  if (!bp) {
    box.textContent = S.selHosts.length > 1 ? '未指定蓝图：每台主机按各自系统自动推荐；指定后可统一按同一蓝图体检。' : '';
    return;
  }
  const std = (bp.aligned_standards || []).map((s) => s.name + (s.clause ? ' ' + s.clause : '')).join('；');
  const autoTxt = !S.bpId && auto ? '（按主机自动推荐）' : (S.selHosts.length > 1 ? '（已选蓝图，批量统一使用）' : '');
  box.innerHTML = `${ico('layers')} ${esc(bp.name)}${esc(autoTxt)} · ${esc(bp.rule_count)} 条规则`
    + (std ? ` · 对齐标准：<b>${esc(std)}</b>` : '');
}

async function loadState() {
  if (!S.hostId) { renderCheckBody(); return; }
  try {
    const st = await api('GET', `/api/v1/assets/${S.hostId}/state`);
    S.state = st;
    const run = st.run;
    S.task = run && run.task ? run.task : null;
    renderCheckBody(false);
    if (S.task && S.task.status === 'running') startPoll(S.task.id);
  } catch (e) { showErr(e); }
}

function itemStatus(it, run) {
  if (it.action === 'compliant') return { cls: 'ok', label: '通过' };
  const v = run && run.verify;
  if (run && run.status === 'verified' && v) {
    if ((v.still_bad || []).some((x) => x.code === it.code)) return { cls: 'err', label: '仍未达标' };
    if ((v.residual || []).some((x) => x.code === it.code)) return { cls: 'violet', label: '遗留项' };
    if (it.action === 'auto' || it.action === 'confirm') return { cls: 'ok', label: '已达标' };
  }
  if (it.action === 'auto' || it.action === 'confirm') {
    return it.skipped ? { cls: 'slate', label: '已跳过' } : { cls: 'warn', label: '待修复' };
  }
  if (it.action === 'manual') return { cls: 'violet', label: '需人工' };
  if (it.action === 'forbidden') return { cls: 'err', label: '禁止自动' };
  return { cls: 'slate', label: '仅检查' };
}

function sevLabel(sev) {
  if (sev === 'critical') return '严重';
  if (sev === 'high') return '高危';
  if (sev === 'medium') return '中危';
  if (sev === 'low') return '低危';
  return sev || '';
}

function cloudItemCompact(it) {
  // 体检结果表的云侧检查项只显示结论摘要，逐条明细统一由页面下方「天翼云云资源只读检查」面板展示
  const raw = String(it.value || '');
  const i = raw.indexOf('|');
  if (i < 0) return null;
  const head = raw.slice(0, i).trim().toLowerCase();
  const detail = raw.slice(i + 1).trim();
  const code = String(it.code || '');
  if (head === 'not-cloud') return { text: '未关联天翼云主机，不适用', note: '' };
  const note = '完整明细见下方「天翼云云资源只读检查」';
  if (code === 'CLOUD-001') {
    const m = detail.match(/共\s*(\d+)\s*个子网/);
    const n = m ? Number(m[1]) : null;
    // 兼容历史体检记录：旧版判定头为子网数量（≥2 合规）
    const ok = head === 'compliant' || (/^\d+$/.test(head) && Number(head) >= 2);
    if (ok) return { text: `符合要求（${n == null ? '子网规划可扩展' : '共 ' + n + ' 个子网'}）`, note };
    return { text: `不符合要求（${n ? '共 ' + n + ' 个子网' : '无子网'}）`, note };
  }
  if (code === 'CLOUD-002') {
    if (head === 'compliant') return { text: '符合要求（安全组入方向规则最小化）', note };
    if (detail.indexOf('未关联任何安全组') >= 0) return { text: '不符合要求（云主机未关联任何安全组）', note };
    if (detail.indexOf('在云侧不存在') >= 0 || detail.indexOf('的安全组不存在') >= 0) {
      return { text: '不符合要求（关联的安全组在云侧不存在）', note };
    }
    const parts = detail.split('｜').map((x) => x.trim()).filter(Boolean);
    const groups = parts.filter((p) => /：\s*入方向/.test(p) || p.indexOf('：入方向') >= 0).length || parts.length;
    const violations = (detail.match(/入方向\s+/g) || []).length;
    return { text: `不符合要求（${groups} 个安全组，${violations} 条违规规则）`, note };
  }
  return null;
}

function renderCheckBody(keepScroll) {
  const el = document.getElementById('checkBody');
  if (!el) return;
  const y = keepScroll ? window.scrollY : null;
  const paint = (html) => {
    el.innerHTML = html;
    if (y != null) requestAnimationFrame(() => window.scrollTo(0, y));
  };
  const st = S.state;
  if (!st) { paint('<div class="card pad"><div class="skel sk-line" style="width:30%"></div><div class="skel" style="height:70px;margin-top:12px"></div></div>'); return; }
  const run = st.run;
  if (!run) {
    paint(`<div class="card pad"><div class="empty" style="padding:52px 20px">
      <div class="empty-ico">${ico('shield')}</div>
      <div class="empty-title">这台主机还没有体检记录</div>
      <div class="empty-text">点击「一键体检」，按基线规则只读检查并生成修复计划；体检本身不会改动主机配置。</div>
      ${can('order.write') ? `<button class="btn ok" onclick="doCheck()">${ico('play')}开始一键体检</button>` : ''}
    </div></div>`);
    return;
  }
  const plan = run.plan;
  if (!plan) {
    paint(`<div class="card pad"><div class="banner warn">${ico('alert')}<div><b>体检未生成计划</b>：${esc(run.status_label || run.status)}，可能被预检查阻断。请检查主机连通性与系统兼容性后重新体检。</div></div></div>`);
    return;
  }
  const host = (plan.hosts || [])[0] || { items: [] };
  const items = host.items || [];
  const blockedHtml = (host.status === 'blocked' || host.reason)
    ? `<div class="card pad mt16"><div class="banner warn">${ico('alert')}<div><b>本次体检被阻断，未执行检查</b>：${esc(host.reason || '主机未通过预检查')}${host.reason && host.reason.indexOf('兼容性') >= 0 ? '。可在「主机管理 → 编辑主机 → 系统兼容性」改为「已验证」后重新体检。' : ''}</div></div></div>`
    : '';
  const stats = plan.stats || {};
  const busy = run.status === 'executing' || (S.task && S.task.status === 'running');
  const verified = run.status === 'verified';
  const canRun = can('order.write');

  const fixable = verified ? [] : items.filter((i) => (i.action === 'auto' || i.action === 'confirm') && !i.skipped);
  const compliantCount = items.filter((i) => i.action === 'compliant').length;
  const otherCount = items.length - fixable.length - compliantCount;
  const rate = items.length ? Math.round(compliantCount * 100 / items.length) : 0;
  const rs = RUN_STATUS[run.status] || { cls: 'slate', label: run.status };

  const hero = `
  <div class="card run-hero">
    <div class="run-hero-main">
      <div class="run-title-row">
        <h2 class="run-title">${esc(host.hostname || '')}</h2>
        ${badge(envBadgeCls(host.environment || run.environment), host.environment_label || run.environment_label || '')}
        ${badge(rs.cls, run.status_label || rs.label)}
      </div>
      <div class="run-meta">
        <span>${ico('server')}${esc(host.management_ip || '')}${host.os ? ' · ' + esc(host.os) : ''}</span>
        <span>${ico('clock')}体检于 ${esc(fmtTime(run.created_at))}</span>
        <span>${ico('shield')}${esc(run.blueprint_name)} ${esc(run.blueprint_version || '')}</span>
        <span>${ico('layers')}规则包 ${esc(run.rules_pack_version)}</span>
      </div>
      <div class="chip-grid">
        <div class="stat-chip ok"><b>${compliantCount}</b>通过</div>
        <div class="stat-chip warn"><b>${fixable.length}</b>待修复</div>
        <div class="stat-chip"><b>${stats.manual ?? 0}</b>需人工</div>
        <div class="stat-chip err"><b>${stats.forbidden ?? 0}</b>禁止自动</div>
        <div class="stat-chip"><b>${stats.check_only ?? 0}</b>仅检查</div>
      </div>
    </div>
    <div class="run-side">
      ${ringHtml(rate, true, '当前合规率')}
      <div class="run-actions">
        <button class="btn ok" id="btnFixAll" ${fixable.length && !busy && canRun ? '' : 'disabled'} onclick="doFix(null)">${ico('tool')}一键修复（${fixable.length} 项）</button>
        <button class="btn" id="btnVerify" ${busy ? 'disabled' : ''} onclick="doVerify(false)">${ico('refresh')}复验</button>
        <button class="btn ghost" onclick="go('report')">${ico('fileText')}查看报告</button>
      </div>
      ${verified ? '<div class="small muted" style="text-align:center;margin-top:6px">已复验：如需继续修复，请先重新体检生成新计划</div>' : ''}
    </div>
  </div>`;

  const taskHtml = S.task ? renderTaskHtml(S.task) : '';
  const verifyHtml = run.verify ? renderVerifyHtml(run.verify) : '';

  // 检查项筛选
  const tab = S.checkTab || 'all';
  const filtered = items.filter((it) => {
    const isFix = !verified && (it.action === 'auto' || it.action === 'confirm') && !it.skipped;
    if (tab === 'todo') return isFix;
    if (tab === 'ok') return it.action === 'compliant' || (verified && itemStatus(it, run).cls === 'ok');
    if (tab === 'other') return !isFix && it.action !== 'compliant' && !(verified && itemStatus(it, run).cls === 'ok');
    return true;
  });
  const tabs = [
    ['all', '全部', items.length],
    ['todo', '待修复', fixable.length],
    ['ok', '已通过', compliantCount],
    ['other', '需人工 / 其他', otherCount],
  ].map(([k, label, n]) => `<button class="${tab === k ? 'on' : ''}" onclick="setCheckTab('${k}')">${label} <span class="cnt">${n}</span></button>`).join('');

  const rows = filtered.map((it) => {
    const stt = itemStatus(it, run);
    const canFix = !verified && (it.action === 'auto' || it.action === 'confirm') && !it.skipped;
    const sev = it.severity ? `<span class="sev ${esc(it.severity)}">${esc(sevLabel(it.severity))}</span>` : '';
    const isSame = it.action === 'compliant' || String(it.current) === String(it.target);
    const wideCls = String(it.code || '').startsWith('CLOUD-') ? ' wide' : '';
    const compact = String(it.code || '').startsWith('CLOUD-') ? cloudItemCompact(it) : null;
    const curTxt = compact ? compact.text : it.current;
    const valHtml = (isSame
      ? `<span class="val-box${wideCls} ${it.action === 'compliant' ? 'good' : ''}">${esc(curTxt)}</span>`
      : `<span class="val-box bad${wideCls}">${esc(curTxt)}</span><span class="val-arrow">→</span><span class="val-box good${wideCls}">${esc(it.target)}</span>`)
      + (compact && compact.note ? `<div class="small muted" style="margin-top:3px">${esc(compact.note)}</div>` : '');
    return `<tr>
      <td class="nowrap">${badge(stt.cls, stt.label)}</td>
      <td>
        <div class="item-name">${esc(it.name)} ${sev} ${it.requires_restart ? '<span class="tag amber">需重启</span>' : ''}</div>
        <div class="item-meta"><span class="tag">${esc(it.code)}</span>${it.category_label ? `<span class="small muted">${esc(it.category_label)}</span>` : ''}
          ${it.skipped ? '<span class="tag">已跳过</span>' : ''}</div>
        ${it.note ? `<div class="item-note">${esc(it.note)}</div>` : ''}
        ${(it.standards && it.standards.length) ? `<div class="item-note small muted">${ico('layers')} 标准依据：${esc(it.standards.join('；'))}</div>` : ''}
      </td>
      <td data-label="当前值 → 目标值">${valHtml}</td>
      <td class="nowrap" data-label="处理方式">${it.action === 'compliant' ? '' : `<span class="small">${esc(it.action_label || '')}</span>`}</td>
      <td class="col-actions">${canFix && canRun ? `<button class="btn sm soft" ${busy ? 'disabled' : ''} onclick="doFix(['${esc(it.code)}'])">${ico('tool')}修复此项</button>` : ''}</td>
    </tr>`;
  }).join('');

  const itemsCard = `
  <div class="card pad mt16">
    <div class="row-between" style="margin-bottom:12px">
      <div><h3 class="card-title">${ico('layers')}检查项 <span class="tag">${items.length}</span></h3>
        <p class="card-desc">按基线规则逐项判定；待修复项可一键修复或逐项修复</p></div>
      <div class="seg">${tabs}</div>
    </div>
    ${rows ? `<div class="tbl-wrap"><table class="tbl tbl-items">
      <thead><tr><th>状态</th><th>检查项</th><th>当前值 / 目标值</th><th>处理方式</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table></div>` :
      `<div class="empty"><div class="empty-ico">${ico('checkCircle')}</div><div class="empty-title">这个分类下没有检查项</div>
        <div class="empty-text">切换上方筛选查看其他检查项。</div></div>`}
  </div>`;

  paint(`${hero}
    <div id="taskPanel">${taskHtml}</div>
    <div id="verifyPanel">${verifyHtml}</div>
    ${blockedHtml}
    ${itemsCard}`);
}

function setCheckTab(k) {
  S.checkTab = k;
  renderCheckBody(true);
}

function renderTaskHtml(t) {
  const host = (t.hosts || [])[0] || {};
  const steps = host.steps || [];
  const running = t.status === 'running';
  const ts = TASK_STATUS[t.status] || { cls: 'slate', label: t.status };
  const p = Math.max(0, Math.min(100, Number(t.progress) || (running ? 0 : 100)));
  const progCls = t.status === 'success' ? 'ok' : (t.status === 'failed' ? 'err' : '');
  const stepIcon = (s) => {
    if (s === 'success') return 'check';
    if (s === 'failed') return 'x';
    if (s === 'running') return 'refresh';
    if (s === 'skipped') return 'chevronRight';
    return 'dot';
  };
  const stepsHtml = steps.length ? `<ul class="steps-tl">${steps.map((stp) => `
    <li class="st ${esc(stp.status)}">
      <div class="st-ico">${ico(stepIcon(stp.status))}</div>
      <div class="st-body"><div class="st-name">${esc(stp.name)}</div>${stp.detail ? `<div class="st-detail">${esc(stp.detail)}</div>` : ''}</div>
    </li>`).join('')}</ul>` : '';
  return `
  <div class="card pad mt16">
    <div class="task-head">
      <div>
        <h3 class="card-title">${ico('tool')}修复任务 <span class="tag">${esc(t.id || '')}</span></h3>
        <div class="task-current">${esc(t.current_step || (running ? '执行中…' : '—'))}</div>
      </div>
      <div class="row">
        ${badge(ts.cls, ts.label)}
        ${running ? `<button class="btn sm danger" onclick="doStop('${esc(t.id)}')">${ico('stop')}急停</button>` : ''}
      </div>
    </div>
    <div class="task-progress">
      <div class="prog lg ${progCls}"><i style="width:${p}%"></i></div>
      <div class="pct">${p}%</div>
    </div>
    ${host.rolled_back ? `<div class="banner err mt12">${ico('refresh')}<div><b>已自动回滚</b>：该主机修复失败，配置已还原到执行前快照。</div></div>` : ''}
    ${host.error && !host.rolled_back ? `<div class="banner err mt12">${ico('xCircle')}<div>${esc(host.error)}</div></div>` : ''}
    ${stepsHtml}
  </div>`;
}

function renderVerifyHtml(v) {
  const sm = v.summary || {};
  const cls = v.conclusion === 'pass' ? 'pass' : v.conclusion === 'fail' ? 'fail' : 'partial';
  const icon = v.conclusion === 'pass' ? 'checkCircle' : v.conclusion === 'fail' ? 'xCircle' : 'alert';
  const still = v.still_bad || [];
  const residual = v.residual || [];
  return `
  <div class="card pad mt16">
    <div class="verdict ${esc(cls)}">
      <div class="verdict-head">
        <div class="verdict-ico">${ico(icon)}</div>
        <div>
          <div class="verdict-title">复验结论：${esc(v.conclusion_label || '')}</div>
          <div class="small muted">复验时间 ${esc(fmtTime(v.verified_at))}${v.simulated ? ' · 仿真通道读数，仅证明流程' : ''}</div>
        </div>
      </div>
      <div class="verdict-stats">
        <div class="vs"><b>${sm.total ?? 0}</b><span>检查项</span></div>
        <div class="vs"><b>${sm.compliant ?? 0}</b><span>达标</span></div>
        <div class="vs ${still.length ? 'bad' : ''}"><b>${sm.still_bad ?? 0}</b><span>仍未达标</span></div>
        <div class="vs"><b>${sm.residual ?? 0}</b><span>遗留风险</span></div>
      </div>
      ${still.length ? `<div class="fold"><div style="font-size:12px;font-weight:600;color:var(--danger-ink)">执行后仍未达标（${still.length}）</div>
        <ul class="vlist">${still.map((r) => `<li class="bad"><span class="dot"></span><span><span class="mono">${esc(r.code)}</span> ${esc(r.name)} · ${esc(r.current)} → ${esc(r.target)}</span></li>`).join('')}</ul></div>` : ''}
      ${residual.length ? `<details class="fold"><summary>遗留风险 ${residual.length} 项（需人工 / 禁止自动 / 仅检查）</summary>
        <ul class="vlist">${residual.map((r) => `<li><span class="dot"></span><span><span class="mono">${esc(r.code)}</span> ${esc(r.name)} — ${esc(r.reason || '')}</span></li>`).join('')}</ul></details>` : ''}
    </div>
  </div>`;
}

function doCheckOrBatch() {
  if (S.selHosts.length > 1) return doBatchCheck();
  return doCheck();
}

function resetCheckButton() {
  const btn2 = document.getElementById('btnCheck');
  if (!btn2) return;
  btn2.disabled = !can('order.write') || !S.selHosts.length;
  btn2.innerHTML = `${ico('play')}${checkBtnLabel()}`;
}

function showCheckProgress(title) {
  const box = document.getElementById('checkProgress');
  if (!box) return;
  box.style.display = '';
  box.innerHTML = `<div class="card pad check-prog">
    <div class="row-between" style="gap:10px;flex-wrap:wrap">
      <div>
        <h3 class="card-title" id="cpTitle">${ico('shield')}${esc(title || '体检进行中…')}</h3>
        <div class="small muted" id="cpMsg" style="margin-top:4px">准备体检…</div>
      </div>
      <div class="cp-pct" id="cpPct">0%</div>
    </div>
    <div class="prog lg" id="cpProg"><i style="width:0%"></i></div>
  </div>`;
}

function updateCheckProgress(p, title) {
  const box = document.getElementById('checkProgress');
  if (!box) return;
  if (box.style.display === 'none' || !document.getElementById('cpProg')) showCheckProgress(title);
  const pct = Math.max(0, Math.min(100, Number(p && p.percent) || 0));
  const bar = document.querySelector('#cpProg > i');
  if (bar) bar.style.width = pct + '%';
  const pe = document.getElementById('cpPct');
  if (pe) pe.textContent = Math.round(pct) + '%';
  const me = document.getElementById('cpMsg');
  if (me) {
    let msg = (p && p.message) || '体检进行中…';
    if (p && p.elapsed != null) msg += ' · 已用 ' + p.elapsed + 's';
    me.textContent = msg;
  }
  const ti = document.getElementById('cpTitle');
  if (ti && p && !p.running && p.error) ti.innerHTML = `${ico('alert')}${esc(title || '体检失败')}`;
}

function hideCheckProgress() {
  const box = document.getElementById('checkProgress');
  if (!box) return;
  box.style.display = 'none';
  box.innerHTML = '';
}

async function doCheck() {
  if (!S.hostId) return;
  const aid = S.hostId;
  const bp = currentBpValue();
  const _asset = (S.assets || []).find((x) => x.id === aid) || { id: aid, hostname: aid, management_ip: '', environment: '' };
  if (!_asset.environment) { showEnvMissing([_asset], false); return; }
  if (_asset.status === 'offline') {
    const _pr = await probeHostForCheck(aid, {});
    showConnFail([{ asset: _asset, pr: _pr }], false);
    return;
  }
  if (_asset.status !== 'online') {
    toast('正在检查主机连通性…');
    const _pr = await probeHostForCheck(aid, { useCache: true });
    if (!_pr.ok) { showConnFail([{ asset: _asset, pr: _pr }], false); return; }
  }
  const btn = document.getElementById('btnCheck');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}体检中…`; }
  showCheckProgress('体检进行中…');
  let stopped = false;
  const poll = async () => {
    if (stopped) return;
    try {
      const p = await api('GET', `/api/v1/assets/${encodeURIComponent(aid)}/check/progress`);
      if (!stopped) updateCheckProgress(p);
    } catch (_) { /* 进度轮询失败不影响体检请求本身 */ }
  };
  const timer = setInterval(poll, 500);
  poll();
  try {
    const run = await api('POST', `/api/v1/assets/${aid}/check`, bp ? { blueprint_id: bp } : {});
    S.state = { asset: (S.state && S.state.asset) || null, run };
    S.task = run.task || null;
    S.checkTab = 'all';
    const changes = (run.plan && run.plan.stats && run.plan.stats.changes) || 0;
    toast(changes ? `体检完成：发现 ${changes} 项待修复` : '体检完成：未发现待修复项');
    renderCheckBody(false);
  } catch (e) { showErr(e); }
  stopped = true;
  clearInterval(timer);
  hideCheckProgress();
  resetCheckButton();
}

async function doBatchCheck() {
  const ids = S.selHosts.slice();
  if (!ids.length) return;
  const _envBad = envMissingRows(ids);
  if (_envBad.length) { showEnvMissing(_envBad, true); return; }
  const _assetOf = (id) => (S.assets || []).find((x) => x.id === id) || { id, hostname: id, management_ip: '' };
  // 不可达为主机列表已校验的结论：直接复用，不重复探测；仅未检测（未知）主机才在体检时触发连通性检查
  const _offlineIds = ids.filter((id) => _assetOf(id).status === 'offline');
  const _needProbe = ids.filter((id) => {
    const s = _assetOf(id).status;
    return s !== 'online' && s !== 'offline';
  });
  if (_needProbe.length) {
    toast(`正在检查 ${_needProbe.length} 台主机连通性…`);
  }
  const probes = await Promise.all(_needProbe.map(async (id) => ({
    asset: _assetOf(id),
    pr: await probeHostForCheck(id, { useCache: true }),
  })));
  const knownBad = await Promise.all(_offlineIds.map(async (id) => ({
    asset: _assetOf(id),
    pr: await probeHostForCheck(id, {}),
  })));
  const bad = knownBad.concat(probes.filter((x) => !x.pr.ok));
  if (bad.length) {
    showConnFail(bad.map((x) => ({ asset: x.asset, pr: x.pr })), true);
    try { await loadAssets(); paintCheckPicks(); } catch (_) { /* ignore */ }
    return;
  }
  const bp = currentBpValue();
  const btn = document.getElementById('btnCheck');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}批量体检中（${ids.length} 台）…`; }
  showCheckProgress(`批量体检中（共 ${ids.length} 台）…`);
  let stopped = false;
  const poll = async () => {
    if (stopped) return;
    try {
      const q = encodeURIComponent(ids.join(','));
      const res = await api('GET', `/api/v1/checks/progress?ids=${q}`);
      const items = (res && res.items) || [];
      let completed = 0;
      let active = null;
      ids.forEach((id) => {
        const it = items.find((x) => x.asset_id === id);
        if (!it) return;
        if (it.running) active = it;
        else completed += 1;
      });
      const total = ids.length;
      const pct = Math.min(99, Math.round((completed + (active ? (Number(active.percent) || 0) / 100 : 0)) * 100 / total));
      const host = active ? ((S.assets.find((a) => a.id === active.asset_id) || {}).hostname || '') : '';
      const msg = active
        ? `第 ${completed + 1}/${total} 台 ${host} · ${active.message || '体检中…'}`
        : `已完成 ${completed}/${total} 台…`;
      updateCheckProgress({ percent: pct, message: msg, elapsed: active ? active.elapsed : null },
        `批量体检中（共 ${total} 台）…`);
    } catch (_) { /* ignore */ }
  };
  const timer = setInterval(poll, 500);
  poll();
  try {
    const body = { asset_ids: ids };
    if (bp) body.blueprint_id = bp;
    const res = await api('POST', '/api/v1/checks', body);
    S.batch = res;
    S.batchSel = ids.slice();
    S.fromBatch = false;
    const sm = res.summary || {};
    toast(`批量体检完成：成功 ${sm.ok ?? 0} 台，失败 ${sm.failed ?? 0} 台`, !!(sm.failed));
    if (S.page === 'check') {
      paintCheckPicks();
      paintBatchBack();
      renderBatchBody();
    }
  } catch (e) { showErr(e); }
  stopped = true;
  clearInterval(timer);
  hideCheckProgress();
  resetCheckButton();
}

async function doFix(codes) {
  const run = S.state && S.state.run;
  if (!run) return;
  try {
    const r = await api('POST', `/api/v1/assets/${S.hostId}/fix`, { run_id: run.id, codes });
    S.task = r.task;
    toast(codes ? `已下发修复：${codes.length} 项` : '已下发一键修复');
    renderCheckBody(true);
    if (S.task && S.task.status === 'running') startPoll(S.task.id);
    else { await loadState(); }
  } catch (e) { showErr(e); }
}

async function doVerify(silent) {
  const run = S.state && S.state.run;
  if (!run) return;
  const aid = S.hostId;
  const btn = document.getElementById('btnVerify');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}复验中…`; }
  showCheckProgress('复验进行中…');
  let stopped = false;
  const poll = async () => {
    if (stopped) return;
    try {
      const p = await api('GET', `/api/v1/assets/${encodeURIComponent(aid)}/verify/progress`);
      if (!stopped) updateCheckProgress(p, '复验进行中…');
    } catch (_) { /* 进度轮询失败不影响复验请求本身 */ }
  };
  const timer = setInterval(poll, 500);
  poll();
  try {
    const v = await api('POST', `/api/v1/assets/${aid}/verify`, { run_id: run.id });
    if (!silent) toast('复验完成：' + (v.conclusion_label || ''));
    await loadState();
  } catch (e) { showErr(e); }
  stopped = true;
  clearInterval(timer);
  hideCheckProgress();
  if (btn) { btn.disabled = false; btn.innerHTML = `${ico('refresh')}复验`; }
}

function startPoll(taskId) {
  stopPoll();
  S.poll = setInterval(async () => {
    try {
      const t = await api('GET', `/api/v1/tasks/${taskId}`);
      S.task = t;
      renderCheckBody(true);
      if (t.status !== 'running') {
        stopPoll();
        const ts = TASK_STATUS[t.status];
        toast('修复任务结束：' + (ts ? ts.label : t.status), t.status === 'failed');
        await loadState();
        // 只有执行成功（或部分成功）才自动复验；执行失败时主机可能已回滚或连不上，
        // 自动复验会把“失败”覆盖成看似成功的“已复验”，误导操作人。
        if (t.status === 'success' || t.status === 'partial') {
          try { await doVerify(true); } catch (_) { /* ignore */ }
        }
      }
    } catch (e) { stopPoll(); showErr(e); }
  }, 700);
}

async function doStop(taskId) {
  try {
    await api('POST', `/api/v1/tasks/${taskId}/stop`, {});
    toast('已请求急停');
  } catch (e) { showErr(e); }
}

/* ---------------- 安全报告 ---------------- */

async function renderReport() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('安全报告', '基于最近一次运行的复验读数生成并可导出'));
  try { await loadAssets(); } catch (e) { showErr(e); return; }
  if (!S.hostId) { try { S.hostId = localStorage.getItem('chsm_host'); } catch (_) { S.hostId = null; } }
  if (!S.assets.some((a) => a.id === S.hostId)) S.hostId = S.assets.length ? S.assets[0].id : null;
  const cur = S.assets.find((a) => a.id === S.hostId);
  const hostOpts = S.assets.map((a) =>
    `<option value="${esc(a.id)}" ${a.id === S.hostId ? 'selected' : ''}>${esc(a.hostname)} · ${esc(a.management_ip)}</option>`).join('');

  const html = `
    ${pageHead('安全报告', '基于最近一次运行的复验读数生成，可预览并导出 HTML / Markdown', `
      <button class="btn" title="刷新" onclick="renderReport()">${ico('refresh')}</button>`)}
    ${S.assets.length ? `
    <div class="card pad">
      <div class="check-bar">
        <div class="field"><label>选择主机</label><select id="selRepHost">${hostOpts}</select></div>
        <button class="btn primary lg" id="btnGenRep" onclick="genReport()">${ico('fileText')}生成报告</button>
        <span id="repLinks" class="row right"></span>
      </div>
      ${cur ? `<div class="run-meta"><span>${ico('server')}${esc(cur.os_label || '')}</span><span>${ico('layers')}${esc(cur.environment_label || '')}</span>
        <span>${ico('shield')}合规率 ${cur.compliance && cur.compliance.rate != null ? cur.compliance.rate + '%' : '未体检'}</span></div>` : ''}
    </div>
    <div id="repBody" class="mt16"></div>` : `
    <div class="card pad"><div class="empty" style="padding:56px 20px">
      <div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">先添加主机并完成体检修复，再回来生成报告。</div>
      <button class="btn primary" onclick="go('hosts')">${ico('plus')}去添加主机</button></div></div>`}`;
  app.innerHTML = shell(html);

  const sel = document.getElementById('selRepHost');
  if (sel) sel.onchange = () => {
    S.hostId = sel.value;
    try { localStorage.setItem('chsm_host', S.hostId); } catch (_) { /* ignore */ }
    S.report = null;
    renderReport();
  };
  paintReport();
}

async function genReport() {
  if (!S.hostId) return;
  const btn = document.getElementById('btnGenRep');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}生成中…`; }
  try {
    const data = await api('GET', `/api/v1/assets/${S.hostId}/report?format=json`);
    S.report = Object.assign({ _hostId: S.hostId }, data);
    paintReport();
    toast('报告已生成');
  } catch (e) { showErr(e); }
  const b2 = document.getElementById('btnGenRep');
  if (b2) { b2.disabled = false; b2.innerHTML = `${ico('fileText')}生成报告`; }
}

function paintReport() {
  const body = document.getElementById('repBody');
  const links = document.getElementById('repLinks');
  if (!body) return;
  const r = S.report && S.report._hostId === S.hostId ? S.report : null;
  if (!links) { /* noop */ }
  if (links) links.innerHTML = r ? `
    <a class="btn ghost" target="_blank" href="/api/v1/assets/${esc(S.hostId)}/report?format=html">${ico('eye')}新窗口打开</a>
    <a class="btn" download href="/api/v1/assets/${esc(S.hostId)}/report?format=html">${ico('download')}下载 HTML</a>
    <a class="btn" download href="/api/v1/assets/${esc(S.hostId)}/report?format=md">${ico('download')}下载 Markdown</a>` : '';
  if (!r) {
    body.innerHTML = `<div class="card pad"><div class="empty" style="padding:48px 20px">
      <div class="empty-ico">${ico('fileText')}</div>
      <div class="empty-title">还没有生成报告</div>
      <div class="empty-text">点击「生成报告」基于该主机最近一次运行的复验读数生成报告，可在线预览并导出。</div>
      <button class="btn primary" onclick="genReport()">${ico('fileText')}生成报告</button>
    </div></div>`;
    return;
  }
  const host = S.assets.find((a) => a.id === S.hostId);
  const sha = r.sha256 || '';
  body.innerHTML = `
    <div class="card pad">
      <div class="card-head">
        <div><h3 class="card-title">${ico('fileText')}报告信息</h3>
          <p class="card-desc">报告自带指纹，可用于复核内容未被改动</p></div>
      </div>
      <div class="kv-grid">
        <div class="kv-card"><div class="k">报告编号</div><div class="v mono">${esc(r.report_no || '—')}</div></div>
        <div class="kv-card"><div class="k">生成时间</div><div class="v">${esc(fmtTime(r.generated_at, true))}</div></div>
        <div class="kv-card"><div class="k">报告指纹（SHA-256）</div><div class="v mono" title="${esc(sha)}">${esc(sha.slice(0, 16))}…${esc(sha.slice(-8))}</div></div>
      </div>
    </div>
    <div class="report-frame mt16">
      <div class="frame-bar">
        <div class="frame-dots"><i></i><i></i><i></i></div>
        <div class="frame-url">/api/v1/assets/${esc(S.hostId)}/report?format=html</div>
        <span class="small muted nowrap">${esc(host ? host.hostname : '')} · 报告预览</span>
      </div>
      <iframe title="安全体检修复报告" src="/api/v1/assets/${esc(S.hostId)}/report?format=html"></iframe>
    </div>`;
}

/* ---------------- 设置 ---------------- */

async function renderSettings() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('系统设置', '账号安全、平台信息与操作日志'));
  let ver = S.ver, logs = null, sc = null, users = null;
  try { ver = await api('GET', '/api/v1/health/version'); S.ver = ver; } catch (_) { /* ignore */ }
  try { logs = await api('GET', '/api/v1/system/audit?limit=50'); } catch (_) { /* ignore */ }
  const isAdmin = S.user.role === 'admin';
  if (isAdmin) {
    try { sc = await api('GET', '/api/v1/system/self-check'); } catch (_) { /* ignore */ }
    try { users = await api('GET', '/api/v1/users'); } catch (_) { /* ignore */ }
    await loadCloudCfg();
  }
  const p = (ver && ver.platform) || {};
  const pack = (ver && ver.rules_pack) || {};
  const ex = (ver && ver.executor) || {};
  const u = S.user;
  const roleCls = u.role === 'admin' ? 'admin' : '';

  const profileCard = `
  <div class="card pad">
    <div class="card-head"><div><h3 class="card-title">${ico('user')}个人资料</h3></div></div>
    <div class="profile-head">
      <div class="avatar lg">${esc(initials(u.display || u.username))}</div>
      <div class="grow">
        <div style="font-size:15px;font-weight:650">${esc(u.display || u.username)}</div>
        <div class="small muted">@${esc(u.username)} · 最近登录 ${esc(fmtTime(u.last_login_at))}</div>
      </div>
      <span class="role-badge ${roleCls}">${esc(u.role_label || u.role)}</span>
    </div>
    <div class="divider"></div>
    <div class="card-title" style="font-size:13px;margin-bottom:10px">${ico('lock')}修改口令</div>
    <div class="form-grid">
      <div class="field"><label>原口令</label><input id="pw_old" type="password" autocomplete="current-password"></div>
      <div class="field"><label>新口令（至少 8 位）</label><input id="pw_new" type="password" autocomplete="new-password"></div>
    </div>
    <button class="btn primary" onclick="changePw()">${ico('check')}修改口令</button>
  </div>`;

  const platformCard = `
  <div class="card pad">
    <div class="card-head"><div><h3 class="card-title">${ico('server')}平台信息</h3></div></div>
    <div class="kv-grid" style="grid-template-columns:repeat(2,minmax(0,1fr))">
      <div class="kv-card"><div class="k">平台版本</div><div class="v">${esc(p.version || '—')} <span class="tag" style="margin-left:4px">${esc(p.commit || p.build || 'dev')}</span></div></div>
      <div class="kv-card"><div class="k">数据库 schema</div><div class="v mono">v${esc(ver ? ver.schema_version : '—')}</div></div>
      <div class="kv-card"><div class="k">执行通道</div><div class="v">${ex.simulated ? badge('warn', '仿真（不连真实主机）') : badge('ok', 'SSH 真实执行（' + (ex.mode || '') + '）')}</div></div>
      <div class="kv-card"><div class="k">规则包</div><div class="v">${esc(pack.active || '—')} <span class="small muted">· ${pack.rule_count ?? '—'} 条规则</span>
        ${(ver && ver.standards && ver.standards.length) ? `<div class="small muted" style="margin-top:4px;font-weight:500">对齐标准：${esc(ver.standards.map((s) => s.name).join(' / '))}</div>` : ''}</div></div>
    </div>
    ${isAdmin ? `
      <div class="divider"></div>
      <div class="row">
        <button class="btn" onclick="reloadRules()">${ico('refresh')}重新加载规则包</button>
        <button class="btn" onclick="runSelfCheck()">${ico('shield')}运行系统自检</button>
      </div>
      <div id="selfCheckBox" class="mt12">${sc ? selfCheckHtml(sc) : ''}</div>` : ''}
  </div>`;

  const usersCard = users ? `
    <div class="card pad mt16">
      <div class="card-head"><div><h3 class="card-title">${ico('user')}平台用户</h3>
        <p class="card-desc">共 ${users.length} 个账号 · 管理员（拥有全部功能权限）</p></div></div>
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>用户名</th><th>显示名</th><th>角色</th><th>最近登录</th></tr></thead>
        <tbody>${users.map((x) => {
          const rc = x.role === 'admin' ? 'admin' : '';
          return `<tr>
            <td class="mono">${esc(x.username)}</td>
            <td>${esc(x.display)}</td>
            <td><span class="role-badge ${rc}">${esc(x.role_label || x.role)}</span></td>
            <td class="small muted">${esc(fmtTime(x.last_login_at))}</td></tr>`;
        }).join('')}</tbody></table></div>
    </div>` : '';

  const entries = (logs && logs.entries) ? logs.entries.slice().sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || ''))) : [];
  const logCard = `
  <div class="card pad mt16">
    <div class="card-head"><div><h3 class="card-title">${ico('clock')}操作日志</h3>
      <p class="card-desc">最近 50 条；只追加写入，数据库层面禁止改删</p></div></div>
    ${entries.length ? `<div class="tbl-wrap"><table class="tbl">
      <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>结果</th></tr></thead>
      <tbody>${entries.map((x) => {
        const a = actionInfo(x.action);
        return `<tr>
          <td class="nowrap small" style="color:var(--muted);font-variant-numeric:tabular-nums">${esc(fmtTime(x.ts, true))}</td>
          <td class="nowrap">${esc(x.actor)}</td>
          <td class="nowrap">${esc(a[0])} <span class="small mono muted act-raw">${esc(x.action)}</span></td>
          <td class="mono small muted">${esc(x.target || '—')}</td>
          <td class="nowrap">${x.result === 'failure' ? badge('err', '失败') : (x.result ? badge('ok', esc(x.result)) : '<span class="muted small">—</span>')}</td>
        </tr>`;
      }).join('')}</tbody></table></div>` : '<div class="empty"><div class="empty-ico">' + ico('clock') + '</div><div class="empty-title">暂无操作记录</div></div>'}
  </div>`;

  const cloudCard = isAdmin ? `<div class="mt16">${cloudSettingsCard(S.cloudCfg)}</div>` : '';
  app.innerHTML = shell(`
    ${pageHead('系统设置', '账号安全、平台信息与操作日志', `
      <button class="btn" title="刷新" onclick="renderSettings()">${ico('refresh')}刷新</button>`)}
    <div class="grid grid-2">${profileCard}${platformCard}</div>
    ${cloudCard}
    ${usersCard}
    ${logCard}`);
}

function selfCheckHtml(sc) {
  const checks = sc.checks || [];
  const items = checks.map((c) => {
    const cls = c.ok === true ? 'ok' : (c.ok === false ? 'err' : 'warn');
    const icn = c.ok === true ? 'check' : (c.ok === false ? 'x' : 'alert');
    const txt = c.ok === true ? '通过' : (c.ok === false ? '失败' : '提示');
    return `<div class="chk ${cls}">
      <div class="chk-ic">${ico(icn)}</div>
      <div><div class="chk-l">${esc(c.label)} <span class="muted small" style="font-weight:500">· ${txt}</span></div>
        <div class="chk-d">${esc(c.detail || '')}</div>
        ${c.hint && c.ok !== true ? `<div class="chk-h">建议：${esc(c.hint)}</div>` : ''}</div>
    </div>`;
  }).join('');
  return `<div class="row-between">
      <div class="small muted">系统自检：<b style="color:var(--ok-ink)">${sc.errors ?? 0}</b> 个错误 / <b style="color:var(--warn-ink)">${sc.warnings ?? 0}</b> 个提示</div>
    </div>
    <div class="chk-grid mt8">${items}</div>`;
}

async function changePw() {
  const o = (document.getElementById('pw_old') || {}).value || '';
  const n = (document.getElementById('pw_new') || {}).value || '';
  if (!o || !n) { toast('请输入原口令与新口令', true); return; }
  try {
    await api('POST', '/api/v1/auth/password', { old_password: o, new_password: n });
    toast('口令已修改，请重新登录');
    S.user = null;
    render();
  } catch (e) { showErr(e); }
}

async function reloadRules() {
  try {
    const st = await api('POST', '/api/v1/system/reload-rules', {});
    toast('规则包已重新加载：' + (st.active || ''));
    await renderSettings();
  } catch (e) { showErr(e); }
}

async function runSelfCheck() {
  try {
    const sc = await api('GET', '/api/v1/system/self-check');
    const box = document.getElementById('selfCheckBox');
    if (box) box.innerHTML = selfCheckHtml(sc);
    toast(sc.ok ? '自检通过，未发现错误' : `自检发现 ${sc.errors} 个错误`, !sc.ok);
  } catch (e) { showErr(e); }
}

/* ---------------- 漏洞扫描 ---------------- */

function sevTag(sev, label) {
  const s = sev || 'info';
  return `<span class="sev ${esc(s)}">${esc(label || sevLabel(s) || s)}</span>`;
}

function vulnTabsHtml() {
  const t = S.vulnTab || 'sys';
  return `<div class="vuln-tabs" role="tablist">
    <button type="button" role="tab" class="vuln-tab ${t === 'sys' ? 'on' : ''}" aria-selected="${t === 'sys'}" onclick="switchVulnTab('sys')">${ico('shield')}<span><b>系统漏洞</b><small>主机已装软件包 · 离线版本比对</small></span></button>
    <button type="button" role="tab" class="vuln-tab ${t === 'app' ? 'on' : ''}" aria-selected="${t === 'app'}" onclick="switchVulnTab('app')">${ico('bug')}<span><b>应用漏洞</b><small>公网暴露面 · 端口与服务主动探测</small></span></button>
  </div>`;
}

function switchVulnTab(tab) {
  S.vulnTab = tab === 'app' ? 'app' : 'sys';
  S.vuln = null;
  S.appResult = null;
  renderVuln();
}

async function renderVuln() {
  if ((S.vulnTab || 'sys') === 'app') return renderVulnApp();
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('漏洞扫描', '基于离线漏洞特征库，对主机已装软件包版本与对外监听端口做只读扫描'));
  try {
    await loadAssets();
    S.vulnDb = await api('GET', '/api/v1/vuln/db');
  } catch (e) {
    showErr(e);
    app.innerHTML = shell(pageHead('漏洞扫描', '') + `<div class="card pad"><div class="banner err">${ico('alert')}<div>加载失败：${esc(e.message)}${e.hint ? '（' + esc(e.hint) + '）' : ''}</div></div></div>`);
    return;
  }
  try { S.vulnHistory = await api('GET', '/api/v1/vuln/scans?limit=20'); } catch (_) { S.vulnHistory = S.vulnHistory || []; }
  const valid = new Set(S.assets.map((a) => a.id));
  if (!S.vulnInit) {
    S.vulnSel = S.assets.map((a) => a.id);
    S.vulnInit = true;
  }
  S.vulnSel = S.vulnSel.filter((id) => valid.has(id));

  const db = S.vulnDb || {};
  const syn = db.synced || null;
  const sync = db.sync || {};
  const syncedDistros = syn ? Object.entries(syn.distros || {}) : [];
  const seriesCount = syncedDistros.reduce((n, item) => n + ((item[1] || []).length), 0);
  const libVersion = syn ? (syn.db_version || '—') : (db.builtin_version || db.version || '—');
  const libUpdated = String((syn ? syn.built_at : db.updated_at) || '').replace('T', ' ').slice(0, 16) || '—';
  const libLine = syn
    ? (db.notes || '按各发行版官方安全通告的修复版本比对，规避回移植补丁误报。')
    : `尚未同步发行版漏洞库：当前仅 ${esc(db.cve_count ?? 0)} 条 CVE 特征 + ${esc(db.port_count ?? 0)} 条端口规则，覆盖有限。`;
  const distroTags = syncedDistros.map(([k, rels]) =>
    `<span class="tag" title="${esc((rels || []).join(', '))}">${esc(k)} · ${esc((rels || []).length)} 版</span>`).join('');
  const builtinTags = (db.cves || []).map((c) => `<span class="tag" title="${esc(c.title || '')}">${esc(c.id || '')}</span>`).join('');
  const canSync = can('system.admin');
  const syncBtnLabel = sync.running ? '同步中…' : (syn ? '更新漏洞库' : '同步漏洞库');
  const libStats = syn ? `
      <div class="vuln-stat"><span class="vuln-stat-k">库版本</span><span class="vuln-stat-v">${esc(libVersion)}</span></div>
      <div class="vuln-stat good"><span class="vuln-stat-k">库类型</span><span class="vuln-stat-v">发行版同步库</span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">通告记录</span><span class="vuln-stat-v">${esc(Number(syn.records || 0).toLocaleString('en-US'))}<small>条</small></span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">覆盖范围</span><span class="vuln-stat-v"><span class="nw">${syncedDistros.length}<small>个发行版</small></span> / <span class="nw">${seriesCount}<small>个系列</small></span></span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">更新时间</span><span class="vuln-stat-v">${esc(libUpdated)}</span></div>` : `
      <div class="vuln-stat"><span class="vuln-stat-k">规则版本</span><span class="vuln-stat-v">${esc(libVersion)}</span></div>
      <div class="vuln-stat warn"><span class="vuln-stat-k">库类型</span><span class="vuln-stat-v">内置基础规则库</span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">CVE 特征</span><span class="vuln-stat-v">${esc(db.cve_count ?? 0)}<small>条</small></span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">端口规则</span><span class="vuln-stat-v">${esc(db.port_count ?? 0)}<small>条</small></span></div>
      <div class="vuln-stat warn"><span class="vuln-stat-k">状态</span><span class="vuln-stat-v">未同步发行版漏洞库</span></div>`;
  const libFoot = sync.running ? (sync.progress || '正在同步…') : (sync.message || '');
  const html = `
    ${pageHead('漏洞扫描', '只读扫描：系统漏洞比对已装软件包版本，应用漏洞探测对外暴露服务；不修改主机', `
      <button class="btn" title="刷新" onclick="reloadVuln()">${ico('refresh')}刷新</button>`)}
    ${vulnTabsHtml()}
    <div class="card pad vuln-lib mt12" id="vulnLibCard">
      <div class="vuln-lib-main">
        <div class="vuln-lib-info">
          <div class="vuln-lib-ico">${ico('shield')}</div>
          <div class="vuln-lib-text">
            <div class="vuln-lib-name">系统漏洞库 <span class="tag ${syn ? 'green' : 'amber'}">${syn ? '发行版同步库' : '内置基础规则库'}</span></div>
            <div class="vuln-lib-line">${esc(libLine)}</div>
          </div>
        </div>
        ${canSync ? `<div class="vuln-lib-actions"><button class="btn sm" id="btnVulnSync" onclick="doVulnSync()" ${sync.running ? 'disabled' : ''}>${ico('refresh')}${syncBtnLabel}</button></div>` : ''}
      </div>
      <div class="vuln-lib-stats">${libStats}</div>
      <div class="vuln-lib-foot small muted" id="vulnSyncState"${libFoot ? '' : ' hidden'}>${esc(libFoot)}</div>
      ${syn
        ? `<details class="vuln-more"><summary>覆盖的发行版与版本系列（${syncedDistros.length} 个发行版 / ${seriesCount} 个系列）</summary><div class="tag-wrap">${distroTags}</div></details>`
        : `<details class="vuln-more"><summary>内置基础规则库包含（${esc(db.cve_count ?? 0)} 条 CVE 特征 · ${esc(db.port_count ?? 0)} 条端口规则）</summary><div class="tag-wrap">${builtinTags}</div><div class="vuln-more-text">未同步发行版漏洞库时，仅用以上少量常见组件的上游版本区间做 CVE 比对（受回移植补丁影响，命中项属于疑似），高危端口规则始终生效。${canSync ? '点击右上角「同步漏洞库」可从 OSV / Ubuntu OVAL 生成发行版修复版本库。' : '请联系管理员同步发行版漏洞库。'}</div></details>`}
    </div>
    ${S.assets.length ? `
    <div class="card pad mt16">
      <div class="row-between" style="margin-bottom:10px;gap:10px;flex-wrap:wrap">
        <div><h3 class="card-title">${ico('server')}选择扫描主机 <span class="tag" id="vulnSelCount"></span></h3>
          <p class="card-desc">只读采集：已安装软件包版本、内核版本、监听端口；不会改动主机</p></div>
        <div class="row">
          <button class="btn sm ghost" onclick="vulnPickAll()">全选</button>
          <button class="btn sm ghost" onclick="vulnPickNone()">清空</button>
          <button class="btn ok" id="btnVulnScan" onclick="doVulnScan()">${ico('bug')}开始扫描</button>
        </div>
      </div>
      <div class="pick-grid" id="vulnPickGrid"></div>
    </div>` : `
    <div class="card pad mt16"><div class="empty" style="padding:40px 20px">
      <div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">先到「主机管理」新增主机后再做漏洞扫描。</div>
      <button class="btn primary" onclick="go('hosts')">${ico('plus')}去添加主机</button></div></div>`}
    <div id="vulnResult" class="mt16"></div>
    <div class="card pad mt16">
      <h3 class="card-title">${ico('clock')}扫描历史</h3>
      <div id="vulnHistory" class="mt12"></div>
    </div>`;
  app.innerHTML = shell(html);
  paintVulnPicks();
  paintVulnResult();
  paintVulnHistory();
  if (sync.running) startVulnSyncPoll();
}

function reloadVuln() {
  S.vulnDb = null;
  S.vulnHistory = [];
  S.appMeta = null;
  S.appHistory = [];
  stopAppSyncPoll();
  renderVuln();
}

function stopVulnSyncPoll() {
  if (S.vulnSyncPoll) { clearInterval(S.vulnSyncPoll); S.vulnSyncPoll = null; }
}

async function doVulnSync() {
  const btn = document.getElementById('btnVulnSync');
  const hint = document.getElementById('vulnSyncState');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}同步中…`; }
  if (hint) { hint.hidden = false; hint.textContent = '同步已启动：正在下载并解析各发行版安全通告（首次约需几分钟）…'; }
  try {
    await api('POST', '/api/v1/vuln/sync', {});
    startVulnSyncPoll();
  } catch (e) {
    showErr(e);
    const synced = !!(S.vulnDb && S.vulnDb.mode === 'synced');
    if (btn) { btn.disabled = false; btn.innerHTML = `${ico('refresh')}${synced ? '更新漏洞库' : '同步漏洞库'}`; }
    if (hint) { hint.textContent = ''; hint.hidden = true; }
  }
}

function startVulnSyncPoll() {
  stopVulnSyncPoll();
  S.vulnSyncPoll = setInterval(async () => {
    if (S.page !== 'vuln') { stopVulnSyncPoll(); return; }
    let d;
    try { d = await api('GET', '/api/v1/vuln/db'); } catch (_) { return; }
    S.vulnDb = d;
    const st = d.sync || {};
    const hint = document.getElementById('vulnSyncState');
    if (st.running) {
      if (hint) { hint.hidden = false; hint.textContent = st.progress || '正在同步…'; }
      return;
    }
    stopVulnSyncPoll();
    toast(st.message || (st.ok ? '漏洞库同步完成' : '漏洞库同步失败'), st.ok === false);
    if (S.page === 'vuln') renderVuln();
  }, 1500);
}

function toggleVulnPick(id) {
  const idx = S.vulnSel.indexOf(id);
  if (idx >= 0) S.vulnSel.splice(idx, 1);
  else {
    if (S.vulnSel.length >= 50) { toast('一次最多扫描 50 台主机', true); return; }
    S.vulnSel.push(id);
  }
  paintVulnPicks();
}

function vulnPickAll() {
  S.vulnSel = S.assets.slice(0, 50).map((a) => a.id);
  if (S.assets.length > 50) toast('一次最多扫描 50 台，已选中前 50 台', true);
  paintVulnPicks();
}

function vulnPickNone() {
  S.vulnSel = [];
  paintVulnPicks();
}

function paintVulnPicks() {
  const grid = document.getElementById('vulnPickGrid');
  if (grid) grid.innerHTML = hostPickHtml(S.vulnSel, 'toggleVulnPick');
  const cnt = document.getElementById('vulnSelCount');
  if (cnt) cnt.textContent = `已选 ${S.vulnSel.length} / ${S.assets.length}`;
  const btn = document.getElementById('btnVulnScan');
  if (btn) {
    btn.disabled = S.vulnBusy || !S.vulnSel.length || !can('order.write');
    btn.innerHTML = S.vulnBusy ? `${ico('refresh')}扫描中…` : `${ico('bug')}开始扫描${S.vulnSel.length > 1 ? '（' + S.vulnSel.length + ' 台）' : ''}`;
  }
}

async function doVulnScan() {
  if (S.vulnBusy) return;
  if (!S.vulnSel.length) { toast('请先选择要扫描的主机', true); return; }
  S.vulnBusy = true;
  paintVulnPicks();
  try {
    const res = await api('POST', '/api/v1/vuln/scan', { asset_ids: S.vulnSel.slice() });
    S.vuln = res;
    const sm = res.summary || {};
    toast(`扫描完成：${sm.hosts ?? 0} 台主机，发现 ${sm.findings ?? 0} 项疑似风险（${sm.hosts_with_findings ?? 0} 台命中）`, !!(sm.findings));
    try { S.vulnHistory = await api('GET', '/api/v1/vuln/scans?limit=20'); } catch (_) { /* ignore */ }
    if (S.page === 'vuln') { paintVulnResult(); paintVulnHistory(); }
  } catch (e) { showErr(e); }
  S.vulnBusy = false;
  if (S.page === 'vuln') paintVulnPicks();
}

async function openVulnScan(id) {
  try {
    S.vuln = await api('GET', `/api/v1/vuln/scans/${id}`);
    if (S.page === 'vuln') {
      paintVulnResult();
      paintVulnHistory();
      const box = document.getElementById('vulnResult');
      if (box) box.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  } catch (e) { showErr(e); }
}

function paintVulnHistory() {
  const el = document.getElementById('vulnHistory');
  if (!el) return;
  const items = S.vulnHistory || [];
  if (!items.length) {
    el.innerHTML = `<div class="empty" style="padding:26px 12px"><div class="empty-text">还没有扫描记录，选择主机后点击「开始扫描」。</div></div>`;
    return;
  }
  const curId = S.vuln && S.vuln.id;
  el.innerHTML = items.map((it) => {
    const sm = it.summary || {};
    const sev = sm.by_severity || {};
    const active = it.id === curId;
    return `<div class="run-host" style="${active ? 'border-color:var(--brand);background:var(--brand-soft);' : ''}cursor:pointer" onclick="openVulnScan('${esc(it.id)}')">
      <div class="run-host-head">
        <span class="mono" style="font-weight:600">${esc(it.id)}</span>
        ${badge((sm.findings || 0) > 0 ? 'warn' : 'ok', (sm.findings || 0) > 0 ? `发现 ${sm.findings} 项` : '未发现风险')}
        <span class="small muted">${esc(fmtTime(it.created_at, true))} · ${esc(it.created_by || '')} · 特征库 ${esc(it.db_version || '—')}</span>
        <span class="grow"></span>
        <span class="small muted">${sm.hosts ?? 0} 台${sm.hosts_failed ? ' · 失败 ' + sm.hosts_failed : ''}${active ? ' · 当前查看' : ''}</span>
      </div>
      <div class="small muted" style="margin-top:5px">严重 ${sev.critical || 0} · 高危 ${sev.high || 0} · 中危 ${sev.medium || 0} · 低危 ${sev.low || 0}</div>
    </div>`;
  }).join('');
}

const VULN_SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
function vulnSevRank(s) { return VULN_SEV_RANK[s] || 0; }

function vulnVerCmp(a, b) {
  const pa = String(a || '').split(/(\d+|[A-Za-z]+)/).filter(Boolean);
  const pb = String(b || '').split(/(\d+|[A-Za-z]+)/).filter(Boolean);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const xa = pa[i], xb = pb[i];
    if (xa === undefined) return -1;
    if (xb === undefined) return 1;
    const da = /^\d+$/.test(xa), db = /^\d+$/.test(xb);
    if (da && db) { const d = Number(xa) - Number(xb); if (d) return d; }
    else if (xa !== xb) return xa < xb ? -1 : 1;
  }
  return 0;
}

function vulnPkgCommand(pkg, pkgSys) {
  const p = String(pkg || '').replace(/[^A-Za-z0-9_.+-]/g, '');
  if (!p) return '';
  if (pkgSys === 'rpm') return `sudo dnf upgrade -y ${p}`;
  if (pkgSys === 'apk') return `sudo apk upgrade ${p}`;
  return `sudo apt-get install --only-upgrade -y ${p}`;
}

function vulnGroupFindings(findings) {
  const map = new Map();
  for (const f of (findings || [])) {
    const exp = f.kind === 'exposure';
    const key = exp ? ('exp:' + (f.id || f.component || '')) : ('pkg:' + (f.package || f.component || '未知组件'));
    let g = map.get(key);
    if (!g) {
      g = { exposure: exp, pkg: f.package || '', component: f.component || '', versions: [], fixed: [], items: [], counts: {}, top: 'low' };
      map.set(key, g);
    }
    g.items.push(f);
    const sev = f.severity || 'medium';
    g.counts[sev] = (g.counts[sev] || 0) + 1;
    if (vulnSevRank(sev) > vulnSevRank(g.top)) g.top = sev;
    if (f.version && !g.versions.includes(f.version)) g.versions.push(f.version);
    if (f.fixed && !g.fixed.includes(f.fixed)) g.fixed.push(f.fixed);
  }
  const out = Array.from(map.values());
  out.sort((a, b) => (vulnSevRank(b.top) - vulnSevRank(a.top)) || (b.items.length - a.items.length));
  out.forEach((g, i) => { g.idx = i; });
  return out;
}

function vulnSevBits(counts) {
  return ['critical', 'high', 'medium', 'low'].filter((k) => counts && counts[k]).map((k) => `${sevLabel(k) || k} ${counts[k]}`).join(' · ');
}

function vulnCveRow(f) {
  const sev = f.severity || 'medium';
  const title = String(f.title || '').trim();
  return `<div class="cve-row">
    <div class="cve-row-top">${sevTag(sev, f.severity_label)}<span class="mono small">${esc(f.id || '')}</span>${f.ref ? `<a class="small" href="${esc(f.ref)}" target="_blank" rel="noopener noreferrer">查看通告</a>` : ''}</div>
    <div class="small muted" style="margin-top:3px">${esc(f.evidence || '')}${f.confidence ? ` · 置信度：${esc(f.confidence)}` : ''}</div>
    ${title ? `<div class="cve-title" title="${esc(title)}">${esc(title)}</div>` : ''}
    ${f.advice ? `<div class="small muted" style="margin-top:3px">处置：${esc(f.advice)}</div>` : ''}
  </div>`;
}

function vulnGroupHtml(g, hostIdx, pkgSys) {
  const gid = `vpkg-${hostIdx}-${g.idx}`;
  const recFixed = g.fixed.slice().sort(vulnVerCmp).pop() || '';
  const sevBits = vulnSevBits(g.counts);
  const f0 = g.items[0] || {};
  const name = g.exposure ? (f0.title || f0.id || '高危端口暴露') : (g.pkg || g.component || '未知组件');
  const cmd = g.exposure ? '' : vulnPkgCommand(g.pkg, pkgSys);
  const action = g.exposure
    ? '关闭对外暴露或改为仅监听内网/本机，并通过防火墙限制访问来源'
    : `升级 ${name} 至 ${recFixed || '官方修复版本'} 或更高版本（使用发行版包管理器更新并重启相关服务）`;
  const meta = g.exposure
    ? `监听位置：${esc(g.component || '—')}`
    : `已安装 <span class="mono">${esc(g.versions.join(' / ') || '—')}</span>${recFixed ? ` → 建议升级至 <b class="mono">${esc(recFixed)}</b>` : ''}`;
  return `<div class="vuln-pkg" data-sev="${esc(g.top)}">
    <button type="button" class="vuln-pkg-head" aria-expanded="false" onclick="toggleVulnPkg('${gid}', this)">
      ${sevTag(g.top, sevLabel(g.top))}
      <span class="vuln-pkg-name">${esc(name)}</span>
      ${g.exposure ? '' : `<span class="tag">${g.items.length} 个漏洞</span>`}
      <span class="grow"></span>
      ${g.exposure ? '' : `<span class="small muted">建议升级至 <b class="mono" style="color:var(--ink)">${esc(recFixed || '—')}</b></span>`}
      <span class="vuln-pkg-toggle">${ico('chevronRight')}</span>
    </button>
    <div class="vuln-pkg-sub small muted">${meta}${sevBits ? ' · ' + esc(sevBits) : ''}${cmd ? ` · 参考命令 <span class="mono">${esc(cmd)}</span>` : ''}</div>
    <div class="vuln-pkg-body" id="${gid}" hidden>
      <div class="small muted" style="margin-bottom:6px">处置建议：${esc(action)}</div>
      ${g.items.map(vulnCveRow).join('')}
    </div>
  </div>`;
}

function toggleVulnPkg(gid, btn) {
  const el = document.getElementById(gid);
  if (!el) return;
  const open = el.hidden;
  el.hidden = !open;
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  const box = btn && btn.closest ? btn.closest('.vuln-pkg') : null;
  if (box) box.classList.toggle('open', open);
}

function toggleAllVulnPkgs(rootId, open) {
  const root = document.getElementById(rootId);
  if (!root) return;
  root.querySelectorAll('.vuln-pkg-body').forEach((el) => { el.hidden = !open; });
  root.querySelectorAll('.vuln-pkg-head').forEach((b) => b.setAttribute('aria-expanded', open ? 'true' : 'false'));
  root.querySelectorAll('.vuln-pkg').forEach((el) => el.classList.toggle('open', open));
}

/* @pure:vuln-zero:start */
// 0 命中时头部标签与正文分支保持同一口径（系统漏洞页）：
// - 仓库安全通告（dnf updateinfo）路径：正文「未发现适用的仓库安全通告」→ 无命中；
// - 同步库模式且发行版已收录：正文「未发现命中项」→ 无命中；
// - 未同步（内置基础规则库）或「已同步库未收录」：并未做 CVE 版本比对 → 未比对（warn 样式）。
function vulnZeroHeadTag(v, h) {
  const scope = String((h && h.scope) || '');
  const synced = !!(v && v.db && v.db.mode === 'synced');
  if (scope.indexOf('仓库安全通告') >= 0) return { text: '无命中', cls: 'info' };
  if (synced && scope.indexOf('已同步库未收录') < 0) return { text: '无命中', cls: 'info' };
  return { text: '未比对', cls: 'medium' };
}

// 应用漏洞页 0 命中状态：NVD 应用漏洞库已同步 → 无命中（ok）；未同步 → 未比对（warn，版本漏洞仅覆盖内置规则）。
function appZeroState(meta, h) {
  const libOk = !!(((meta || {}).library || {}).available);
  return libOk
    ? { tag: '无命中', tagCls: 'info', tone: 'ok' }
    : { tag: '未比对', tagCls: 'medium', tone: 'warn' };
}
/* @pure:vuln-zero:end */

function paintVulnResult() {
  const el = document.getElementById('vulnResult');
  if (!el) return;
  const v = S.vuln;
  if (!v) {
    el.innerHTML = `<div class="card pad"><div class="empty" style="padding:38px 20px">
      <div class="empty-ico">${ico('bug')}</div><div class="empty-title">还没有扫描结果</div>
      <div class="empty-text">选择主机后点击「开始扫描」，只读采集软件包版本与监听端口，对照离线特征库给出疑似风险项；也可点击下方历史记录回看。</div>
    </div></div>`;
    return;
  }
  const sm = v.summary || {};
  const by = sm.by_severity || {};
  const hosts = v.hosts || [];
  const hostCards = hosts.map((h, hIdx) => {
    if (!h.ok) {
      return `<div class="card vuln-host failed mt12">
        <div class="vuln-host-head">
          <div class="row" style="gap:8px;flex-wrap:wrap"><b class="host-name">${esc(h.hostname || h.asset_id)}</b>
            ${badge('err', '扫描失败')}<span class="small muted mono">${esc(h.management_ip || '')}</span></div>
        </div>
        <div class="banner err mt12">${ico('alert')}<div>${esc(h.error || '采集失败')}</div></div>
      </div>`;
    }
    const counts = h.counts || {};
    const facts = h.facts || {};
    const findings = h.findings || [];
    const zeroTag = findings.length ? '' : (() => { const z = vulnZeroHeadTag(v, h); return `<span class="sev ${z.cls}">${z.text}</span>`; })();
    let bodyHtml;
    if (!findings.length) {
      const scope = h.scope || '';
      const nativeAdv = scope.indexOf('仓库安全通告') >= 0;
      const unsupported = scope.indexOf('已同步库未收录') >= 0;
      const syncedMode = !!(v.db && v.db.mode === 'synced');
      const pkgN = esc(facts.package_count ?? 0);
      const portN = esc(facts.listening_total ?? 0);
      const scopeTxt = scope ? `比对基线：${esc(scope)}` : '';
      let lead, hint = '', tone = 'ok';
      if (nativeAdv) {
        lead = `未发现适用的仓库安全通告（已比对 ${pkgN} 个软件包，${portN} 个监听端口）`;
      } else if (unsupported) {
        tone = 'warn';
        lead = `当前发行版未收录于同步库：已采集 ${pkgN} 个软件包，仅检查了 ${portN} 个监听端口`;
        hint = '未做 CVE 版本比对，可参考发行版公告人工核查';
      } else if (syncedMode) {
        lead = `未发现命中项：已比对 ${pkgN} 个软件包与 ${portN} 个监听端口，已装版本均不低于同步库修复版本`;
      } else {
        tone = 'warn';
        lead = `未命中内置基础规则：已比对 ${pkgN} 个软件包（少量基础 CVE 特征）与 ${portN} 个监听端口`;
        hint = '内置规则覆盖有限，建议同步发行版漏洞库后重新扫描';
      }
      bodyHtml = `<div class="banner ${tone} mt12">${ico(tone === 'ok' ? 'checkCircle' : 'alert')}<div><b>${lead}</b>${hint ? '；' + hint : ''}${scopeTxt ? '。' + scopeTxt : ''}。</div></div>`;
    } else {
      const groups = vulnGroupFindings(findings);
      const sevBits = vulnSevBits(counts);
      const topPkgs = groups.filter((g) => !g.exposure && g.top !== 'low').slice(0, 4).map((g) => `${g.pkg}（${sevLabel(g.top)} ${g.items.length}）`);
      bodyHtml = `<div class="vuln-host-summary">
        ${ico('info')}<div class="vuln-host-summary-text">本机共 <b>${findings.length}</b> 项疑似漏洞，按软件包归并为 <b>${groups.length}</b> 组：${esc(sevBits)}。${topPkgs.length ? `优先处理：<b>${esc(topPkgs.join('、'))}</b>。` : ''}每组已给出建议升级版本与参考命令，点开可查看具体 CVE。</div>
      </div>
      <div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap">
        <button class="btn sm ghost" onclick="toggleAllVulnPkgs('vres-${hIdx}', true)">全部展开</button>
        <button class="btn sm ghost" onclick="toggleAllVulnPkgs('vres-${hIdx}', false)">全部收起</button>
      </div>
      <div class="vuln-pkg-list" id="vres-${hIdx}">${groups.map((g) => vulnGroupHtml(g, hIdx, facts.pkg_system || '')).join('')}</div>`;
    }
    return `<div class="card vuln-host mt12">
      <div class="vuln-host-head">
        <div class="row" style="gap:8px;flex-wrap:wrap">
          <b class="host-name">${esc(h.hostname || h.asset_id)}</b>
          ${badge(envBadgeCls(h.environment), h.environment_label || h.environment || '')}
          <span class="small muted mono">${esc(h.management_ip || '')}${h.os_label ? ' · ' + esc(h.os_label) : ''}</span>
        </div>
        <div class="row" style="gap:5px;flex-wrap:wrap">
          ${counts.critical ? `<span class="sev critical">严重 ${counts.critical}</span>` : ''}
          ${counts.high ? `<span class="sev high">高危 ${counts.high}</span>` : ''}
          ${counts.medium ? `<span class="sev medium">中危 ${counts.medium}</span>` : ''}
          ${counts.low ? `<span class="sev low">低危 ${counts.low}</span>` : ''}
          ${zeroTag}
        </div>
      </div>
      <div class="small muted" style="margin-top:6px">内核 ${esc(facts.kernel || '—')} · 软件包 ${esc(facts.package_count ?? 0)} 个 · 监听端口 ${esc(facts.listening_total ?? 0)} 个（对外 ${(facts.listening_exposed || []).length} 个）${h.scope ? ' · 比对基线：' + esc(h.scope) : ''}</div>
      ${bodyHtml}
    </div>`;
  }).join('');
  el.innerHTML = `
    <div class="card pad">
      <div class="row-between" style="gap:10px;flex-wrap:wrap">
        <div>
          <h3 class="card-title">${ico('bug')}扫描结果 <span class="tag blue">${esc(v.id || '')}</span>${v.simulated ? '<span class="tag amber">仿真读数</span>' : ''}</h3>
          <p class="card-desc">扫描于 ${esc(fmtTime(v.created_at, true))} · 操作人 ${esc(v.created_by || '—')} · 通道 ${esc(v.executor || '—')}${v.simulated ? '（仿真）' : ''} · 特征库 ${esc(v.db_version || (v.db && v.db.version) || '—')}</p>
        </div>
        <div class="chip-grid" style="margin-top:0">
          <div class="stat-chip"><b>${sm.hosts ?? 0}</b>主机</div>
          <div class="stat-chip ${sm.hosts_failed ? 'err' : ''}"><b>${sm.hosts_failed ?? 0}</b>失败</div>
          <div class="stat-chip warn"><b>${sm.hosts_with_findings ?? 0}</b>命中主机</div>
          <div class="stat-chip err"><b>${sm.findings ?? 0}</b>风险项</div>
        </div>
      </div>
      <div class="chip-grid" style="margin-top:10px">
        <div class="stat-chip err"><b>${by.critical || 0}</b>严重</div>
        <div class="stat-chip err"><b>${by.high || 0}</b>高危</div>
        <div class="stat-chip warn"><b>${by.medium || 0}</b>中危</div>
        <div class="stat-chip"><b>${by.low || 0}</b>低危</div>
      </div>
    </div>
    ${hostCards || '<div class="card pad mt12"><div class="empty"><div class="empty-text">本次扫描没有主机结果</div></div></div>'}
    <div class="small muted vuln-result-foot">${ico('info')}<div class="vuln-result-foot-body"><span>${v.db && v.db.mode === 'synced'
      ? '命中项依据各发行版官方安全通告的修复版本比对；未收录发行版仅查端口或改读目标机仓库安全通告，CentOS Stream 套用 RHEL 数据可能有偏差；命中项属于疑似，需人工复核。'
      : '当前使用内置基础规则库（上游版本区间比对，受回移植补丁影响）；建议同步发行版漏洞库；命中项属于疑似，需人工复核。'}</span>
      <details class="vuln-more"><summary>覆盖边界与复核说明</summary><div class="vuln-more-text">${v.db && v.db.mode === 'synced'
        ? '同步库覆盖 Ubuntu 20.04 / 22.04 / 24.04 / 26.04、Debian、Alpine、RHEL/CentOS、Rocky Linux、AlmaLinux、openEuler、openSUSE 的官方修复版本；未收录的发行版（如 Ubuntu 16.04/18.04、CTyunOS、麒麟）降级为“已同步库未收录，仅检查端口”，RPM 系未收录发行版改读目标机仓库安全通告（dnf updateinfo）。CentOS Stream 当前套用 RHEL 数据，包版本与模块流可能存在差异，误报/漏报风险已在比对基线中标注；模块流、ESM 等定制通道请结合人工复核。扫描只读，不修改主机。'
        : '内置基础规则库仅含少量常见组件的上游版本区间，发行版回移植补丁通常不体现为版本号变化，命中与未命中都不能替代发行版安全公告；同步发行版漏洞库后改为按各发行版官方通告的修复版本比对。扫描只读，不修改主机。'}</div></details></div></div>`;
}

/* ---------------- 应用漏洞（公网暴露面主动探测） ---------------- */

function appKindLabel(kind) {
  if (kind === 'appcve') return '版本漏洞';
  if (kind === 'exposure') return '暴露/未授权';
  if (kind === 'config') return '配置弱项';
  return '风险';
}

function appGroupByPort(findings) {
  const map = new Map();
  for (const f of (findings || [])) {
    const key = `${f.port}/${f.proto || 'tcp'}`;
    let g = map.get(key);
    if (!g) { g = { port: f.port, proto: f.proto || 'tcp', items: [], counts: {}, top: 'low', service: f.service_label, product: f.product_label || f.product, version: f.version || '' }; map.set(key, g); }
    g.items.push(f);
    const sev = f.severity || 'medium';
    g.counts[sev] = (g.counts[sev] || 0) + 1;
    if (vulnSevRank(sev) > vulnSevRank(g.top)) g.top = sev;
  }
  const out = Array.from(map.values());
  out.sort((a, b) => (vulnSevRank(b.top) - vulnSevRank(a.top)) || (b.items.length - a.items.length));
  out.forEach((g, i) => { g.idx = i; });
  return out;
}

function appFindingRow(f) {
  const title = String(f.title || '').trim();
  const meta = [];
  if (f.evidence) meta.push(esc(f.evidence));
  if (f.confidence) meta.push('置信度：' + esc(f.confidence));
  return `<div class="cve-row">
    <div class="cve-row-top">${sevTag(f.severity, f.severity_label)}<span class="mono small">${esc(f.id || '')}</span><span class="tag">${esc(appKindLabel(f.kind))}</span>${f.ref ? `<a class="small" href="${esc(f.ref)}" target="_blank" rel="noopener noreferrer">查看通告</a>` : ''}</div>
    ${title ? `<div class="cve-title" title="${esc(title)}">${esc(title)}</div>` : ''}
    ${meta.length ? `<div class="small muted" style="margin-top:3px">${meta.join(' · ')}</div>` : ''}
    ${f.fixed ? `<div class="small muted" style="margin-top:3px">处置：${esc(f.fixed)}</div>` : ''}
    ${f.note ? `<div class="small muted" style="margin-top:3px">说明：${esc(f.note)}</div>` : ''}
  </div>`;
}

function appPortTable(openPorts, findings) {
  if (!openPorts || !openPorts.length) return '';
  const rows = openPorts.map((p) => {
    const label = (p.product_label || p.product || '') + (p.version ? ' ' + p.version : '');
    const tls = p.tls || null;
    let tlsTxt = '—';
    if (tls) {
      const bits = [tls.version || 'TLS'];
      const cert = tls.cert || {};
      if (cert.expired) bits.push('证书已过期');
      else if (typeof cert.days_left === 'number') bits.push(`证书剩余 ${cert.days_left} 天`);
      const lg = tls.legacy || {};
      if (lg.tls1_0 || lg.tls1_1) bits.push('旧协议可用');
      tlsTxt = esc(bits.join(' · '));
    }
    const http = p.http || null;
    const httpTxt = http ? esc(`HTTP ${http.status || ''}${http.title ? ' · ' + http.title : ''}`) : '—';
    const pf = (findings || []).filter((f) => f.port === p.port);
    const counts = {};
    for (const f of pf) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const risk = pf.length
      ? ['critical', 'high', 'medium', 'low'].filter((k) => counts[k]).map((k) => `<span class="sev ${esc(k)}">${esc(sevLabel(k))} ${counts[k]}</span>`).join(' ')
      : '<span class="small muted">—</span>';
    return `<tr>
      <td class="mono nowrap"><b>${esc(p.port)}</b>/${esc(p.proto || 'tcp')}</td>
      <td class="nowrap">${esc(p.service_label || p.service || '—')}</td>
      <td>${label ? `<span class="mono">${esc(label.trim())}</span>` : '<span class="small muted">未识别版本</span>'}${p.banner ? `<div class="small muted mono" style="word-break:break-all">${esc(String(p.banner).slice(0, 120))}</div>` : ''}</td>
      <td class="small">${tlsTxt}</td>
      <td class="small">${httpTxt}</td>
      <td style="white-space:nowrap">${risk}</td>
    </tr>`;
  }).join('');
  return `<div class="tbl-wrap" style="margin-top:10px"><table class="tbl app-port-tbl">
    <thead><tr><th>端口</th><th>服务</th><th>产品与版本 / 指纹</th><th>TLS / 证书</th><th>HTTP 信息</th><th>风险</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`;
}

function appHostCard(h, hIdx) {
  const zs = appZeroState(S.appMeta, h);
  const baseHead = `<div class="vuln-host-head">
      <div class="row" style="gap:8px;flex-wrap:wrap">
        <b class="host-name">${esc(h.hostname || h.asset_id)}</b>
        ${h.environment ? badge(envBadgeCls(h.environment), h.environment_label || h.environment) : ''}
        <span class="small muted mono">${esc(h.target_ip || '')}${h.target_source ? ' · ' + esc(h.target_source) : ''}${h.os_label ? ' · ' + esc(h.os_label) : ''}</span>
      </div>
      <div class="row" style="gap:5px;flex-wrap:wrap">
        ${!h.reachable
          ? '<span class="sev medium">无响应</span>'
          : ['critical', 'high', 'medium', 'low'].filter((k) => (h.counts || {})[k]).map((k) => `<span class="sev ${k}">${sevLabel(k)} ${h.counts[k]}</span>`).join('') + ((h.findings || []).length ? '' : `<span class="sev ${zs.tagCls}">${zs.tag}</span>`)}
      </div>
    </div>`;
  if (!h.ok) {
    return `<div class="card vuln-host failed mt12">${baseHead}
      <div class="banner err mt12">${ico('alert')}<div>${esc(h.error || '探测失败')}</div></div>
    </div>`;
  }
  const openPorts = h.open_ports || [];
  const findings = h.findings || [];
  const probe = h.probe || {};
  const states = probe.states || {};
  const fallbackNote = h.fallback_from
    ? `<div class="banner info mt12">${ico('info')}<div>业务私网 IP <b>${esc(h.fallback_from)}</b> 无响应，已自动改用管理 IP <b>${esc(h.target_ip)}</b> 完成探测。</div></div>`
    : '';
  const openCount = openPorts.length;
  const svcCount = new Set(openPorts.map((p) => p.service || p.port)).size;
  const metaLine = `目标 ${esc(h.target_ip || '—')}（${esc(h.target_source || '—')}） · 扫描 ${esc(probe.ports_scanned ?? 0)} 个端口 · 开放 ${openCount} 个 · 用时 ${esc(probe.duration_ms ?? 0)} ms`;
  let body = '';
  if (!h.reachable) {
    const tried = h.fallback_tried_ip
      ? `业务私网 IP 无响应，已自动尝试管理 IP <b>${esc(h.fallback_tried_ip)}</b> 仍无响应。`
      : '';
    body = `<div class="banner warn mt12">${ico('alert')}<div>目标无响应：${tried}扫描了 <b>${esc(probe.ports_scanned ?? 0)}</b> 个端口，开放 0 个，超时 ${esc(states.filtered ?? 0)} 个。可能是目标不可达、被安全组/防火墙过滤，或目标地址不在当前网络可达范围内；可切换「管理 IP」再探测，或核对资产登记的业务 IP。</div></div>`;
  } else if (!findings.length) {
    const libOk = zs.tone === 'ok';
    const ruleN = esc((S.appMeta || {}).rule_count ?? 0);
    const scanned = esc(probe.ports_scanned ?? 0);
    let msg;
    if (libOk) {
      msg = `${openCount ? `开放 <b>${openCount}</b> 个端口（扫描 ${scanned} 个），识别 <b>${svcCount}</b> 个服务，未匹配到已知版本漏洞或高危暴露项` : `扫描 ${scanned} 个端口，未发现开放端口`}。已使用 NVD 应用漏洞库匹配；版本横幅可能被隐藏或已回移植补丁，命中项需人工复核。`;
    } else {
      msg = `${openCount ? `已扫描 <b>${scanned}</b> 个端口，开放 <b>${openCount}</b> 个、识别 <b>${svcCount}</b> 个服务，未发现高危暴露项` : `已扫描 <b>${scanned}</b> 个端口，未发现开放端口`}；NVD 应用漏洞库未同步，版本漏洞仅比对内置 <b>${ruleN}</b> 条规则，覆盖有限。版本横幅可能被隐藏或已回移植补丁，命中项需人工复核。`;
    }
    body = `<div class="banner ${zs.tone} mt12">${ico(libOk ? 'checkCircle' : 'alert')}<div>${msg}</div></div>`;
  } else {
    const groups = appGroupByPort(findings);
    const sevBits = vulnSevBits(h.counts || {});
    const top = groups.slice(0, 3).map((g) => `端口 ${g.port}（${sevLabel(g.top)} ${g.items.length}）`);
    body = `<div class="vuln-host-summary">
        ${ico('info')}<div class="vuln-host-summary-text">目标 <b>${esc(h.target_ip || '')}</b>（${esc(h.target_source || '')}）共发现 <b>${findings.length}</b> 项疑似风险，涉及 <b>${groups.length}</b> 个端口：${esc(sevBits)}。${top.length ? `优先处理：<b>${esc(top.join('、'))}</b>。` : ''}点开端口可查看具体证据、处置建议与参考通告。</div>
      </div>
      <div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap">
        <button class="btn sm ghost" onclick="toggleAllVulnPkgs('ares-${hIdx}', true)">全部展开</button>
        <button class="btn sm ghost" onclick="toggleAllVulnPkgs('ares-${hIdx}', false)">全部收起</button>
      </div>
      <div class="vuln-pkg-list" id="ares-${hIdx}">${groups.map((g) => {
        const gid = `apg-${hIdx}-${g.idx}`;
        const svcName = [g.product, g.version].filter(Boolean).join(' ') || g.service || '服务';
        const st = openPorts.find((p) => p.port === g.port) || {};
        return `<div class="vuln-pkg" data-sev="${esc(g.top)}">
          <button type="button" class="vuln-pkg-head" aria-expanded="false" onclick="toggleVulnPkg('${gid}', this)">
            ${sevTag(g.top, sevLabel(g.top))}
            <span class="vuln-pkg-name">端口 ${esc(g.port)}/${esc(g.proto)} · ${esc(g.service || g.service_label || '服务')}</span>
            <span class="tag">${esc(svcName)}</span>
            <span class="tag">${g.items.length} 项风险</span>
            <span class="grow"></span>
            <span class="vuln-pkg-toggle">${ico('chevronRight')}</span>
          </button>
          <div class="vuln-pkg-sub small muted">${esc(st.evidence || '')}${vulnSevBits(g.counts) ? ' · ' + esc(vulnSevBits(g.counts)) : ''}</div>
          <div class="vuln-pkg-body" id="${gid}" hidden>${g.items.map(appFindingRow).join('')}</div>
        </div>`;
      }).join('')}</div>`;
  }
  return `<div class="card vuln-host mt12">
    ${baseHead}
    <div class="small muted" style="margin-top:6px">${metaLine}</div>
    ${fallbackNote}${body}
    ${openCount ? `<div class="small muted" style="margin-top:10px;font-weight:600">开放端口与指纹（${openCount}）</div>${appPortTable(openPorts, findings)}` : ''}
  </div>`;
}

function paintAppPicks() {
  const grid = document.getElementById('appPickGrid');
  if (grid) grid.innerHTML = hostPickHtml(S.appSel, 'toggleAppPick');
  const cnt = document.getElementById('appSelCount');
  if (cnt) cnt.textContent = `已选 ${S.appSel.length} / ${S.assets.length}`;
  const btn = document.getElementById('btnAppScan');
  if (btn) {
    btn.disabled = S.appBusy || !S.appSel.length || !can('order.write');
    btn.innerHTML = S.appBusy ? `${ico('refresh')}探测中…` : `${ico('search')}开始探测${S.appSel.length > 1 ? '（' + S.appSel.length + ' 台）' : ''}`;
  }
}

function toggleAppPick(id) {
  const idx = S.appSel.indexOf(id);
  if (idx >= 0) S.appSel.splice(idx, 1);
  else {
    if (S.appSel.length >= 50) { toast('一次最多探测 50 台主机', true); return; }
    S.appSel.push(id);
  }
  paintAppPicks();
}

function appPickAll() {
  S.appSel = S.assets.slice(0, 50).map((a) => a.id);
  if (S.assets.length > 50) toast('一次最多探测 50 台，已选中前 50 台', true);
  paintAppPicks();
}

function appPickNone() {
  S.appSel = [];
  paintAppPicks();
}

function setAppTarget(mode) {
  S.appTarget = mode === 'management' ? 'management' : 'business';
  paintAppPicks();
}

async function doAppScan() {
  if (S.appBusy) return;
  if (!S.appSel.length) { toast('请先选择要探测的主机', true); return; }
  S.appBusy = true;
  paintAppPicks();
  try {
    const res = await api('POST', '/api/v1/appscan/scan', { asset_ids: S.appSel.slice(), target_mode: S.appTarget || 'business' });
    S.appResult = res;
    const sm = res.summary || {};
    const sev = sm.by_severity || {};
    const sevTxt = ['critical', 'high', 'medium', 'low'].filter((k) => sev[k]).map((k) => `${sevLabel(k)} ${sev[k]}`).join(' / ');
    toast(`探测完成：${sm.hosts ?? 0} 台，开放 ${sm.ports_open ?? 0} 个端口，发现 ${sm.findings ?? 0} 项风险${sevTxt ? '（' + sevTxt + '）' : ''}`, false);
    try { S.appHistory = await api('GET', '/api/v1/appscan/scans?limit=20'); } catch (_) { /* ignore */ }
    if (S.page === 'vuln' && S.vulnTab === 'app') { paintAppResult(); paintAppHistory(); }
  } catch (e) { showErr(e); }
  S.appBusy = false;
  if (S.page === 'vuln' && S.vulnTab === 'app') paintAppPicks();
}

async function openAppScan(id) {
  try {
    S.appResult = await api('GET', `/api/v1/appscan/scans/${id}`);
    if (S.page === 'vuln' && S.vulnTab === 'app') {
      paintAppResult();
      paintAppHistory();
      const box = document.getElementById('appResult');
      if (box) box.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  } catch (e) { showErr(e); }
}

function paintAppHistory() {
  const el = document.getElementById('appHistory');
  if (!el) return;
  const items = S.appHistory || [];
  if (!items.length) {
    el.innerHTML = `<div class="empty" style="padding:26px 12px"><div class="empty-text">还没有应用漏洞探测记录，选择主机后点击「开始探测」。</div></div>`;
    return;
  }
  const curId = S.appResult && S.appResult.id;
  el.innerHTML = items.map((it) => {
    const sm = it.summary || {};
    const sev = sm.by_severity || {};
    const active = it.id === curId;
    const noResp = !!sm.hosts_no_response && !(sm.findings || 0) && !(sm.ports_open || 0);
    return `<div class="run-host" style="${active ? 'border-color:var(--brand);background:var(--brand-soft);' : ''}cursor:pointer" onclick="openAppScan('${esc(it.id)}')">
      <div class="run-host-head">
        <span class="mono" style="font-weight:600">${esc(it.id)}</span>
        ${(sm.findings || 0) > 0 ? badge('warn', `发现 ${sm.findings} 项`) : (noResp ? badge('warn', '目标无响应') : badge('ok', '未发现风险'))}
        <span class="small muted">${esc(fmtTime(it.created_at, true))} · ${esc(it.created_by || '')} · 规则 ${esc(it.rule_version || '—')}${it.target_mode_label ? ' · ' + esc(it.target_mode_label) : ''}</span>
        <span class="grow"></span>
        <span class="small muted">${sm.hosts ?? 0} 台 · 开放 ${sm.ports_open ?? 0} 端口${sm.hosts_failed ? ' · 失败 ' + sm.hosts_failed : ''}${sm.hosts_no_response ? ' · 无响应 ' + sm.hosts_no_response : ''}${active ? ' · 当前查看' : ''}</span>
      </div>
      <div class="small muted" style="margin-top:5px">严重 ${sev.critical || 0} · 高危 ${sev.high || 0} · 中危 ${sev.medium || 0} · 低危 ${sev.low || 0}</div>
    </div>`;
  }).join('');
}

function paintAppResult() {
  const el = document.getElementById('appResult');
  if (!el) return;
  const v = S.appResult;
  if (!v) {
    el.innerHTML = `<div class="card pad"><div class="empty" style="padding:38px 20px">
      <div class="empty-ico">${ico('bug')}</div><div class="empty-title">还没有探测结果</div>
      <div class="empty-text">选择主机后点击「开始探测」：从网络侧探测目标地址的开放端口、服务指纹、TLS/HTTP 配置与已知版本漏洞；只读探测，不登录、不修改主机。也可点击下方历史记录回看。</div>
    </div></div>`;
    return;
  }
  const sm = v.summary || {};
  const by = sm.by_severity || {};
  const hosts = v.hosts || [];
  const cards = hosts.map((h, i) => appHostCard(h, i)).join('');
  el.innerHTML = `
    <div class="card pad">
      <div class="row-between" style="gap:10px;flex-wrap:wrap">
        <div>
          <h3 class="card-title">${ico('bug')}探测结果 <span class="tag blue">${esc(v.id || '')}</span><span class="tag">${esc(v.profile && v.profile.name || '标准探测')}</span></h3>
          <p class="card-desc">探测于 ${esc(fmtTime(v.created_at, true))} · 操作人 ${esc(v.created_by || '—')} · 目标地址 ${esc(v.target_mode_label || '业务私网 IP')} · 引擎 ${esc(v.engine || '—')} · 规则 ${esc(v.rule_version || '—')} · 漏洞库 ${v.library && v.library.available ? esc(v.library.record_count || 0) + ' 条 CVE（' + esc(String(v.library.generated_at || '').slice(0, 10)) + '）' : '未同步'} · 端口 ${esc(v.profile && v.profile.ports || 0)} 个</p>
        </div>
        <div class="chip-grid" style="margin-top:0">
          <div class="stat-chip"><b>${sm.hosts ?? 0}</b>主机</div>
          <div class="stat-chip"><b>${sm.ports_open ?? 0}</b>开放端口</div>
          <div class="stat-chip ${sm.hosts_failed ? 'err' : ''}"><b>${sm.hosts_failed ?? 0}</b>失败</div>
          <div class="stat-chip ${sm.hosts_no_response ? 'warn' : ''}"><b>${sm.hosts_no_response ?? 0}</b>无响应</div>
          <div class="stat-chip err"><b>${sm.findings ?? 0}</b>风险项</div>
        </div>
      </div>
      <div class="chip-grid" style="margin-top:10px">
        <div class="stat-chip err"><b>${by.critical || 0}</b>严重</div>
        <div class="stat-chip err"><b>${by.high || 0}</b>高危</div>
        <div class="stat-chip warn"><b>${by.medium || 0}</b>中危</div>
        <div class="stat-chip"><b>${by.low || 0}</b>低危</div>
      </div>
    </div>
    ${cards || '<div class="card pad mt12"><div class="empty"><div class="empty-text">本次探测没有主机结果</div></div></div>'}
    <div class="small muted vuln-result-foot">${ico('info')}<div class="vuln-result-foot-body"><span>只读探测，不登录、不爆破、不利用、不修改主机；版本来自服务横幅/响应头，命中项属于疑似，需人工复核。</span>
      <details class="vuln-more"><summary>探测方式与覆盖边界</summary><div class="vuln-more-text">版本指纹可能被隐藏、伪造或回移植补丁；NVD 应用漏洞库按上游 CPE 版本区间匹配，未考虑发行版回移植补丁（Ubuntu/RHEL 等可能已修复），请结合系统漏洞扫描与发行版公告复核；仅做只读探测（TCP connect、只读 HTTP GET、Redis INFO / Memcached version），不执行登录后验证与漏洞利用验证。</div></details></div></div>`;
}

async function renderVulnApp() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('漏洞扫描', '从网络侧主动探测对外暴露的端口、服务指纹与应用漏洞（只读）'));
  try {
    await loadAssets();
    S.appMeta = await api('GET', '/api/v1/appscan/meta');
  } catch (e) {
    showErr(e);
    app.innerHTML = shell(pageHead('漏洞扫描', '') + vulnTabsHtml() + `<div class="card pad mt12"><div class="banner err">${ico('alert')}<div>加载失败：${esc(e.message)}${e.hint ? '（' + esc(e.hint) + '）' : ''}</div></div></div>`);
    return;
  }
  try { S.appHistory = await api('GET', '/api/v1/appscan/scans?limit=20'); } catch (_) { S.appHistory = S.appHistory || []; }
  const valid = new Set(S.assets.map((a) => a.id));
  if (!S.appInit) { S.appSel = S.assets.map((a) => a.id); S.appInit = true; }
  S.appSel = S.appSel.filter((id) => valid.has(id));
  const meta = S.appMeta || {};
  const mk = meta.engine || {};
  const mode = S.appTarget || 'business';
  const lib = meta.library || {};
  const lsync = lib.sync || {};
  const canSync = can('system.admin');
  const libProducts = meta.library_products || [];
  const detectableCount = meta.library_detectable_count ?? (meta.library_detectable_products || []).length;
  const libUpdatedAt = String(lib.updated_at || '').replace('T', ' ').slice(0, 16);
  const libLine = lib.available
    ? `NVD 应用漏洞库已同步：${esc(Number(lib.record_count || 0).toLocaleString('en-US'))} 条 CVE，覆盖 ${esc(lib.product_count || 0)} 个产品；按 CPE 上游版本区间匹配。${libUpdatedAt ? ` · 更新于 ${esc(libUpdatedAt)}` : ''}`
    : (lib.error ? `NVD 应用漏洞库读取失败：${esc(lib.error)}` : `尚未同步 NVD 应用漏洞库：当前仅使用内置 ${esc(meta.rule_count ?? 0)} 条版本规则（覆盖有限）。`);
  const appStats = `
      <div class="vuln-stat"><span class="vuln-stat-k">规则包</span><span class="vuln-stat-v">${esc(meta.version || '—')}</span></div>
      <div class="vuln-stat ${lib.available ? 'good' : 'warn'}"><span class="vuln-stat-k">NVD 应用漏洞库</span><span class="vuln-stat-v">${lib.available ? '已同步' : '未同步'}</span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">CVE 记录</span><span class="vuln-stat-v">${lib.available ? esc(Number(lib.record_count || 0).toLocaleString('en-US')) + '<small>条</small>' : '—'}</span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">覆盖产品</span><span class="vuln-stat-v">${lib.available ? `<span class="nw">${esc(lib.product_count || 0)}<small>个已同步</small></span> · <span class="nw">${esc(detectableCount)}<small>个可识别</small></span>` : `—<small>· 映射 ${esc(meta.library_product_count ?? libProducts.length)} 个</small>`}</span></div>
      <div class="vuln-stat"><span class="vuln-stat-k">内置规则</span><span class="vuln-stat-v"><span class="nw">${esc(meta.rule_count ?? 0)}<small>条</small></span> · <span class="nw">端口 ${esc(meta.risky_port_count ?? 0)}<small>条</small></span></span></div>`;
  const syncFoot = lsync.running ? (lsync.progress || '正在同步应用漏洞库…') : (lsync.message || '');
  const html = `
    ${pageHead('漏洞扫描', '应用漏洞：只读探测对外端口、服务指纹与已知版本漏洞；不登录、不利用、不修改主机', `
      <button class="btn" title="刷新" onclick="reloadVuln()">${ico('refresh')}刷新</button>`)}
    ${vulnTabsHtml()}
    <div class="card pad vuln-lib mt12" id="appLibCard">
      <div class="vuln-lib-main">
        <div class="vuln-lib-info">
          <div class="vuln-lib-ico">${ico('bug')}</div>
          <div class="vuln-lib-text">
            <div class="vuln-lib-name">应用漏洞库 <span class="tag ${lib.available ? 'green' : 'amber'}">${lib.available ? 'NVD 漏洞库已同步' : 'NVD 漏洞库未同步'}</span></div>
            <div class="vuln-lib-line">${libLine}</div>
          </div>
        </div>
        ${canSync ? `<div class="vuln-lib-actions"><button class="btn sm" id="btnAppSync" onclick="doAppSync()" ${lsync.running ? 'disabled' : ''}>${ico('refresh')}${lsync.running ? '同步中…' : (lib.available ? '更新应用漏洞库' : '同步应用漏洞库')}</button></div>` : ''}
      </div>
      <div class="vuln-lib-stats">${appStats}</div>
      <div class="vuln-lib-foot small muted" id="appSyncState"${syncFoot ? '' : ' hidden'}>${esc(syncFoot)}</div>
      <details class="vuln-more"><summary>覆盖产品（${lib.available ? esc(lib.product_count || 0) : 0} 个已同步 / ${esc(meta.library_product_count ?? libProducts.length)} 个映射）</summary><div class="tag-wrap">${libProducts.map((p) => `<span class="tag" title="${esc((p.cpes || []).map((c) => 'cpe:2.3:a:' + c).join('；'))}">${esc(p.label || p.product)}</span>`).join('')}</div><div class="vuln-more-text">NVD 库覆盖 ${esc(meta.library_product_count ?? libProducts.length)} 个产品；探测引擎当前可自动识别其中 ${esc(meta.library_detectable_count ?? 0)} 个产品（${esc((meta.library_detectable_products || []).join('、'))}）。其余 ${esc(Math.max(0, (meta.library_product_count ?? libProducts.length) - (meta.library_detectable_count ?? 0)))} 个产品已同步 NVD 记录，但本引擎暂不会自动识别其指纹（本轮未扩展指纹），不会产生对应命中，仅随 NVD 库更新保留。</div></details>
      <details class="vuln-more"><summary>探测方式与覆盖边界</summary><div class="vuln-more-text">纯 Python 标准库探测引擎（TCP connect + 服务横幅 + TLS/HTTP 指纹），无需安装 nmap 或 python-nmap；版本来自服务横幅/响应头，可能被隐藏、伪造或回移植补丁，命中项属于「疑似」；NVD 库按上游 CPE 版本区间匹配，未考虑发行版回移植补丁（Ubuntu/RHEL 等可能已修复），请结合系统漏洞扫描与发行版公告复核；不执行登录后验证与漏洞利用验证。默认 ${esc(meta.default_ports ?? 0)} 个常用端口 · 未授权/配置检查 ${esc(meta.unauth_count ?? 0)} 类 · 探测引擎 ${esc(mk.name || 'python-stdlib-probe')}/${esc(mk.version || '1.0')}。</div></details>
    </div>
    ${S.assets.length ? `
    <div class="card pad mt16">
      <div class="row-between" style="margin-bottom:10px;gap:10px;flex-wrap:wrap">
        <div><h3 class="card-title">${ico('server')}选择探测主机 <span class="tag" id="appSelCount"></span></h3>
          <p class="card-desc">默认探测主机登记的业务（私网）IP，未登记时回退管理 IP；业务 IP 无响应时自动回退管理 IP 重试；不登录主机、不修改主机</p></div>
        <div class="row" style="flex-wrap:wrap">
          <button class="btn sm ghost" onclick="appPickAll()">全选</button>
          <button class="btn sm ghost" onclick="appPickNone()">清空</button>
          <select id="appTargetMode" title="探测目标地址" onchange="setAppTarget(this.value)" style="width:auto">
            <option value="business" ${mode === 'business' ? 'selected' : ''}>业务私网 IP（默认，无响应回退管理 IP）</option>
            <option value="management" ${mode === 'management' ? 'selected' : ''}>管理 IP</option>
          </select>
          <button class="btn ok" id="btnAppScan" onclick="doAppScan()">${ico('search')}开始探测</button>
        </div>
      </div>
      <div class="pick-grid" id="appPickGrid"></div>
    </div>` : `
    <div class="card pad mt16"><div class="empty" style="padding:40px 20px">
      <div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">先到「主机管理」新增主机后再做应用漏洞扫描。</div>
      <button class="btn primary" onclick="go('hosts')">${ico('plus')}去添加主机</button></div></div>`}
    <div id="appResult" class="mt16"></div>
    <div class="card pad mt16">
      <h3 class="card-title">${ico('clock')}探测历史</h3>
      <div id="appHistory" class="mt12"></div>
    </div>`;
  app.innerHTML = shell(html);
  paintAppPicks();
  paintAppResult();
  paintAppHistory();
  if (lsync.running) startAppSyncPoll();
}

function stopAppSyncPoll() {
  if (S.appSyncPoll) { clearInterval(S.appSyncPoll); S.appSyncPoll = null; }
}

async function doAppSync() {
  const btn = document.getElementById('btnAppSync');
  const hint = document.getElementById('appSyncState');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}同步中…`; }
  if (hint) { hint.hidden = false; hint.textContent = '同步已启动：正在从 NVD 拉取应用漏洞库（约 8~10 分钟，可离开页面稍后回来查看）…'; }
  try {
    await api('POST', '/api/v1/appscan/sync', {});
    startAppSyncPoll();
  } catch (e) {
    showErr(e);
    const hasLib = !!((S.appMeta || {}).library || {}).available;
    if (btn) { btn.disabled = false; btn.innerHTML = `${ico('refresh')}${hasLib ? '更新应用漏洞库' : '同步应用漏洞库'}`; }
    if (hint) { hint.textContent = ''; hint.hidden = true; }
  }
}

function startAppSyncPoll() {
  stopAppSyncPoll();
  S.appSyncPoll = setInterval(async () => {
    if (S.page !== 'vuln' || S.vulnTab !== 'app') { stopAppSyncPoll(); return; }
    let meta;
    try { meta = await api('GET', '/api/v1/appscan/meta'); } catch (_) { return; }
    S.appMeta = meta;
    const st = (meta.library || {}).sync || {};
    const hint = document.getElementById('appSyncState');
    if (st.running) {
      if (hint) { hint.hidden = false; hint.textContent = st.progress || '正在同步应用漏洞库…'; }
      return;
    }
    stopAppSyncPoll();
    toast(st.message || (st.ok ? '应用漏洞库同步完成' : '应用漏洞库同步失败'), st.ok === false);
    if (S.page === 'vuln' && S.vulnTab === 'app') renderVulnApp();
  }, 2000);
}

/* ---------------- 脚本部署 ---------------- */

function scriptStatusMeta(st) {
  if (st === 'pending') return { cls: 'slate', label: '等待中' };
  return TASK_STATUS[st] || { cls: 'slate', label: st || '未知' };
}

function stopScriptPoll() {
  S.scriptPollGen = (S.scriptPollGen || 0) + 1;
  if (S.scriptPoll) { clearTimeout(S.scriptPoll); S.scriptPoll = null; }
  S.scriptPollKick = null;
  S.scriptPollFails = 0;
}

// 脚本执行记录轮询：用 setTimeout 串联避免请求重叠；瞬时网络/接口错误不再终止轮询（自动重试），
// 同时刷新执行记录列表，页面刷新/切回前台后会立即拉一次最新状态，避免停在「执行中」。
function startScriptPoll(runId) {
  stopScriptPoll();
  if (S.page !== 'scripts') return;
  const gen = S.scriptPollGen;
  let target = runId || null;
  let inFlight = false;
  let fails = 0;
  const tick = async () => {
    if (gen !== S.scriptPollGen || S.page !== 'scripts') return;
    if (inFlight) { S.scriptPoll = setTimeout(tick, 300); return; }
    inFlight = true;
    let delay = 1000;
    let hasRunning = true;
    try {
      if (target) {
        const r = await api('GET', `/api/v1/script-runs/${target}`);
        if (gen !== S.scriptPollGen) return;
        if (S.scriptRun && S.scriptRun.id === target) {
          const prev = S.scriptRun.status;
          S.scriptRun = r;
          if (S.page === 'scripts') paintScriptRun();
          if (prev === 'running' && r.status !== 'running') {
            const st = scriptStatusMeta(r.status);
            toast('脚本执行结束：' + st.label, r.status === 'failed' || r.status === 'partial');
          }
        }
      }
      await loadScriptRunList();
      if (gen !== S.scriptPollGen) return;
      if (S.page === 'scripts') paintScriptRunHistory();
      fails = 0;
      const curRun = (S.scriptRun && S.scriptRun.status === 'running') ? S.scriptRun.id : null;
      const listRun = (S.scriptRuns || []).find((x) => x.status === 'running');
      target = curRun || (listRun ? listRun.id : null);
      hasRunning = !!target;
    } catch (e) {
      // 瞬时失败（网络抖动、服务重启等）不停止：每 2 秒重试，连续失败 3 次提示一次
      fails += 1;
      if (fails === 3) showErr(e);
      delay = 2000;
      hasRunning = true;
    } finally {
      inFlight = false;
    }
    if (gen !== S.scriptPollGen || S.page !== 'scripts') return;
    if (!hasRunning) { stopScriptPoll(); return; }
    S.scriptPoll = setTimeout(tick, delay);
  };
  S.scriptPollKick = () => {
    if (gen !== S.scriptPollGen) return;
    clearTimeout(S.scriptPoll);
    S.scriptPoll = setTimeout(tick, 30);
  };
  S.scriptPoll = setTimeout(tick, runId ? 900 : 30);
}

// 页面切换到前台/重新获得焦点时立即拉一次脚本执行状态（后台标签定时器会被浏览器节流）
function kickScriptPoll() {
  if (S.page === 'scripts' && S.scriptPoll && S.scriptPollKick) {
    try { S.scriptPollKick(); } catch (_) { /* ignore */ }
  }
}

async function loadScriptRunList() {
  try { S.scriptRuns = await api('GET', '/api/v1/script-runs?limit=20'); } catch (_) { /* ignore */ }
}

async function loadScriptsLib() {
  S.scripts = await api('GET', '/api/v1/scripts');
  if (!S.scripts.some((s) => s.id === S.scriptRunScriptId)) {
    S.scriptRunScriptId = S.scripts.length ? S.scripts[0].id : null;
  }
}

async function renderScripts() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('脚本部署', '执行自定义脚本部署应用（如 AnyLink、fail2ban）；脚本副作用不会自动回滚'));
  try {
    await loadAssets();
    await loadScriptsLib();
    S.scriptRuns = await api('GET', '/api/v1/script-runs?limit=20');
  } catch (e) {
    showErr(e);
    app.innerHTML = shell(pageHead('脚本部署', '') + `<div class="card pad"><div class="banner err">${ico('alert')}<div>加载失败：${esc(e.message)}</div></div></div>`);
    return;
  }
  const valid = new Set(S.assets.map((a) => a.id));
  S.scriptHostSel = (S.scriptHostSel || []).filter((id) => valid.has(id));
  const canWrite = can('order.write');
  const html = `
    ${pageHead('脚本部署', '执行自定义脚本部署应用（如 AnyLink、fail2ban）；脚本在目标主机上直接执行，副作用不会自动回滚', `
      <button class="btn" title="刷新" onclick="renderScripts()">${ico('refresh')}刷新</button>
      ${canWrite ? `<button class="btn primary" onclick="openScriptModal()">${ico('plus')}新建脚本</button>` : ''}`)}
    <div class="card pad">
      <div class="row-between" style="margin-bottom:4px">
        <div><h3 class="card-title">${ico('terminal')}脚本库 <span class="tag" id="scriptCount"></span></h3>
          <p class="card-desc">支持「内容存库」或「路径引用」：路径引用在每次执行时重新读取平台服务器上的脚本文件，改文件即生效；不接受 URL</p></div>
      </div>
      <div id="scriptList"></div>
    </div>
    <div class="card pad mt16">
      <h3 class="card-title">${ico('play')}执行脚本</h3>
      <div id="scriptRunForm" class="mt12"></div>
    </div>
    <div class="card pad mt16">
      <h3 class="card-title">${ico('clock')}执行记录</h3>
      <div id="scriptRunPanel" class="mt12"></div>
      <div id="scriptRunHistory" class="mt12"></div>
    </div>`;
  app.innerHTML = shell(html);
  paintScriptList();
  paintScriptRunForm();
  paintScriptRun();
  paintScriptRunHistory();
  const runningRow = (S.scriptRuns || []).find((r) => r.status === 'running');
  if (S.scriptRun && S.scriptRun.status === 'running') startScriptPoll(S.scriptRun.id);
  else if (runningRow) startScriptPoll(runningRow.id);
}

function paintScriptList() {
  const el = document.getElementById('scriptList');
  if (!el) return;
  const cnt = document.getElementById('scriptCount');
  if (cnt) cnt.textContent = `${S.scripts.length} 个`;
  if (!S.scripts.length) {
    el.innerHTML = `<div class="empty" style="padding:26px 12px"><div class="empty-title">还没有脚本</div>
      <div class="empty-text">点击右上角「新建脚本」，填写脚本内容或引用平台服务器上的脚本路径。</div></div>`;
    return;
  }
  const canWrite = can('order.write');
  const canRun = can('task.run');
  el.innerHTML = S.scripts.map((s) => {
    const isPath = s.source === 'path';
    const sel = s.id === S.scriptRunScriptId;
    const size = s.content ? new Blob([s.content]).size : 0;
    return `<div class="script-item">
      <div class="script-ico">${ico('terminal')}</div>
      <div style="flex:1;min-width:0">
        <div class="script-name">${esc(s.name)}
          ${s.builtin ? '<span class="tag blue">内置模板</span>' : ''}
          ${isPath ? '<span class="tag amber">路径引用</span>' : '<span class="tag">内容存库</span>'}
          ${sel ? '<span class="tag green">当前选中</span>' : ''}
        </div>
        <div class="script-desc">${esc(s.description || '（无描述）')}</div>
        <div class="script-meta small muted">
          <span class="tag mono">${esc(s.shell)}</span>
          <span class="tag">超时 ${esc(s.timeout)}s</span>
          ${isPath ? `<span class="mono" style="word-break:break-all">${esc(s.path)}</span>` : `<span>${esc(size)} 字节</span>`}
          ${s.default_args ? `<span>默认参数 <span class="mono">${esc(s.default_args)}</span></span>` : ''}
        </div>
      </div>
      <div class="script-acts">
        ${canRun ? `<button class="btn sm soft" onclick="selectScriptToRun('${esc(s.id)}')">${ico('play')}执行</button>` : ''}
        ${canWrite ? `<button class="btn sm" onclick="openScriptModal('${esc(s.id)}')">${ico('tool')}编辑</button>
          ${s.builtin ? '' : `<button class="btn sm icon danger" title="删除脚本" aria-label="删除脚本" onclick="deleteScript('${esc(s.id)}')">${ico('trash')}</button>`}` : ''}
      </div>
    </div>`;
  }).join('');
}

function selectScriptToRun(id) {
  S.scriptRunScriptId = id;
  paintScriptList();
  paintScriptRunForm();
  const box = document.getElementById('scriptRunForm');
  if (box) box.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

function onRunScriptChange(id) {
  S.scriptRunScriptId = id;
  paintScriptList();
  paintScriptRunForm();
}

function paintScriptRunForm() {
  const el = document.getElementById('scriptRunForm');
  if (!el) return;
  const canRun = can('task.run');
  const cur = S.scripts.find((s) => s.id === S.scriptRunScriptId) || S.scripts[0] || null;
  if (!cur) {
    el.innerHTML = `<div class="empty" style="padding:24px 12px"><div class="empty-text">请先新建一个脚本。</div></div>`;
    return;
  }
  S.scriptRunScriptId = cur.id;
  const scriptOpts = S.scripts.map((s) => `<option value="${esc(s.id)}" ${s.id === cur.id ? 'selected' : ''}>${esc(s.name)}（${esc(s.shell)}）</option>`).join('');
  const srcInfo = cur.source === 'path'
    ? `路径引用：执行时读取平台服务器上的 <span class="mono">${esc(cur.path)}</span>`
    : `内容存库：${new Blob([cur.content || '']).size} 字节${cur.builtin ? ' · 内置模板' : ''}`;
  el.innerHTML = `
    <div class="form-grid">
      <div class="field"><label>选择脚本</label><select id="runScriptSel" onchange="onRunScriptChange(this.value)">${scriptOpts}</select></div>
      <div class="field"><label>脚本参数（可选，空格分隔，支持引号）</label><input id="runScriptArgs" value="${esc(cur.default_args || '')}" placeholder="例如：5 1h"></div>
    </div>
    <div class="small muted" style="margin-top:2px">${srcInfo}${cur.description ? ' · ' + esc(cur.description) : ''}</div>
    <div class="banner warn" style="margin-top:10px">${ico('alert')}<div><b>脚本副作用不会自动回滚</b>：脚本以目标主机配置的执行账号（sudo -n 提权）直接运行；执行前请确认脚本内容与参数，先在测试主机验证。每台输出最多保留 16000 字符。</div></div>
    <div class="row-between" style="margin:12px 0 8px;gap:8px;flex-wrap:wrap">
      <div class="small muted">目标主机 <span id="scriptHostCount"></span></div>
      <div class="row"><button class="btn sm ghost" onclick="scriptPickAll()">全选</button><button class="btn sm ghost" onclick="scriptPickNone()">清空</button></div>
    </div>
    <div class="pick-grid" id="scriptPickGrid"></div>
    <div class="pick-bar">
      <button class="btn ok lg" id="btnRunScript" onclick="doRunScript()" ${canRun ? '' : 'disabled'}>${ico('play')}执行脚本</button>
      <span class="small muted" id="scriptPickHint"></span>
    </div>`;
  paintScriptPickGrid();
}

function paintScriptPickGrid() {
  const grid = document.getElementById('scriptPickGrid');
  if (grid) grid.innerHTML = hostPickHtml(S.scriptHostSel, 'toggleScriptHostPick');
  const cnt = document.getElementById('scriptHostCount');
  if (cnt) cnt.textContent = `已选 ${S.scriptHostSel.length} / ${S.assets.length}`;
  const hint = document.getElementById('scriptPickHint');
  if (hint) hint.textContent = S.scriptHostSel.length ? `已选 ${S.scriptHostSel.length} 台主机` : '请至少选择一台目标主机';
  const btn = document.getElementById('btnRunScript');
  if (btn) {
    btn.disabled = !can('task.run') || !S.scriptHostSel.length || !S.scriptRunScriptId;
    btn.innerHTML = `${ico('play')}执行脚本${S.scriptHostSel.length ? '（' + S.scriptHostSel.length + ' 台）' : ''}`;
  }
}

function toggleScriptHostPick(id) {
  const idx = S.scriptHostSel.indexOf(id);
  if (idx >= 0) S.scriptHostSel.splice(idx, 1);
  else {
    if (S.scriptHostSel.length >= 50) { toast('一次最多执行 50 台主机', true); return; }
    S.scriptHostSel.push(id);
  }
  paintScriptPickGrid();
}

function scriptPickAll() {
  S.scriptHostSel = S.assets.slice(0, 50).map((a) => a.id);
  if (S.assets.length > 50) toast('一次最多执行 50 台，已选中前 50 台', true);
  paintScriptPickGrid();
}

function scriptPickNone() {
  S.scriptHostSel = [];
  paintScriptPickGrid();
}

async function doRunScript() {
  const sid = S.scriptRunScriptId;
  if (!sid) { toast('请先选择脚本', true); return; }
  if (!S.scriptHostSel.length) { toast('请至少选择一台目标主机', true); return; }
  const argsEl = document.getElementById('runScriptArgs');
  const args = argsEl ? argsEl.value.trim() : '';
  const btn = document.getElementById('btnRunScript');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}下发中…`; }
  try {
    const run = await api('POST', `/api/v1/scripts/${sid}/run`, { asset_ids: S.scriptHostSel.slice(), args });
    S.scriptRun = run;
    toast(`已下发到 ${run.hosts ? run.hosts.length : S.scriptHostSel.length} 台主机，执行中…`);
    paintScriptRun();
    paintScriptRunHistory();
    startScriptPoll(run.id);
    await loadScriptRunList();
    paintScriptRunHistory();
    const panel = document.getElementById('scriptRunPanel');
    if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) { showErr(e); }
  paintScriptPickGrid();
}

async function openScriptRun(id) {
  try {
    S.scriptRun = await api('GET', `/api/v1/script-runs/${id}`);
    if (S.page === 'scripts') {
      paintScriptRun();
      paintScriptRunHistory();
      const runningRow = (S.scriptRuns || []).find((r) => r.status === 'running');
      if (S.scriptRun.status === 'running') startScriptPoll(id);
      else if (runningRow) startScriptPoll(runningRow.id);
      else stopScriptPoll();
      const panel = document.getElementById('scriptRunPanel');
      if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  } catch (e) { showErr(e); }
}

async function stopScriptRun(id) {
  try {
    const r = await api('POST', `/api/v1/script-runs/${id}/stop`, {});
    S.scriptRun = r;
    toast('已请求急停：当前主机执行结束后不再继续');
    if (S.page === 'scripts') paintScriptRun();
  } catch (e) { showErr(e); }
}

function paintScriptRun() {
  const el = document.getElementById('scriptRunPanel');
  if (!el) return;
  const r = S.scriptRun;
  if (!r) {
    el.innerHTML = '<div class="small muted">还没有本次会话的执行详情，可在下方历史记录中点击查看。</div>';
    return;
  }
  const sm = r.summary || {};
  const st = scriptStatusMeta(r.status);
  const canRun = can('task.run');
  const running = r.status === 'running';
  const hosts = r.hosts || [];
  const hostHtml = hosts.map((h) => {
    const hst = scriptStatusMeta(h.status);
    const dur = h.duration_ms != null
      ? (h.duration_ms >= 1000 ? (h.duration_ms / 1000).toFixed(2) + 's' : h.duration_ms + 'ms')
      : '';
    const out = h.output || '';
    return `<div class="run-host ${h.status === 'failed' ? 'failed' : ''}">
      <div class="run-host-head">
        <span class="host-name">${esc(h.hostname || h.asset_id)}</span>
        ${badge(hst.cls, hst.label)}
        ${h.exit_code != null ? `<span class="tag mono">退出码 ${esc(h.exit_code)}</span>` : ''}
        ${dur ? `<span class="tag">耗时 ${esc(dur)}</span>` : ''}
        <span class="grow"></span>
        ${h.finished_at ? `<span class="small muted">${esc(fmtTime(h.finished_at, true))}</span>` : (h.started_at ? `<span class="small muted">开始于 ${esc(fmtTime(h.started_at, true))}</span>` : '')}
      </div>
      ${h.error ? `<div class="small" style="color:var(--danger-ink);margin-top:6px">${esc(h.error)}</div>` : ''}
      ${out ? `<pre class="log">${esc(out)}</pre>` : (h.status === 'success' ? '<div class="small muted" style="margin-top:6px">（脚本无输出）</div>' : '')}
    </div>`;
  }).join('');
  el.innerHTML = `<div class="card pad" style="background:#fbfcfe">
    <div class="row-between" style="gap:10px;flex-wrap:wrap">
      <div>
        <h3 class="card-title">${ico('terminal')}${esc(r.script_name || '')} <span class="tag blue">${esc(r.id || '')}</span></h3>
        <p class="card-desc">发起人 ${esc(r.created_by || '—')} · ${esc(fmtTime(r.created_at, true))}${r.args ? ' · 参数 <span class="mono">' + esc(r.args) + '</span>' : ''}</p>
      </div>
      <div class="row" style="gap:6px;flex-wrap:wrap">
        ${badge(st.cls, st.label)}
        ${running && canRun ? `<button class="btn sm danger" id="btnStopScript" onclick="stopScriptRun('${esc(r.id)}')">${ico('stop')}急停</button>` : ''}
      </div>
    </div>
    <div class="chip-grid">
      <div class="stat-chip ok"><b>${sm.success ?? 0}</b>成功</div>
      <div class="stat-chip err"><b>${sm.failed ?? 0}</b>失败</div>
      <div class="stat-chip"><b>${sm.skipped ?? 0}</b>跳过</div>
      <div class="stat-chip"><b>${sm.total ?? hosts.length ?? 0}</b>主机</div>
    </div>
    ${running ? `<div class="small muted" style="margin-top:8px">${ico('info')} 急停在「当前主机执行结束」后生效：剩余主机将标记为跳过。</div>` : ''}
    ${hostHtml}
  </div>`;
}

function paintScriptRunHistory() {
  const el = document.getElementById('scriptRunHistory');
  if (!el) return;
  const runs = S.scriptRuns || [];
  if (!runs.length) {
    el.innerHTML = '<div class="small muted">暂无执行记录。</div>';
    return;
  }
  const curId = S.scriptRun && S.scriptRun.id;
  el.innerHTML = `<div class="small muted" style="margin-bottom:6px">最近 ${runs.length} 条（点击查看详情）</div>` + runs.map((r) => {
    const st = scriptStatusMeta(r.status);
    const sm = r.summary || {};
    const active = r.id === curId;
    return `<div class="run-host" style="${active ? 'border-color:var(--brand);background:var(--brand-soft);' : ''}cursor:pointer" onclick="openScriptRun('${esc(r.id)}')">
      <div class="run-host-head">
        <span class="mono" style="font-weight:600">${esc(r.id)}</span>
        <span class="host-name">${esc(r.script_name || '')}</span>
        ${badge(st.cls, st.label)}
        <span class="small muted">成功 ${sm.success ?? 0} · 失败 ${sm.failed ?? 0}${sm.skipped ? ' · 跳过 ' + sm.skipped : ''}</span>
        <span class="grow"></span>
        <span class="small muted">${esc(r.created_by || '')} · ${esc(fmtTime(r.created_at, true))}</span>
      </div>
    </div>`;
  }).join('');
}

function openScriptModal(scriptId) {
  const s = scriptId ? S.scripts.find((x) => x.id === scriptId) : null;
  if (scriptId && !s) { toast('脚本不存在，请刷新列表', true); return; }
  const isPath = s ? s.source === 'path' : false;
  const shells = ['bash', 'sh', 'python3'];
  const html = `
    ${modalHead(s ? '编辑脚本' : '新建脚本', s && s.builtin ? '内置模板可修改名称、描述、内容与默认参数（不可删除）' : '脚本将在目标主机上以所选解释器执行，副作用不会自动回滚')}
    <div class="modal-body">
      <div class="form-grid">
        <div class="field"><label>脚本名称 *</label><input id="s_name" value="${esc(s ? s.name : '')}" placeholder="例如：部署 fail2ban"></div>
        <div class="field"><label>解释器</label><select id="s_shell">
          ${shells.map((x) => `<option value="${x}" ${(s ? s.shell : 'bash') === x ? 'selected' : ''}>${x}</option>`).join('')}
        </select></div>
        <div class="field"><label>来源</label><select id="s_source" onchange="onScriptSourceChange()">
          <option value="content" ${isPath ? '' : 'selected'}>内容存库（直接填写脚本内容）</option>
          <option value="path" ${isPath ? 'selected' : ''}>路径引用（平台服务器上的脚本绝对路径）</option>
        </select></div>
        <div class="field"><label>超时（秒，5–3600）</label><input id="s_timeout" type="number" min="5" max="3600" value="${esc(s ? s.timeout : 300)}"></div>
      </div>
      <div class="field" style="margin-top:10px"><label>描述</label><input id="s_desc" value="${esc(s ? s.description : '')}" placeholder="用途、影响范围与注意事项"></div>
      <div class="field" style="margin-top:10px"><label>默认参数（可选）</label><input id="s_args" value="${esc(s ? s.default_args : '')}" placeholder="执行时可修改；例如：5 1h"></div>
      <div class="field" id="s_content_wrap" style="margin-top:10px;${isPath ? 'display:none' : ''}"><label>脚本内容</label>
        <textarea id="s_content" class="mono" style="min-height:220px" placeholder="#!/bin/bash&#10;set -euo pipefail&#10;...">${esc(s ? (s.content || '') : '')}</textarea></div>
      <div class="field" id="s_path_wrap" style="margin-top:10px;${isPath ? '' : 'display:none'}"><label>脚本路径（平台服务器上的绝对路径）*</label>
        <input id="s_path" class="mono" value="${esc(s ? s.path : '')}" placeholder="/opt/chsm/scripts/deploy-app.sh">
        <div class="small muted" style="margin-top:5px">每次执行时重新读取该文件，修改文件后无需改脚本库；不接受 URL，文件必须存在于平台所在服务器。</div></div>
      <div class="banner warn" style="margin-top:12px">${ico('alert')}<div>脚本会以目标主机配置的执行账号直接运行，<b>产生的副作用不会自动回滚</b>；请确认脚本来源可信并先在测试主机验证。</div></div>
    </div>
    <div class="modal-foot">
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn primary" onclick="submitScript('${esc(scriptId || '')}')">${ico('check')}保存脚本</button>
    </div>`;
  openModal(html, true);
}

function onScriptSourceChange() {
  const src = (document.getElementById('s_source') || {}).value || 'content';
  const cw = document.getElementById('s_content_wrap');
  const pw = document.getElementById('s_path_wrap');
  if (cw) cw.style.display = src === 'path' ? 'none' : '';
  if (pw) pw.style.display = src === 'path' ? '' : 'none';
}

async function submitScript(scriptId) {
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const source = val('s_source');
  const payload = {
    name: val('s_name').trim(),
    description: val('s_desc').trim(),
    source,
    shell: val('s_shell'),
    timeout: parseInt(val('s_timeout') || '300', 10),
    default_args: val('s_args').trim(),
  };
  if (!payload.name) { toast('请填写脚本名称', true); return; }
  if (!Number.isFinite(payload.timeout) || payload.timeout < 5 || payload.timeout > 3600) {
    toast('超时需在 5–3600 秒之间', true);
    return;
  }
  if (source === 'path') {
    payload.path = val('s_path').trim();
    if (!payload.path) { toast('请填写平台服务器上的脚本绝对路径', true); return; }
  } else {
    payload.content = val('s_content');
    if (!payload.content.trim()) { toast('请填写脚本内容', true); return; }
  }
  try {
    if (scriptId) await api('POST', `/api/v1/scripts/${scriptId}`, payload);
    else await api('POST', '/api/v1/scripts', payload);
    closeModal();
    toast(scriptId ? '脚本已保存' : '脚本已新建');
    await loadScriptsLib();
    if (S.page === 'scripts') { paintScriptList(); paintScriptRunForm(); }
  } catch (e) { showErr(e); }
}

function deleteScript(scriptId) {
  const s = S.scripts.find((x) => x.id === scriptId) || {};
  confirmDialog({
    title: '删除脚本',
    sub: s.name || scriptId,
    html: `<div class="banner err">${ico('alert')}<div>确认删除脚本 <b>${esc(s.name || scriptId)}</b>？删除后不可再执行；历史执行记录会保留。${s.source === 'path' ? '<br>仅移除脚本库中的引用，不会删除平台服务器上的脚本文件。' : ''}</div></div>`,
    okText: '确认删除',
    onOk: async () => {
      await api('DELETE', `/api/v1/scripts/${scriptId}`);
      toast('脚本已删除');
      if (S.scriptRunScriptId === scriptId) S.scriptRunScriptId = null;
      await loadScriptsLib();
      if (S.page === 'scripts') { paintScriptList(); paintScriptRunForm(); }
    },
  });
}

/* ---------------- 启动 ---------------- */

(async function boot() {
  S.page = pageFromHash();
  const ok = await refreshMe();
  if (ok) {
    await loadVersion();
  } else {
  }
  render();
})();
