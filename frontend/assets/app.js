/* CHSM 前端（内部精简版）
   单文件 SPA：登录 / 首页 / 主机管理 / 体检与修复 / 安全报告 / 设置
   无第三方依赖，所有图标为内联 SVG。 */

const S = {
  user: null, csrf: '', page: 'home', assets: [], bps: [],
  ver: null, demo: null, dash: null,
  hostId: null, state: null, task: null, poll: null, checkTab: 'all', bpId: '',
  report: null, hostQ: '', hostEnv: 'all', confirmCb: null,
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
  play: '<path d="M6 4l14 8-14 8V4z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  chevronRight: '<path d="M9 18l6-6-6-6"/>',
  dot: '<circle cx="12" cy="12" r="3.5" fill="currentColor" stroke="none"/>',
  layers: '<path d="M12 2l10 5-10 5L2 7l10-5z"/><path d="M2 12l10 5 10-5"/><path d="M2 17l10 5 10-5"/>',
  eye: '<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>',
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
};

function envBadgeCls(env) { return (ENV_META[env] || {}).badge || 'slate'; }
function envAvaCls(env) { return (ENV_META[env] || {}).ava || ''; }

function statusMeta(status) {
  if (status === 'online') return { cls: 'ok', label: '在线' };
  if (status === 'offline') return { cls: 'err', label: '不可达' };
  return { cls: 'slate', label: '未检测' };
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
  'run.verified': ['完成复验', 'checkCircle', 'green'],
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
  'demo.reset': ['重置演示数据', 'refresh', 'slate'],
  'demo.drift': ['注入配置漂移', 'alert', 'amber'],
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
  return ['home', 'hosts', 'check', 'report', 'settings'].includes(p) ? p : 'home';
}

window.addEventListener('hashchange', () => {
  const p = pageFromHash();
  if (p !== S.page) { S.page = p; window.scrollTo(0, 0); render(); }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
});

/* ---------------- 外壳 ---------------- */

const NAV_MAIN = [
  { id: 'home', icon: 'home', label: '安全总览' },
  { id: 'hosts', icon: 'server', label: '主机管理' },
  { id: 'check', icon: 'shield', label: '体检与修复' },
  { id: 'report', icon: 'fileText', label: '安全报告' },
];
const NAV_SYS = [{ id: 'settings', icon: 'sliders', label: '系统设置' }];
const TITLES = { home: '安全总览', hosts: '主机管理', check: '体检与修复', report: '安全报告', settings: '系统设置' };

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
  if (S.page === 'home') return renderHome();
  if (S.page === 'hosts') return renderHosts();
  if (S.page === 'check') return renderCheck();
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
  const demo = S.demo;
  const demoBox = (demo && demo.enabled && demo.accounts && demo.accounts.length) ? `
    <div class="demo-box">
      <div class="demo-title">${ico('user')} 演示账号 · 点击直接进入</div>
      <div class="demo-chips">
        ${demo.accounts.map((a) => `<button type="button" class="demo-chip" onclick="quickLogin('${esc(a.username)}')">
          <span>${esc(a.username)}</span><span class="r">${esc(a.role_label || a.role)}</span></button>`).join('')}
      </div>
    </div>` : '';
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
        ${demoBox}
        <p class="login-note">生产环境请设置 <code>CHSM_DEMO=0</code>，首启会生成随机管理员口令。</p>
      </form>
    </section>
  </div>`;
}

async function quickLogin(username) {
  const d = S.demo;
  if (!d || !d.password) return;
  const u = document.getElementById('lgUser');
  const p = document.getElementById('lgPass');
  if (u) u.value = username;
  if (p) p.value = d.password;
  await doLogin();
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
  try { S.demo = await api('GET', '/api/v1/auth/demo'); } catch (_) { S.demo = null; }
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
      <td class="col-actions"><button class="btn sm soft" onclick="openCheck('${esc(r.asset_id)}')">去处理 ${ico('arrowRight')}</button></td>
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
    ${canWrite ? `<button class="btn" onclick="openImportModal()">${ico('upload')}批量导入</button>
    <button class="btn primary" onclick="openHostModal()">${ico('plus')}新增主机</button>` : ''}`;

  const envCounts = { all: S.assets.length };
  S.assets.forEach((a) => { envCounts[a.environment] = (envCounts[a.environment] || 0) + 1; });
  const envOrder = ['production', 'staging', 'test', 'delivery'];
  const envLabelMap = { production: '生产', staging: '预生产', test: '测试', delivery: '初始交付' };
  const present = envOrder.filter((k) => envCounts[k]);
  const segHtml = [['all', '全部']].concat(present.map((k) => [k, envLabelMap[k] || k])).map(([k, label]) =>
    `<button class="${S.hostEnv === k ? 'on' : ''}" onclick="setHostEnv('${k}')">${esc(label)} <span class="cnt">${envCounts[k] || 0}</span></button>`).join('');

  const html = `
    ${pageHead('主机管理', '纳管需要体检与修复的主机，可单台录入或批量导入 CSV', actions)}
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
      <div class="empty-text">点击「新增主机」录入单台主机，或通过 CSV 批量导入。</div>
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
    return `<tr>
      <td><div class="host-cell">
        <div class="host-ava ${envAvaCls(a.environment)}">${esc(hostInitials(a.hostname))}</div>
        <div><div class="host-name">${esc(a.hostname)}</div>
        <div class="host-sub mono">${esc(a.management_ip)}${a.ssh_port && a.ssh_port !== 22 ? ':' + esc(a.ssh_port) : ''}<span class="host-status-sm ${st.cls}"><i></i>${st.label}</span></div></div>
      </div></td>
      <td class="tbl-col-os"><div>${esc(a.os_label || '—')}</div><div class="cell-sub">${esc(a.arch || '')}${a.privilege && a.privilege !== 'none' ? ' · ' + esc(a.privilege_label || a.privilege) : ''}</div></td>
      <td class="tbl-col-env">${badge(envBadgeCls(a.environment), a.environment_label || a.environment)}</td>
      <td class="tbl-col-status">${badge(st.cls, st.label)}</td>
      <td>${compHtml}</td>
      <td class="col-actions"><div class="acts">
        ${canRun ? `<button class="btn sm soft" onclick="openCheck('${esc(a.id)}')">${ico('shield')}体检</button>` : ''}
        <button class="btn sm icon act-secondary" title="连通测试" aria-label="连通测试" onclick="hostAction('${esc(a.id)}','test')">${ico('activity')}</button>
        ${canWrite ? `<button class="btn sm icon act-secondary" title="信任主机指纹" aria-label="信任主机指纹" onclick="hostAction('${esc(a.id)}','trust-host')">${ico('key')}</button>
        <button class="btn sm icon danger act-secondary" title="删除主机" aria-label="删除主机" onclick="hostDelete('${esc(a.id)}')">${ico('trash')}</button>` : ''}
      </div></td>
    </tr>`;
  }).join('');
  card.innerHTML = `<div class="tbl-wrap"><table class="tbl">
    <thead><tr><th>主机</th><th class="tbl-col-os">操作系统</th><th class="tbl-col-env">环境</th><th class="tbl-col-status">状态</th><th style="width:20%">合规率</th><th></th></tr></thead>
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

function openCheck(assetId) {
  S.hostId = assetId;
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

function openHostModal() {
  const html = `
    ${modalHead('新增主机', '录入一台需要体检与修复的主机')}
    <div class="modal-body">
      <div class="form-grid">
        <div class="field"><label>主机名 *</label><input id="f_hostname" placeholder="ctyun-test-01"></div>
        <div class="field"><label>管理 IP *</label><input id="f_ip" placeholder="10.0.0.21"></div>
        <div class="field"><label>操作系统名称 *</label><input id="f_os_name" placeholder="Ubuntu / Rocky Linux"></div>
        <div class="field"><label>系统版本 *</label><input id="f_os_version" placeholder="24.04 / 9.4"></div>
        <div class="field"><label>系统族</label><select id="f_os_family">
          <option value="debian">Debian 系</option><option value="rhel">RHEL 系</option>
          <option value="openeuler">openEuler</option><option value="kylin">麒麟</option><option value="other">其他</option></select></div>
        <div class="field"><label>环境</label><select id="f_env">
          <option value="delivery">初始交付</option><option value="test">测试环境</option>
          <option value="staging">预生产</option><option value="production">生产环境</option></select></div>
        <div class="field"><label>SSH 端口</label><input id="f_port" value="22"></div>
        <div class="field"><label>登录凭据引用</label><input id="f_cred" placeholder="账号 / 密钥名（可选）"></div>
        <div class="field"><label>提权方式</label><select id="f_priv">
          <option value="none">不提权</option><option value="sudo">sudo -n 提权</option></select></div>
        <div class="field"><label>负责人</label><input id="f_owner" placeholder="可选"></div>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn" onclick="closeModal()">取消</button>
      <button class="btn primary" onclick="submitHost()">${ico('check')}保存主机</button>
    </div>`;
  openModal(html, true);
}

async function submitHost() {
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const payload = {
    hostname: val('f_hostname').trim(),
    management_ip: val('f_ip').trim(),
    os_name: val('f_os_name').trim(),
    os_version: val('f_os_version').trim(),
    os_family: val('f_os_family'),
    environment: val('f_env'),
    ssh_port: parseInt(val('f_port') || '22', 10),
    credential_ref: val('f_cred').trim() || null,
    privilege: val('f_priv'),
    owner: val('f_owner').trim() || null,
  };
  if (!payload.hostname || !payload.management_ip || !payload.os_name || !payload.os_version) {
    toast('请填写主机名、管理 IP、操作系统名称与版本', true);
    return;
  }
  try {
    await api('POST', '/api/v1/assets', payload);
    closeModal();
    toast('主机已添加');
    await renderHosts();
  } catch (e) { showErr(e); }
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

async function renderCheck() {
  const app = document.getElementById('app');
  app.innerHTML = shell(skeletonPage('体检与修复', '选择主机与蓝图，执行体检 → 修复 → 复验'));
  try {
    await loadAssets();
    if (!S.bps.length) S.bps = await api('GET', '/api/v1/blueprints');
  } catch (e) { showErr(e); return; }

  if (!S.hostId) { try { S.hostId = localStorage.getItem('chsm_host'); } catch (_) { S.hostId = null; } }
  if (!S.assets.some((a) => a.id === S.hostId)) {
    S.hostId = S.assets.length ? S.assets[0].id : null;
  }

  const hostOpts = S.assets.map((a) =>
    `<option value="${esc(a.id)}" ${a.id === S.hostId ? 'selected' : ''}>${esc(a.hostname)} · ${esc(a.management_ip)}（${esc(a.environment_label)}）</option>`
  ).join('');
  const bpOpts = `<option value="">自动（按系统推荐）</option>` + S.bps.map((b) =>
    `<option value="${esc(b.blueprint_id)}" ${b.blueprint_id === S.bpId ? 'selected' : ''}>${esc(b.name)}</option>`).join('');

  const canRun = can('order.write');
  const html = `
    ${pageHead('体检与修复', '选择主机与蓝图，执行体检 → 修复 → 复验', `
      <button class="btn" title="刷新状态" onclick="loadState()">${ico('refresh')}刷新</button>`)}
    ${S.assets.length ? `
    <div class="card pad">
      <div class="check-bar">
        <div class="field"><label>选择主机</label><select id="selHost">${hostOpts}</select></div>
        <div class="field"><label>体检蓝图</label><select id="selBp">${bpOpts}</select></div>
        <button class="btn ok lg" id="btnCheck" onclick="doCheck()" ${canRun ? '' : 'disabled'}>${ico('play')}一键体检</button>
      </div>
      <div id="bpInfo" class="small muted" style="margin-top:8px"></div>
    </div>
    <div id="checkBody" class="mt16"></div>` : `
    <div class="card pad"><div class="empty" style="padding:56px 20px">
      <div class="empty-ico">${ico('server')}</div><div class="empty-title">还没有纳管主机</div>
      <div class="empty-text">先到「主机管理」新增或导入一台主机，再回来做体检。</div>
      <button class="btn primary" onclick="go('hosts')">${ico('plus')}去添加主机</button></div></div>`}`;
  app.innerHTML = shell(html);

  const sel = document.getElementById('selHost');
  if (sel) {
    sel.onchange = () => {
      S.hostId = sel.value;
      try { localStorage.setItem('chsm_host', S.hostId); } catch (_) { /* ignore */ }
      S.state = null; S.task = null; S.checkTab = 'all';
      stopPoll();
      loadState();
    };
  }
  const selBp = document.getElementById('selBp');
  if (selBp) selBp.onchange = () => { S.bpId = selBp.value; paintBpInfo(); };
  paintBpInfo();
  if (S.assets.length) await loadState();
}

function paintBpInfo() {
  const box = document.getElementById('bpInfo');
  if (!box) return;
  const cur = S.assets.find((a) => a.id === S.hostId);
  const auto = cur && cur.recommended_blueprint;
  const id = S.bpId || auto;
  const bp = S.bps.find((b) => b.blueprint_id === id);
  if (!bp) { box.textContent = ''; return; }
  const std = (bp.aligned_standards || []).map((s) => s.name + (s.clause ? ' ' + s.clause : '')).join('；');
  const autoTxt = !S.bpId && auto ? '（按主机自动推荐）' : '';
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
    const same = it.action === 'compliant' || String(it.current) === String(it.target);
    const valHtml = same
      ? `<span class="val-box ${it.action === 'compliant' ? 'good' : ''}">${esc(it.current)}</span>`
      : `<span class="val-box bad">${esc(it.current)}</span><span class="val-arrow">→</span><span class="val-box good">${esc(it.target)}</span>`;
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

async function doCheck() {
  if (!S.hostId) return;
  const selBp = document.getElementById('selBp');
  const bp = selBp ? selBp.value : '';
  const btn = document.getElementById('btnCheck');
  if (btn) { btn.disabled = true; btn.innerHTML = `${ico('refresh')}体检中…`; }
  try {
    const run = await api('POST', `/api/v1/assets/${S.hostId}/check`, bp ? { blueprint_id: bp } : {});
    S.state = { asset: (S.state && S.state.asset) || null, run };
    S.task = run.task || null;
    S.checkTab = 'all';
    const changes = (run.plan && run.plan.stats && run.plan.stats.changes) || 0;
    toast(changes ? `体检完成：发现 ${changes} 项待修复` : '体检完成：未发现待修复项');
    renderCheckBody(false);
  } catch (e) { showErr(e); }
  const btn2 = document.getElementById('btnCheck');
  if (btn2) { btn2.disabled = false; btn2.innerHTML = `${ico('play')}一键体检`; }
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
  try {
    const v = await api('POST', `/api/v1/assets/${S.hostId}/verify`, { run_id: run.id });
    if (!silent) toast('复验完成：' + (v.conclusion_label || ''));
    await loadState();
  } catch (e) { showErr(e); }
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
        try { await doVerify(true); } catch (_) { /* ignore */ }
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
  }
  const p = (ver && ver.platform) || {};
  const pack = (ver && ver.rules_pack) || {};
  const ex = (ver && ver.executor) || {};
  const u = S.user;
  const roleCls = u.role === 'admin' ? 'admin' : (u.role === 'viewer' ? 'viewer' : '');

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
        <p class="card-desc">共 ${users.length} 个账号 · 管理员 / 操作员 / 只读</p></div></div>
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>用户名</th><th>显示名</th><th>角色</th><th>最近登录</th></tr></thead>
        <tbody>${users.map((x) => {
          const rc = x.role === 'admin' ? 'admin' : (x.role === 'viewer' ? 'viewer' : '');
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

  app.innerHTML = shell(`
    ${pageHead('系统设置', '账号安全、平台信息与操作日志', `
      <button class="btn" title="刷新" onclick="renderSettings()">${ico('refresh')}刷新</button>`)}
    <div class="grid grid-2">${profileCard}${platformCard}</div>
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

/* ---------------- 启动 ---------------- */

(async function boot() {
  S.page = pageFromHash();
  const ok = await refreshMe();
  if (ok) {
    await loadVersion();
  } else {
    try { S.demo = await api('GET', '/api/v1/auth/demo'); } catch (_) { S.demo = null; }
  }
  render();
})();
