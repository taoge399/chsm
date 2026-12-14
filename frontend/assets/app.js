/* CHSM 原型前端：无构建步骤，原生 JS。
   目标是把"一线人员只点鼠标就能交付"这条主线做出来，同时把护栏摆在明面上。 */

const S = {
  token: localStorage.getItem('chsm.token') || '',
  user: null,
  order: null,
  task: null,
  poll: null,
  pick: new Set(),
  bp: null,
  sys: null,
  sysInfo: null,
};

const ENV_BADGE = { production: 'b-danger', staging: 'b-warn', test: 'b-info', delivery: 'b-brand' };
const OS_STATUS = {
  draft: ['草稿', 'b-gray'],
  prechecked: ['已体检', 'b-info'],
  blocked: ['受阻', 'b-danger'],
  planned: ['已出计划', 'b-info'],
  pending_approval: ['待审批', 'b-warn'],
  approved: ['已批准', 'b-ok'],
  executing: ['执行中', 'b-brand'],
  executed: ['已执行', 'b-info'],
  completed: ['已完成', 'b-ok'],
  rejected: ['已驳回', 'b-danger'],
};
const RISK_BADGE = { low: 'b-gray', medium: 'b-warn', high: 'b-danger', critical: 'b-danger' };
const ACTION_BADGE = { auto: 'b-ok', confirm: 'b-warn', manual: 'b-warn', check: 'b-info', forbidden: 'b-danger', compliant: 'b-gray' };
const HOST_STATUS = { pending: '等待', running: '执行中', success: '成功', failed: '失败', skipped: '跳过' };
const STEP_STATUS = { pending: '待执行', success: '完成', failed: '失败', skipped: '未执行' };

/* ------------------------------------------------------------------ utils */
const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const badge = (text, cls = 'b-gray') => `<span class="badge ${cls}">${esc(text)}</span>`;
const osBadge = (st) => { const [t, c] = OS_STATUS[st] || [st, 'b-gray']; return badge(t, c); };
const envBadge = (env, label) => badge(label || env, ENV_BADGE[env] || 'b-gray');

function toast(msg, isErr = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast on' + (isErr ? ' err' : '');
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = 'toast'; }, 4200);
}

async function api(method, path, body, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (S.token) headers.Authorization = 'Bearer ' + S.token;
  Object.assign(headers, opts.headers || {});
  const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  let payload = {};
  try { payload = await res.json(); } catch (e) { payload = { code: -1, message: '响应解析失败' }; }
  if (!res.ok || payload.code !== 0) {
    const err = new Error(payload.message || '请求失败');
    err.code = payload.code;
    throw err;
  }
  return payload.data;
}

function shell(active, title, sub, bodyHTML) {
  const nav = [
    ['dashboard', '工作台', '总览'],
    ['assets', '资产', ''],
    ['orders', '交付单', ''],
    ['approvals', '审批中心', ''],
    ['tasks', '任务中心', ''],
    ['system', '版本与自检', ''],
  ];
  return `
  <div class="shell">
    <aside class="sidebar">
      <div class="brand"><b>CHSM</b><small>云主机初始化与安全管理</small></div>
      <nav class="nav">
        ${nav.map(([k, t]) => `<a href="#/${k}" class="${active === k ? 'active' : ''}"><span class="dot"></span>${t}</a>`).join('')}
      </nav>
      <div class="side-foot">原型 v0.1 · 规则库 2026.12.1<br>仿真执行器（不对真实主机下发）</div>
    </aside>
    <div class="main">
      <div class="topbar">
        <div class="left">${esc(title || '')}</div>
        <div class="identity">
          <select onchange="G.switchUser(this.value)">
            ${['zhangwei', 'liyun', 'admin'].map((u) => `<option value="${u}" ${S.user.username === u ? 'selected' : ''}>${esc(userLabel(u))}</option>`).join('')}
          </select>
          <div class="avatar">${esc((S.user.display || '?')[0])}</div>
          <button class="btn sm ghost" onclick="G.logout()">退出</button>
        </div>
      </div>
      <div class="content">
        <h2 class="page-title">${esc(title || '')}</h2>
        ${sub ? `<p class="page-sub">${sub}</p>` : ''}
        ${bodyHTML}
      </div>
    </div>
  </div>`;
}

function userLabel(u) {
  const map = { zhangwei: '张伟 · 一线运维', liyun: '李云 · 安全审批', admin: 'admin · 平台管理员' };
  return map[u] || u;
}

/* ------------------------------------------------------------------ login */
function renderLogin() {
  $('#app').innerHTML = `
  <div class="login-wrap">
    <div class="login-card">
      <div class="login-logo"><i></i>CHSM</div>
      <h1>云主机初始化与安全管理平台</h1>
      <p class="sub">面向交付：选主机 → 体检 → 出计划 → 审批 → 执行 → 自动复验 → 签字报告</p>
      <div class="mt12">
        <div class="small muted">账号</div>
        <input id="u" type="text" value="zhangwei" style="width:100%;margin-top:6px">
        <div class="small muted mt12">口令</div>
        <input id="p" type="password" value="demo123" style="width:100%;margin-top:6px" onkeydown="if(event.key==='Enter')G.login()">
      </div>
      <button class="btn primary mt16" style="width:100%" onclick="G.login()">登录</button>
      <div class="demo-accounts">
        <div class="t">演示身份（口令 demo123）</div>
        <button onclick="G.quick('zhangwei')">张伟 · 一线运维（发起交付、执行任务）</button>
        <button onclick="G.quick('liyun')">李云 · 安全审批（审批高风险操作）</button>
        <button onclick="G.quick('admin')">admin · 平台管理员（全部权限）</button>
      </div>
    </div>
  </div>`;
}

async function login(username, password) {
  try {
    const data = await api('POST', '/api/v1/auth/login', { username, password });
    S.token = data.token;
    S.user = data.user;
    localStorage.setItem('chsm.token', data.token);
    location.hash = '#/dashboard';
    await route();
  } catch (e) { toast(e.message, true); }
}

async function quick(username) {
  $('#u').value = username;
  $('#p').value = 'demo123';
  await login(username, 'demo123');
}

function logout() {
  api('POST', '/api/v1/auth/logout', {}).catch(() => {});
  S.token = ''; S.user = null;
  localStorage.removeItem('chsm.token');
  renderLogin();
}

async function switchUser(username) {
  if (username === S.user.username) return;
  const back = location.hash;
  await login(username, 'demo123');
  location.hash = back;
  await route();
}

/* ------------------------------------------------------------------ router */
async function route() {
  if (!S.token) { renderLogin(); return; }
  if (!S.user) {
    try { S.user = await api('GET', '/api/v1/auth/me'); }
    catch (e) { S.token = ''; localStorage.removeItem('chsm.token'); renderLogin(); return; }
  }
  const h = (location.hash || '#/dashboard').replace(/^#\/?/, '');
  const parts = h.split('/').filter(Boolean);
  const view = parts[0] || 'dashboard';
  try {
    if (view === 'assets') return await viewAssets();
    if (view === 'orders') return await viewOrders();
    if (view === 'new') return await viewStep1();
    if (view === 'order') return await viewOrder(parts[1], Number(parts[2] || 2));
    if (view === 'approvals') return await viewApprovals();
    if (view === 'tasks') return await viewTasks();
    if (view === 'system') return await viewSystem();
    return await viewDashboard();
  } catch (e) {
    $('#app').innerHTML = shell(view, '出错了', '', `<div class="banner danger"><div><b>${esc(e.message)}</b><div class="small mt8">如果反复出现，请到「版本与自检」下载诊断信息。</div></div></div>`);
  }
}
window.addEventListener('hashchange', () => { route(); });

/* ------------------------------------------------------------------ dashboard */
async function viewDashboard() {
  const d = await api('GET', '/api/v1/dashboard');
  const prod = (d.env_count.find((x) => x.key === 'production') || {}).count || 0;
  const tiles = [
    ['纳管主机', d.assets, '台'],
    ['生产环境主机', prod, '台'],
    ['待审批', d.approvals_pending, '单'],
    ['执行中任务', d.tasks_running, '个'],
    ['已完成交付', d.orders_completed, '单'],
  ];
  const body = `
    <div class="stats">
      ${tiles.map(([k, v, u]) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}<small>${u}</small></div></div>`).join('')}
    </div>
    <div class="card mt16">
      <div class="hd"><h3>开始一次交付</h3><div class="small muted">主线只有一条：选主机 → 体检 → 出计划 → 审批 → 执行 → 复验</div></div>
      <div class="bd">
        <div class="row">
          <button class="btn primary" onclick="location.hash='#/new'">新建交付单</button>
          <button class="btn" onclick="location.hash='#/assets'">先看资产</button>
          ${d.approvals_pending ? `<button class="btn" onclick="location.hash='#/approvals'">有 ${d.approvals_pending} 单待审批</button>` : ''}
        </div>
        <div class="banner info mt16"><div>生产环境默认只读：任何修复都必须先出计划、经他人审批、确认维护窗口，平台没有"直接执行"的入口。</div></div>
      </div>
    </div>
    <div class="card mt16">
      <div class="hd"><h3>最近交付单</h3></div>
      <div class="bd tight">${ordersTable(d.recent_orders, true)}</div>
    </div>
    <div class="card mt16">
      <div class="hd"><h3>最近操作（审计）</h3><div class="small muted">只追加 · 哈希链</div></div>
      <div class="bd tight">
        <table class="tbl"><thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>结果</th></tr></thead><tbody>
        ${d.recent_audit.slice().reverse().map((a) => `<tr>
          <td class="small muted">${esc((a.ts || '').replace('T', ' ').slice(0, 19))}</td>
          <td>${esc(a.actor)}</td><td class="mono">${esc(a.action)}</td>
          <td class="mono small">${esc(a.target)}</td><td>${badge(a.result === 'success' ? '成功' : a.result, a.result === 'success' ? 'b-ok' : 'b-warn')}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">暂无记录</td></tr>'}
        </tbody></table>
      </div>
    </div>`;
  $('#app').innerHTML = shell('dashboard', '工作台', '当前状态一眼看完，需要动手时只走一条主线。', body);
}

function ordersTable(rows, compact) {
  if (!rows || !rows.length) return '<div class="empty">还没有交付单。点「新建交付单」开始。</div>';
  return `<table class="tbl"><thead><tr>
      <th>交付单</th><th>环境</th><th>主机</th><th>蓝图</th><th>状态</th><th>发起人</th><th>复验</th><th></th>
    </tr></thead><tbody>
    ${rows.map((o) => `<tr>
      <td><div class="mono small">${esc(o.id)}</div><div class="small muted">${esc(o.name)}</div></td>
      <td>${envBadge(o.environment, o.environment_label)}</td>
      <td class="num">${o.asset_count}</td>
      <td class="small">${esc(o.blueprint_name)}${o.check_only ? ' ' + badge('仅检查', 'b-info') : ''}</td>
      <td>${osBadge(o.status)}</td>
      <td class="small">${esc(o.created_by_display)}</td>
      <td class="small">${o.verify_conclusion ? (o.verify_conclusion === 'pass' ? badge('通过', 'b-ok') : o.verify_conclusion === 'pass_with_risk' ? badge('含遗留风险', 'b-warn') : badge('未完成', 'b-danger')) : '<span class="muted">—</span>'}</td>
      <td><a class="btn sm" href="#/order/${esc(o.id)}/${nextStep(o)}">${o.status === 'completed' ? '查看' : '继续'}</a></td>
    </tr>`).join('')}
    </tbody></table>`;
}

function nextStep(o) {
  const map = { draft: 2, prechecked: 3, blocked: 2, planned: 4, pending_approval: 5, approved: 6, rejected: 4, executing: 6, executed: 7, completed: 7 };
  return map[o.status] || 2;
}

/* ------------------------------------------------------------------ assets */
async function viewAssets() {
  const assets = await api('GET', '/api/v1/assets');
  S.assets = assets;
  const body = `
    <div class="card">
      <div class="hd">
        <h3>纳管主机（${assets.length}）</h3>
        <div class="row small">
          <select id="f-env" onchange="G.filterAssets()">
            <option value="">全部环境</option>
            <option value="production">生产环境</option>
            <option value="staging">预生产</option>
            <option value="test">测试环境</option>
            <option value="delivery">初始交付</option>
          </select>
          <input id="f-kw" type="text" placeholder="主机名 / IP" oninput="G.filterAssets()">
        </div>
      </div>
      <div class="bd tight">
        <table class="tbl" id="asset-tbl"><thead><tr>
          <th>主机名</th><th>管理 IP</th><th>平台</th><th>操作系统</th><th>环境</th><th>接入</th><th>兼容性</th><th>推荐蓝图</th><th></th>
        </tr></thead><tbody>
        ${assets.map((a) => `<tr data-env="${esc(a.environment)}" data-kw="${esc((a.hostname + ' ' + a.management_ip).toLowerCase())}">
          <td><b>${esc(a.hostname)}</b><div class="small muted">${esc(a.business)} · ${esc(a.owner)}</div></td>
          <td class="mono">${esc(a.management_ip)}</td>
          <td class="small">${esc(a.provider_label)}</td>
          <td class="small">${esc(a.os_name)} ${esc(a.os_version)}<div class="small muted">${esc(a.arch)}</div></td>
          <td>${envBadge(a.environment, a.environment_label)}${a.readonly_protected ? `<div class="small muted mt8">只读保护</div>` : ''}</td>
          <td class="small">SSH</td>
          <td>${compatBadge(a.compat)}</td>
          <td class="small">${esc(bpName(a.recommended_blueprint))}</td>
          <td><a class="btn sm" href="#/new?asset=${esc(a.id)}">发起交付</a></td>
        </tr>`).join('')}
        </tbody></table>
      </div>
    </div>`;
  $('#app').innerHTML = shell('assets', '资产', '云上与云下统一纳管。兼容性未验证的主机，平台只允许只读检查。', body);
}

function compatBadge(c) {
  if (c === 'verified') return badge('已实测', 'b-ok');
  if (c === 'pending') return badge('待实机验证', 'b-warn');
  if (c === 'eol') return badge('已停止维护', 'b-danger');
  return badge(c, 'b-gray');
}

function bpName(id) {
  return { 'bp-std-linux': '基础版', 'bp-hardened-linux': '等保加固版', 'bp-check-linux': '仅检查' }[id] || id;
}

function filterAssets() {
  const env = $('#f-env').value;
  const kw = $('#f-kw').value.trim().toLowerCase();
  document.querySelectorAll('#asset-tbl tbody tr').forEach((tr) => {
    const okEnv = !env || tr.dataset.env === env;
    const okKw = !kw || tr.dataset.kw.includes(kw);
    tr.style.display = okEnv && okKw ? '' : 'none';
  });
}

/* ------------------------------------------------------------------ orders */
async function viewOrders() {
  const orders = await api('GET', '/api/v1/delivery-orders');
  const body = `
    <div class="spread mt8">
      <div class="small muted">共 ${orders.length} 单</div>
      <button class="btn primary" onclick="location.hash='#/new'">新建交付单</button>
    </div>
    <div class="card mt12"><div class="bd tight">${ordersTable(orders)}</div></div>`;
  $('#app').innerHTML = shell('orders', '交付单', '一次交付就是一个可追溯的对象：冻结蓝图与规则库版本，报告可复现。', body);
}

/* ------------------------------------------------------------------ step 1 */
async function viewStep1() {
  const assets = await api('GET', '/api/v1/assets');
  S.assets = assets;
  S.pick = new Set();
  const q = new URLSearchParams((location.hash.split('?')[1] || ''));
  if (q.get('asset')) S.pick.add(q.get('asset'));

  const body = `
    ${stepper(1)}
    <div class="card mt16">
      <div class="hd"><h3>第 1 步 · 选要交付的主机</h3><div class="small muted">不确定选哪套标准？下一步体检后平台按系统自动推荐</div></div>
      <div class="bd">
        <div class="banner info"><div>批量交付建议先选 1 台灰度，验证通过后再扩量。生产环境会强制走审批。</div></div>
        <div class="host-grid mt16" id="hosts">
          ${assets.map((a) => `
            <label class="host-pick ${S.pick.has(a.id) ? 'on' : ''}" data-id="${esc(a.id)}">
              <input type="checkbox" ${S.pick.has(a.id) ? 'checked' : ''} onchange="G.toggleHost('${esc(a.id)}',this.checked)">
              <div style="flex:1">
                <div class="spread"><div class="hn">${esc(a.hostname)}</div>${envBadge(a.environment, a.environment_label)}</div>
                <div class="meta">
                  ${esc(a.management_ip)} · ${esc(a.provider_label)}<br>
                  ${esc(a.os_name)} ${esc(a.os_version)} · ${esc(a.arch)} · ${esc(a.business)}<br>
                  ${compatBadge(a.compat)}
                </div>
              </div>
            </label>`).join('')}
        </div>
        <div class="mt16">
          <div class="small muted">交付单名称（可留空自动生成）</div>
          <input id="order-name" type="text" placeholder="例如：订单中心 3 台新机交付" style="width:100%;max-width:420px;margin-top:6px">
        </div>
      </div>
      <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
        <div class="small muted" id="pick-hint">已选 0 台</div>
        <button class="btn primary" id="btn-next" onclick="G.createOrder()" disabled>下一步：体检</button>
      </div>
    </div>`;
  $('#app').innerHTML = shell('orders', '新建交付单', '先选主机。平台会按环境与兼容性推荐蓝图，你只需确认。', body);
  updatePickHint();
}

function stepper(cur) {
  const steps = [
    [1, '选择主机', '要交付哪几台'],
    [2, '体检', '有没有拦路的问题'],
    [3, '选蓝图', '用哪套标准'],
    [4, '风险确认', '改什么、影响什么'],
    [5, '审批', '生产需他人点头'],
    [6, '执行', '分批改、可急停'],
    [7, '复验与报告', '自动复验、出签字件'],
  ];
  return `<div class="steps">${steps.map(([n, t, d]) => `
    <div class="step ${n === cur ? 'active' : (n < cur ? 'done' : '')}">
      <div class="n">${n < cur ? '✓' : n}</div>
      <div><div class="t">${t}</div><div class="d">${d}</div></div>
    </div>`).join('')}</div>`;
}

function toggleHost(id, on) {
  if (on) S.pick.add(id); else S.pick.delete(id);
  document.querySelector(`.host-pick[data-id="${id}"]`).classList.toggle('on', on);
  updatePickHint();
}

function updatePickHint() {
  const n = S.pick.size;
  const hint = $('#pick-hint');
  const btn = $('#btn-next');
  if (!hint || !btn) return;
  const prod = [...S.pick].filter((id) => (S.assets.find((a) => a.id === id) || {}).environment === 'production').length;
  hint.innerHTML = `已选 <b>${n}</b> 台${prod ? ` · 其中生产环境 <b>${prod}</b> 台（需审批）` : ''}`;
  btn.disabled = n === 0;
}

async function createOrder() {
  if (!S.pick.size) return;
  const ids = [...S.pick];
  const first = S.assets.find((a) => a.id === ids[0]) || {};
  const rank = { test: 1, delivery: 2, staging: 3, production: 4 };
  const env = ids.map((id) => (S.assets.find((a) => a.id === id) || {}).environment || 'test').sort((a, b) => rank[b] - rank[a])[0];
  const bp = env === 'production' || env === 'staging' ? 'bp-hardened-linux' : first.recommended_blueprint || 'bp-std-linux';
  try {
    const order = await api('POST', '/api/v1/delivery-orders', {
      name: $('#order-name').value.trim() || undefined,
      asset_ids: ids,
      blueprint_id: first.compat !== 'verified' ? 'bp-check-linux' : bp,
    });
    location.hash = `#/order/${order.id}/2`;
  } catch (e) { toast(e.message, true); }
}

/* ------------------------------------------------------------------ order flow */
async function viewOrder(orderId, step) {
  if (S.order && S.order.id !== orderId) { S.order = null; S.task = null; }
  const o = await api('GET', `/api/v1/delivery-orders/${orderId}`);
  S.order = o;
  let inner = '';
  if (step === 2) inner = stepPrecheck(o);
  else if (step === 3) inner = await stepBlueprint(o);
  else if (step === 4) inner = await stepPlan(o);
  else if (step === 5) inner = stepApproval(o);
  else if (step === 6) inner = await stepExecute(o);
  else inner = await stepVerify(o);

  $('#app').innerHTML = shell('orders', `交付单 ${o.id}`, `${esc(o.name)} · ${o.asset_count} 台 · ${esc(o.blueprint_name)}`, `
    ${stepper(step)}
    ${headSummary(o)}
    ${inner}`);
  if (step === 6 && o.task && o.task.status === 'running') startPolling(o.id, o.task.id);
}

function headSummary(o) {
  return `<div class="card mt16"><div class="bd" style="display:flex;gap:26px;flex-wrap:wrap;align-items:center">
    <div><div class="small muted">状态</div><div class="mt8">${osBadge(o.status)}</div></div>
    <div><div class="small muted">环境</div><div class="mt8">${envBadge(o.environment, o.environment_label)}</div></div>
    <div><div class="small muted">蓝图</div><div class="mt8 small">${esc(o.blueprint_name)} ${badge('v' + (o.plan ? o.plan.blueprint_version : ''), 'b-gray')}</div></div>
    <div><div class="small muted">发起人</div><div class="mt8 small">${esc(o.created_by_display)}</div></div>
    <div><div class="small muted">审批人</div><div class="mt8 small">${esc(o.approved_by_display || '—')}</div></div>
    ${o.plan_digest ? `<div><div class="small muted">计划指纹</div><div class="mono mt8">${esc(o.plan_digest)}</div></div>` : ''}
  </div></div>`;
}

/* ---- step 2 ---- */
function stepPrecheck(o) {
  const pc = o.precheck;
  if (!pc) {
    return `<div class="card mt16"><div class="bd">
      <h3 style="margin:0 0 6px;font-size:14px">第 2 步 · 体检</h3>
      <p class="page-sub">平台会先连一次主机，识别系统、检查兼容性、找出会阻断交付的问题。这一步不改任何配置。</p>
      <button class="btn primary" id="btn-pc" onclick="G.runPrecheck()">开始体检</button>
    </div></div>`;
  }
  const s = pc.summary;
  const cls = s.conclusion === 'pass' ? 'ok' : s.conclusion === 'warn' ? 'warn' : 'danger';
  const txt = s.conclusion === 'pass' ? '全部就绪，可以继续。' : s.conclusion === 'warn' ? '可以继续，但有需要你确认的提示。' : '全部主机受阻，请先处理下面的阻断项。';
  return `<div class="card mt16">
    <div class="hd"><h3>第 2 步 · 体检结果</h3><button class="btn sm" onclick="G.runPrecheck()">重新体检</button></div>
    <div class="bd tight">
      <div style="padding:16px 18px"><div class="banner ${cls}"><div><b>${txt}</b><div class="small mt8">通过 ${s.ready} 台 · 受阻 ${s.blocked} 台 · 体检时间 ${esc((pc.checked_at || '').replace('T', ' ').slice(0, 19))}</div></div></div></div>
      <table class="tbl"><thead><tr><th>主机</th><th>系统识别</th><th>连通</th><th>兼容性</th><th>结论</th><th>说明</th></tr></thead><tbody>
      ${pc.hosts.map((h) => `<tr>
        <td><b>${esc(h.hostname)}</b><div class="small muted mono">${esc(h.management_ip)}</div></td>
        <td class="small">${esc(h.os_detected)}</td>
        <td>${h.reachable ? badge('可达', 'b-ok') : badge('不可达', 'b-danger')}</td>
        <td>${compatBadge(h.compat)}</td>
        <td>${h.status === 'blocked' ? badge('受阻', 'b-danger') : badge('就绪', 'b-ok')}</td>
        <td class="small">${h.blockers.length ? h.blockers.map((b) => `<div style="color:#b42318">${esc(b)}</div>`).join('') : ''}${h.warnings.map((w) => `<div style="color:#b54708">${esc(w)}</div>`).join('') || (h.blockers.length ? '' : '<span class="muted">—</span>')}</td>
      </tr>`).join('')}
      </tbody></table>
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="small muted">${s.blocked ? '受阻主机不会进入执行范围，可改用「仅检查」蓝图只做只读巡检。' : ''}</div>
      <div class="btn-row">
        <a class="btn" href="#/orders">返回列表</a>
        <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/3'" ${s.ready === 0 ? 'disabled' : ''}>下一步：选蓝图</button>
      </div>
    </div>
  </div>`;
}

async function runPrecheck() {
  const btn = $('#btn-pc');
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span> 体检中…'; }
  try {
    await api('POST', `/api/v1/delivery-orders/${S.order.id}/precheck`);
    await route();
  } catch (e) { toast(e.message, true); if (btn) { btn.disabled = false; btn.textContent = '开始体检'; } }
}

/* ---- step 3 ---- */
async function stepBlueprint(o) {
  const bps = await api('GET', '/api/v1/blueprints');
  S.bps = bps;
  const assets = await api('GET', '/api/v1/assets');
  const picked = assets.filter((a) => o.precheck && o.precheck.hosts.some((h) => h.asset_id === a.id));
  const anyPending = picked.some((a) => a.compat !== 'verified');
  const rec = anyPending ? 'bp-check-linux' : (o.environment === 'production' || o.environment === 'staging' ? 'bp-hardened-linux' : 'bp-std-linux');

  return `<div class="card mt16">
    <div class="hd"><h3>第 3 步 · 选蓝图</h3><div class="small muted">蓝图是版本化对象，交付单会冻结当前版本</div></div>
    <div class="bd">
      <div class="banner info"><div>平台按你选的主机推荐了 <b>${esc(bpName(rec))}</b>${anyPending ? '：因为其中有兼容性未实测的系统，只能做只读检查' : '。你只需确认，不需要自己研究参数。'}</div></div>
      <div class="host-grid mt16">
        ${bps.map((bp) => `
          <div class="bp-card ${o.blueprint_id === bp.blueprint_id ? 'on' : ''}" onclick="G.pickBlueprint('${esc(bp.blueprint_id)}')">
            ${bp.blueprint_id === rec ? `<span class="tag">${badge('平台推荐', 'b-brand')}</span>` : ''}
            <h4>${esc(bp.name)} ${badge('v' + bp.version, 'b-gray')}</h4>
            <p>${esc(bp.summary)}</p>
            <div class="small muted mt12">共 ${bp.item_count} 项 · 规则库 ${esc(bp.rules_pack)} · ${bp.check_only ? '只读，不修改配置' : '含配置变更'}</div>
          </div>`).join('')}
      </div>
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="small muted">当前选择：<b>${esc(o.blueprint_name)}</b></div>
      <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/4'">下一步：看变更计划</button>
    </div>
  </div>`;
}

async function pickBlueprint(id) {
  if (id === S.order.blueprint_id) return;
  try {
    await api('POST', `/api/v1/delivery-orders/${S.order.id}/blueprint`, { blueprint_id: id });
    await api('POST', `/api/v1/delivery-orders/${S.order.id}/precheck`);
    toast('已切换蓝图，并已按新标准重新体检');
    await route();
  } catch (e) { toast(e.message, true); }
}

/* ---- step 4 ---- */
async function stepPlan(o) {
  if (!o.plan) {
    if (!o.precheck) {
      return `<div class="card mt16"><div class="bd"><div class="banner warn"><div>还没有体检结论，不能生成计划。<a href="#/order/${esc(o.id)}/2">回到第 2 步体检</a></div></div></div></div>`;
    }
    try {
      await api('POST', `/api/v1/delivery-orders/${o.id}/plan`);
      o = await api('GET', `/api/v1/delivery-orders/${o.id}`);
      S.order = o;
    } catch (e) { return `<div class="card mt16"><div class="bd"><div class="banner danger"><div>${esc(e.message)}</div></div></div></div>`; }
  }
  const p = o.plan;
  const st = p.stats;
  const editable = o.status === 'planned';
  const rows = p.hosts.map((h) => `
    <div class="card mt12">
      <div class="hd">
        <h3>${esc(h.hostname)} <span class="small muted">${esc(h.management_ip)} · ${esc(h.os)}</span></h3>
        <div>${h.status === 'blocked' ? badge('未执行（受阻）', 'b-danger') : badge('纳入执行', 'b-ok')}</div>
      </div>
      ${h.status === 'blocked'
        ? `<div class="bd"><div class="banner danger"><div>${esc(h.reason)}</div></div></div>`
        : `<div class="bd tight"><table class="tbl"><thead><tr>
            <th style="width:170px">规则</th><th>当前值 → 目标值</th><th style="width:80px">风险</th><th style="width:110px">执行方式</th><th style="width:90px">需重启</th><th style="width:100px">回滚</th><th style="width:80px"></th>
          </tr></thead><tbody>
          ${h.items.map((i) => `<tr class="${i.skipped ? 'item-skip' : i.action === 'compliant' ? '' : 'item-row changed'}">
            <td><div class="small">${esc(i.code)}</div><div class="small muted">${esc(i.name)}</div></td>
            <td class="small">${i.action === 'compliant' ? `<span class="muted">${esc(i.current)}</span>` : `<div>${esc(i.current)}</div><div style="color:#067647">→ ${esc(i.target)}</div>`}</td>
            <td>${badge(i.risk_label, RISK_BADGE[i.risk])}</td>
            <td>${badge(i.action_label, ACTION_BADGE[i.action] || 'b-gray')}</td>
            <td class="small">${i.requires_restart ? '需重启' : '—'}</td>
            <td class="small">${i.rollback === 'auto' ? badge('自动回滚', 'b-ok') : i.rollback === 'manual' ? badge('人工回滚', 'b-warn') : badge('不可回滚', 'b-danger')}</td>
            <td>${editable && ['auto', 'confirm', 'manual'].includes(i.action) ? `<button class="btn sm ghost" onclick="G.toggleItem('${esc(h.asset_id)}','${esc(i.code)}',${!i.skipped})">${i.skipped ? '恢复' : '跳过'}</button>` : ''}</td>
          </tr>`).join('')}
        </tbody></table></div>`}
    </div>`).join('');

  const forbidden = p.hosts.flatMap((h) => h.items.filter((i) => i.action === 'forbidden'));
  return `<div class="card mt16">
    <div class="hd"><h3>第 4 步 · 风险一页纸</h3><div class="small muted">计划指纹 <span class="mono">${esc(p.digest)}</span> · 快照 ${esc(p.snapshot_ref)}</div></div>
    <div class="bd">
      <div class="summary-tiles">
        ${[['变更项', st.changes], ['已合规', st.compliant], ['仅检查', st.check_only], ['禁止自动执行', st.forbidden], ['需人工处理', st.manual], ['需重启', p.restart_count], ['整体风险', { low: '低', medium: '中', high: '高', critical: '严重' }[p.risk_level]]]
          .map(([k, v]) => `<div class="tile"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('')}
      </div>
      ${forbidden.length ? `<div class="banner warn mt16"><div><b>有 ${forbidden.length} 项被平台禁止自动执行</b>（${forbidden.map((f) => f.code).join('、')}）。内核升级这类操作需要独立维护窗口和人工预案，本平台不会替你按这个按钮。</div></div>` : ''}
      ${p.requires_approval ? `<div class="banner info mt16"><div>本单涉及<b>${p.environment_label}</b>${p.requires_window ? '，需在维护窗口内执行' : ''}，提交后必须由<b>其他人</b>审批通过才能执行。</div></div>` : ''}
    </div>
    ${rows}
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none;margin-top:12px">
      <div class="small muted">${editable ? '可逐条跳过不想改的项，不需要整体执行。' : '计划已提交，不能再修改。'}</div>
      <div class="btn-row">
        <a class="btn" href="#/order/${esc(o.id)}/3">上一步</a>
        ${o.status === 'planned'
          ? `<button class="btn primary" onclick="G.submitApproval()">提交审批</button>`
          : `<button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/5'">下一步</button>`}
      </div>
    </div>
  </div>`;
}

async function toggleItem(assetId, code, skipped) {
  try {
    await api('POST', `/api/v1/delivery-orders/${S.order.id}/plan/toggle`, { asset_id: assetId, code, skipped });
    await route();
  } catch (e) { toast(e.message, true); }
}

async function submitApproval() {
  try {
    const data = await api('POST', `/api/v1/delivery-orders/${S.order.id}/submit`);
    toast(data.approval ? '已提交，等待审批人处理' : '非生产环境，策略免审批，已放行');
    location.hash = `#/order/${S.order.id}/5`;
    await route();
  } catch (e) { toast(e.message, true); }
}

/* ---- step 5 ---- */
function stepApproval(o) {
  const ap = o.approval;
  const p = o.plan || {};
  let inner;
  if (!ap) {
    inner = `<div class="banner ok"><div><b>本单无需审批</b>（${esc(o.environment_label)}按策略免审批，或计划中没有变更项）。可以直接进入执行。</div></div>`;
  } else if (ap.status === 'pending') {
    inner = `
      <div class="banner warn"><div><b>等待审批人处理。</b>审批人需要在「审批中心」确认：改哪些项、影响什么、是否需要重启、能否回滚。${p.requires_window ? '生产环境还需确认维护窗口。' : ''}</div></div>
      <div class="kv mt16">
        <dt>审批单号</dt><dd class="mono">${esc(ap.id)}</dd>
        <dt>申请人</dt><dd>${esc(ap.requested_by_display)}</dd>
        <dt>计划指纹</dt><dd class="mono">${esc(ap.plan_digest)}</dd>
        <dt>当前身份</dt><dd>${esc(S.user.display)}</dd>
      </div>
      <div class="btn-row mt16">
        <a class="btn primary" href="#/approvals">去审批中心处理</a>
        <button class="btn" onclick="route()">刷新状态</button>
        ${S.user.role === 'ops' ? `<button class="btn" onclick="G.switchUser('liyun')">切换到审批人身份（演示）</button>` : ''}
      </div>`;
  } else if (ap.status === 'approved') {
    inner = `<div class="banner ok"><div><b>审批已通过</b> · 审批人 ${esc(ap.decided_by_display)} · ${esc((ap.decided_at || '').replace('T', ' ').slice(0, 19))}
      ${ap.comment ? `<div class="small mt8">意见：${esc(ap.comment)}</div>` : ''}
      ${p.requires_window ? `<div class="small mt8">维护窗口：已确认</div>` : ''}</div></div>`;
  } else {
    inner = `<div class="banner danger"><div><b>审批被驳回</b>${ap.comment ? `：${esc(ap.comment)}` : ''}<div class="small mt8">请回到计划页调整后重新提交。</div></div></div>`;
  }
  const ready = !ap || ap.status === 'approved';
  return `<div class="card mt16">
    <div class="hd"><h3>第 5 步 · 审批</h3><div class="small muted">申请人与审批人不能是同一个人</div></div>
    <div class="bd">${inner}</div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="small muted">${ready ? '已具备执行条件。' : '未通过审批不能执行，接口层同样会拒绝。'}</div>
      <div class="btn-row">
        <a class="btn" href="#/order/${esc(o.id)}/4">上一步</a>
        <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/6'" ${ready ? '' : 'disabled'}>下一步：执行</button>
      </div>
    </div>
  </div>`;
}

/* ---- step 6 ---- */
async function stepExecute(o) {
  if (!o.plan) return `<div class="card mt16"><div class="bd"><div class="banner warn"><div>还没有变更计划。<a href="#/order/${esc(o.id)}/4">回到第 4 步</a></div></div></div></div>`;
  const canRun = S.user.permissions.includes('task.run');
  const t = o.task;
  if (!t) {
    const runnable = o.plan.hosts.filter((h) => h.status === 'change').length;
    return `<div class="card mt16">
      <div class="hd"><h3>第 6 步 · 执行</h3><div class="small muted">仿真执行器：不会对真实主机下发命令</div></div>
      <div class="bd">
        <div class="banner info"><div>将按计划对 <b>${runnable}</b> 台主机执行变更，并发上限 ${o.environment === 'production' ? 2 : 3} 台；单台失败会立即回滚该主机，不影响其它主机。</div></div>
        <label class="row mt16 small" style="cursor:pointer">
          <input type="checkbox" id="inject"> 注入单机故障（演示"失败隔离 + 自动回滚"）
        </label>
        <div class="banner warn mt16"><div>平台不会承诺所有操作都能自动回滚：内核升级、文件系统改动属于"不可回滚"，只能前滚修复。</div></div>
        ${canRun ? '' : `<div class="banner info mt16"><div>当前身份（${esc(S.user.role_label)}）没有执行权限。审批与执行分离：请由运维人员执行。</div></div>`}
      </div>
      <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
        <div class="small muted">急停随时可用，已完成的变更保持完成。</div>
        <div class="btn-row">
          ${canRun ? '' : `<button class="btn" onclick="G.switchUser('zhangwei')">切换为运维身份（演示）</button>`}
          <button class="btn primary" id="btn-run" onclick="G.runExecute()" ${canRun ? '' : 'disabled'}>开始执行</button>
        </div>
      </div>
    </div>`;
  }
  return renderTaskCard(o, t);
}

function renderTaskCard(o, t) {
  const cls = t.status === 'success' ? 'ok' : t.status === 'failed' ? 'bad' : '';
  const label = { running: '执行中', success: '全部成功', partial: '部分成功（失败主机已回滚）', failed: '全部失败', stopped: '已急停' }[t.status] || t.status;
  return `<div class="card mt16" id="task-card">
    <div class="hd"><h3>执行进度</h3><div>${badge(label, t.status === 'success' ? 'b-ok' : t.status === 'partial' ? 'b-warn' : t.status === 'running' ? 'b-brand' : 'b-danger')}</div></div>
    <div class="bd">
      <div class="spread small"><div>${esc(t.current || '')}</div><div class="mono">${t.progress}%</div></div>
      <div class="bar ${cls} mt8"><i style="width:${t.progress}%"></i></div>
      <div class="small muted mt12">任务 ${esc(t.id)} · 并发上限 ${t.concurrency_limit} · 发起人 ${esc(t.created_by)}</div>
      ${t.hosts.map((h) => `
        <div class="card mt12" style="box-shadow:none">
          <div class="hd"><h3 style="font-size:12.8px">${esc(h.hostname)}</h3>
            <div>${badge(HOST_STATUS[h.status] || h.status, h.status === 'success' ? 'b-ok' : h.status === 'failed' ? 'b-danger' : h.status === 'running' ? 'b-brand' : 'b-gray')}${h.rolled_back ? ' ' + badge('已回滚', 'b-warn') : ''}</div></div>
          <div class="bd">
            <ul class="tl">${h.steps.map((s) => `<li><span class="pt ${s.status}"></span><div><span class="nm">${esc(s.name)}</span> <span class="dt">${STEP_STATUS[s.status] || ''}</span><div class="dt">${esc(s.detail || '')}</div></div></li>`).join('')}</ul>
            ${h.error ? `<div class="banner danger mt8"><div>${esc(h.error)}</div></div>` : ''}
          </div>
        </div>`).join('')}
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="small muted">${t.status === 'running' ? '急停后不再下发改动。' : '执行结束，请继续做自动复验。'}</div>
      <div class="btn-row">
        ${t.status === 'running' ? `<button class="btn danger" onclick="G.stopTask()">急停</button>` : ''}
        <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/7'" ${['success', 'partial', 'failed', 'stopped'].includes(t.status) ? '' : 'disabled'}>下一步：复验</button>
      </div>
    </div>
  </div>`;
}

async function runExecute() {
  const btn = $('#btn-run');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> 下发中…';
  try {
    const inject = $('#inject') && $('#inject').checked;
    const data = await api('POST', `/api/v1/delivery-orders/${S.order.id}/execute`, { inject_failure: inject }, {
      headers: { 'Idempotency-Key': `${S.order.id}-${S.order.plan.plan_id}` },
    });
    S.task = data.task;
    await route();
  } catch (e) {
    toast(e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = '开始执行'; }
  }
}

function startPolling(orderId, taskId) {
  if (S.poll) clearInterval(S.poll);
  S.poll = setInterval(async () => {
    try {
      const t = await api('GET', `/api/v1/tasks/${taskId}`);
      S.task = t;
      const card = $('#task-card');
      const fresh = renderTaskCard(S.order, t);
      if (card) card.outerHTML = fresh;
      else if (document.querySelector('.content')) { await route(); }
      if (t.status !== 'running') { clearInterval(S.poll); S.poll = null; await route(); }
    } catch (e) { clearInterval(S.poll); S.poll = null; }
  }, 700);
}

async function stopTask() {
  try {
    await api('POST', `/api/v1/tasks/${S.order.task.id}/stop`);
    toast('急停已下发');
  } catch (e) { toast(e.message, true); }
}

/* ---- step 7 ---- */
async function stepVerify(o) {
  if (!o.task) return `<div class="card mt16"><div class="bd"><div class="banner warn"><div>还没有执行记录。<a href="#/order/${esc(o.id)}/6">回到第 6 步</a></div></div></div></div>`;
  if (o.task.status === 'running') return `<div class="card mt16"><div class="bd"><div class="banner info"><div>任务还在执行，结束后才能复验。</div></div></div></div>`;
  if (!o.verify) {
    return `<div class="card mt16"><div class="bd">
      <h3 style="margin:0 0 6px;font-size:14px">第 7 步 · 自动复验</h3>
      <p class="page-sub">执行成功不等于交付通过。平台会重新读取配置，逐项确认是否真的改到位。</p>
      <button class="btn primary" onclick="G.runVerify()">开始自动复验</button>
    </div></div>`;
  }
  const v = o.verify;
  const cls = v.conclusion === 'pass' ? 'ok' : v.conclusion === 'pass_with_risk' ? 'warn' : 'danger';
  const txt = v.conclusion === 'pass' ? '全部复验通过，可以交付。' : v.conclusion === 'pass_with_risk' ? '复验通过，但仍有遗留风险需要写进交付报告。' : '存在未完成项，不能作为交付通过。';
  const risks = v.hosts.flatMap((h) => h.risky.map((r) => ({ h: h.hostname, ...r })));
  return `<div class="card mt16">
    <div class="hd"><h3>第 7 步 · 复验结论与报告</h3><div class="small muted">报告编号 ${esc(o.report_no || '—')}</div></div>
    <div class="bd">
      <div class="banner ${cls}"><div><b>${txt}</b><div class="small mt8">通过 ${v.summary.pass} 项 · 遗留风险 ${v.summary.risk} 项 · 未完成主机 ${v.summary.pending} 台</div></div></div>
      <table class="tbl mt16"><thead><tr><th>主机</th><th>复验状态</th><th>说明</th></tr></thead><tbody>
      ${v.hosts.map((h) => `<tr><td><b>${esc(h.hostname)}</b></td>
        <td>${h.status === 'verified' ? badge('复验通过', 'b-ok') : h.status === 'blocked' ? badge('未执行（受阻）', 'b-danger') : badge('未通过复验', 'b-warn')}</td>
        <td class="small">${esc(h.reason || '—')}</td></tr>`).join('')}
      </tbody></table>
      ${risks.length ? `<div class="mt16"><div class="small muted">遗留风险（会写进报告）</div>
        <table class="tbl mt8"><thead><tr><th>主机</th><th>规则</th><th>名称</th><th>说明</th></tr></thead><tbody>
        ${risks.map((r) => `<tr><td>${esc(r.h)}</td><td class="mono small">${esc(r.code)}</td><td class="small">${esc(r.name)}</td><td class="small muted">${esc(r.detail)}</td></tr>`).join('')}
        </tbody></table></div>` : ''}
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="small muted">报告内容冻结蓝图与规则库版本，可复现、可签字。</div>
      <div class="btn-row">
        <button class="btn" onclick="G.download('md')">下载 Markdown</button>
        <button class="btn" onclick="G.download('html')">打印版（可存 PDF）</button>
        <a class="btn primary" href="#/orders">完成</a>
      </div>
    </div>
  </div>`;
}

async function runVerify() {
  try {
    const data = await api('POST', `/api/v1/delivery-orders/${S.order.id}/verify`);
    toast('复验完成：' + (data.verify.conclusion === 'pass' ? '全部通过' : '含遗留风险'));
    await route();
  } catch (e) { toast(e.message, true); }
}

async function download(fmt) {
  try {
    const res = await fetch(`/api/v1/delivery-orders/${S.order.id}/report?format=${fmt}`, {
      headers: { Authorization: 'Bearer ' + S.token },
    });
    if (!res.ok) throw new Error('报告生成失败');
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    if (fmt === 'html') { window.open(url, '_blank'); return; }
    const a = document.createElement('a');
    a.href = url;
    a.download = `${S.order.report_no || S.order.id}.md`;
    a.click();
  } catch (e) { toast(e.message, true); }
}

/* ------------------------------------------------------------------ approvals */
async function viewApprovals() {
  const list = await api('GET', '/api/v1/approvals');
  const pending = list.filter((a) => a.status === 'pending');
  const body = `
    <div class="banner ${pending.length ? 'warn' : 'ok'} mt8"><div>${pending.length ? `有 <b>${pending.length}</b> 单等待你确认。请重点看：改哪些项、是否需要重启、能否回滚、是否在维护窗口内。` : '当前没有待审批事项。'}</div></div>
    ${list.length ? list.map((a) => `
      <div class="card mt16">
        <div class="hd"><h3>${esc(a.order_name)} <span class="mono small muted">${esc(a.order_id)}</span></h3>
          <div>${a.status === 'pending' ? badge('待审批', 'b-warn') : a.status === 'approved' ? badge('已通过', 'b-ok') : badge('已驳回', 'b-danger')}</div></div>
        <div class="bd">
          <div class="kv">
            <dt>申请</dt><dd>${esc(a.requested_by_display)} · ${esc((a.created_at || '').replace('T', ' ').slice(0, 19))}</dd>
            <dt>环境</dt><dd>${esc(a.environment_label)} ${a.risk_level ? badge('风险 ' + ({ low: '低', medium: '中', high: '高' }[a.risk_level] || a.risk_level), RISK_BADGE[a.risk_level]) : ''}</dd>
            <dt>主机</dt><dd>${esc((a.hosts || []).join('、'))}</dd>
            <dt>变更规模</dt><dd>${a.stats ? `变更 ${a.stats.changes} 项 · 已合规 ${a.stats.compliant} 项 · 禁止自动执行 ${a.stats.forbidden} 项` : '—'}${a.restart_count ? ` · 需重启 ${a.restart_count} 项` : ''}</dd>
            <dt>计划指纹</dt><dd class="mono">${esc(a.plan_digest || '—')}</dd>
            ${a.decided_by_display ? `<dt>处理人</dt><dd>${esc(a.decided_by_display)}${a.comment ? ` · ${esc(a.comment)}` : ''}</dd>` : ''}
          </div>
          ${a.status === 'pending' ? (S.user.permissions.includes('approval.decide') ? `
            <div class="mt16">
              <label class="row small" style="cursor:pointer"><input type="checkbox" id="win-${esc(a.id)}"> 我确认该操作在已约定的维护窗口内，并已知晓回滚方式</label>
              <input id="cm-${esc(a.id)}" type="text" placeholder="审批意见（可选）" style="width:100%;margin-top:10px">
              <div class="btn-row mt12">
                <button class="btn primary" onclick="G.decide('${esc(a.id)}','approve')">通过并放行</button>
                <button class="btn" onclick="G.decide('${esc(a.id)}','reject')">驳回</button>
                <a class="btn ghost" href="#/order/${esc(a.order_id)}/4">看变更明细</a>
              </div>
            </div>` : `<div class="banner info mt16"><div>当前身份（${esc(S.user.role_label)}）没有审批权限，只能查看。</div></div>`) : ''}
        </div>
      </div>`).join('') : '<div class="card mt16"><div class="empty">还没有审批记录</div></div>'}`;
  $('#app').innerHTML = shell('approvals', '审批中心', '审批不是盖章：你要能回答"改什么、影响什么、能不能退"。', body);
}

async function decide(id, decision) {
  const win = $(`#win-${id}`);
  const cm = $(`#cm-${id}`);
  try {
    await api('POST', `/api/v1/approvals/${id}/decide`, {
      decision,
      window_confirmed: win ? win.checked : false,
      comment: cm ? cm.value : '',
    });
    toast(decision === 'approve' ? '已通过' : '已驳回');
    await route();
  } catch (e) { toast(e.message, true); }
}

/* ------------------------------------------------------------------ tasks */
async function viewTasks() {
  const tasks = await api('GET', '/api/v1/tasks');
  const body = tasks.length ? `<div class="card mt8"><div class="bd tight">
    <table class="tbl"><thead><tr><th>任务</th><th>环境</th><th>状态</th><th style="width:180px">进度</th><th>主机</th><th>发起人</th><th></th></tr></thead><tbody>
    ${tasks.map((t) => {
      const s = t.summary || {};
      const cls = t.status === 'success' ? 'ok' : t.status === 'failed' ? 'bad' : '';
      return `<tr>
        <td><div class="mono small">${esc(t.id)}</div><div class="small muted">${esc((t.created_at || '').replace('T', ' ').slice(0, 19))}</div></td>
        <td>${envBadge(t.environment, (t.environment === 'production' ? '生产环境' : t.environment === 'test' ? '测试环境' : t.environment === 'staging' ? '预生产' : '初始交付'))}</td>
        <td>${badge({ running: '执行中', success: '成功', partial: '部分成功', failed: '失败', stopped: '已急停' }[t.status] || t.status, t.status === 'success' ? 'b-ok' : t.status === 'running' ? 'b-brand' : t.status === 'partial' ? 'b-warn' : 'b-danger')}</td>
        <td><div class="bar ${cls}"><i style="width:${t.progress}%"></i></div></td>
        <td class="small">${s.success ?? 0} 成功 / ${s.failed ?? 0} 失败 / ${s.skipped ?? 0} 跳过</td>
        <td class="small">${esc(t.created_by)}</td>
        <td><a class="btn sm" href="#/order/${esc(t.order_id)}/6">查看</a></td>
      </tr>`;
    }).join('')}
    </tbody></table></div></div>` : '<div class="card mt8"><div class="empty">还没有执行过的任务</div></div>';
  $('#app').innerHTML = shell('tasks', '任务中心', '所有执行都可查、可停、可追到主机与步骤。', body);
}

/* ------------------------------------------------------------------ system */
async function viewSystem() {
  const info = await api('GET', '/api/v1/health/version');
  const chain = await api('GET', '/api/v1/audit-logs/verify');
  const logs = await api('GET', '/api/v1/audit-logs');
  const body = `
    <div class="stats">
      ${Object.entries(info.objects).map(([k, v]) => `<div class="stat"><div class="k">${esc(k)}</div><div class="v" style="font-size:15px;margin-top:8px">${esc(v)}</div></div>`).join('')}
    </div>
    <div class="card mt16">
      <div class="hd"><h3>升级与补丁</h3><div>${badge('无可用介质', 'b-gray')}</div></div>
      <div class="bd">
        <div class="banner info"><div>${esc(info.note)}</div></div>
        <div class="kv mt16">
          <dt>已应用补丁</dt><dd>${info.applied_patches.length ? info.applied_patches.join('、') : '无记录'}</dd>
          <dt>可用更新</dt><dd>${info.available_updates.length ? info.available_updates.join('、') : '无（未接入介质仓库）'}</dd>
          <dt>构建来源</dt><dd class="mono small">${esc(info.build.git_branch)} · ${esc(info.build.build_mode)}</dd>
        </div>
      </div>
    </div>
    <div class="card mt16">
      <div class="hd"><h3>质量门槛状态</h3><div class="small muted">如实显示，不把未跑的测试写成已通过</div></div>
      <div class="bd tight">
        <table class="tbl"><thead><tr><th>门槛</th><th>状态</th></tr></thead><tbody>
        ${info.gates.map((g) => `<tr><td>${esc(g.name)}</td><td>${g.status === 'planned' ? badge('规划中', 'b-gray') : g.status === 'partial' ? badge('部分可运行', 'b-warn') : badge('未执行', 'b-gray')}</td></tr>`).join('')}
        </tbody></table>
      </div>
    </div>
    <div class="card mt16">
      <div class="hd"><h3>审计完整性</h3><div>${chain.ok ? badge('哈希链完整', 'b-ok') : badge('链断裂于 #' + chain.broken_at, 'b-danger')}</div></div>
      <div class="bd">
        <div class="kv">
          <dt>记录数</dt><dd>${chain.entries}</dd>
          <dt>链头哈希</dt><dd class="hash">${esc(chain.head || '—')}</dd>
        </div>
        <div class="small muted mt12">审计只追加，普通管理员无法修改历史记录。任何中间篡改都会导致后续哈希校验失败。</div>
        ${S.user.role === 'admin' ? `<div class="btn-row mt16"><button class="btn danger" onclick="G.reset()">重置演示数据</button></div>` : ''}
      </div>
    </div>
    <div class="card mt16">
      <div class="hd"><h3>最近 20 条审计</h3></div>
      <div class="bd tight">
        <table class="tbl"><thead><tr><th>#</th><th>时间</th><th>操作人</th><th>动作</th><th>对象</th></tr></thead><tbody>
        ${logs.slice(-20).reverse().map((a) => `<tr><td class="mono small">${a.seq}</td><td class="small muted">${esc((a.ts || '').replace('T', ' ').slice(0, 19))}</td><td class="small">${esc(a.actor)}</td><td class="mono small">${esc(a.action)}</td><td class="mono small">${esc(a.target)}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">暂无</td></tr>'}
        </tbody></table>
      </div>
    </div>`;
  $('#app').innerHTML = shell('system', '版本与自检', '自检页回答三件事：我现在是什么版本、能不能升级、升级/回滚的证据在哪。', body);
}

async function resetDemo() {
  if (!confirm('将清空所有交付单、任务与审计记录，只保留演示主机。确定吗？')) return;
  try {
    await api('POST', '/api/v1/demo/reset');
    toast('演示数据已重置');
    location.hash = '#/dashboard';
    await route();
  } catch (e) { toast(e.message, true); }
}

/* ------------------------------------------------------------------ boot */
window.G = {
  login: () => login($('#u').value.trim(), $('#p').value),
  quick,
  logout,
  switchUser,
  filterAssets,
  toggleHost,
  createOrder,
  runPrecheck,
  pickBlueprint,
  toggleItem,
  submitApproval,
  runExecute,
  stopTask,
  runVerify,
  download,
  decide,
  reset: resetDemo,
};

(async function boot() {
  if (!S.token) { renderLogin(); return; }
  await route();
})();
