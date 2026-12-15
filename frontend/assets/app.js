/* CHSM 前端（简化版）：首页 / 主机管理 / 体检与修复 / 安全报告 / 设置 */
const S = {
  user: null, csrf: '', page: 'home', assets: [], bps: [],
  hostId: null, state: null, task: null, poll: null,
  dash: null, report: null, modal: null,
};

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function toast(msg, isErr = false) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = 'toast'; }, 3200);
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

/* ---------------- 路由 ---------------- */

function go(page) {
  S.page = page;
  if (location.hash !== '#/' + page) location.hash = '#/' + page;
  render();
}

function pageFromHash() {
  const m = (location.hash || '').match(/^#\/([a-z]+)/);
  return m ? m[1] : 'home';
}

window.addEventListener('hashchange', () => {
  const p = pageFromHash();
  if (p !== S.page) { S.page = p; render(); }
});

/* ---------------- 外壳 ---------------- */

const NAV = [
  { id: 'home', icon: '&#127968;', label: '首页' },
  { id: 'hosts', icon: '&#128421;', label: '主机管理' },
  { id: 'check', icon: '&#128274;', label: '体检与修复' },
  { id: 'report', icon: '&#128196;', label: '安全报告' },
  { id: 'settings', icon: '&#9881;', label: '设置' },
];
const TITLES = { home: '首页', hosts: '主机管理', check: '体检与修复', report: '安全报告', settings: '设置' };

function shell(inner) {
  const nav = NAV.map((n) =>
    `<a class="${S.page === n.id ? 'active' : ''}" onclick="go('${n.id}')"><span class="ico">${n.icon}</span><span class="txt">${n.label}</span></a>`
  ).join('');
  return `
  <div class="layout">
    <aside class="sidebar">
      <div class="brand">CHSM<small>主机安全体检修复</small></div>
      <nav class="nav">${nav}</nav>
      <div class="side-foot">内部版 · v1.1-slim</div>
    </aside>
    <div class="main">
      <header class="topbar">
        <h1>${esc(TITLES[S.page] || '')}</h1>
        <div class="who">
          <span>${esc(S.user.display || S.user.username)}（${esc(S.user.role_label || S.user.role)}）</span>
          <button class="btn sm" onclick="doLogout()">退出</button>
        </div>
      </header>
      <div class="content" id="content">${inner}</div>
    </div>
  </div>`;
}

function render() {
  const app = document.getElementById('app');
  if (!S.user) { app.innerHTML = loginView(); return; }
  if (S.page === 'home') return renderHome();
  if (S.page === 'hosts') return renderHosts();
  if (S.page === 'check') return renderCheck();
  if (S.page === 'report') return renderReport();
  if (S.page === 'settings') return renderSettings();
  renderHome();
}

function loginView() {
  return `
  <div class="login-wrap">
    <div class="login-card">
      <h1>CHSM</h1>
      <p>主机安全体检与修复</p>
      <div class="login-err" id="loginErr"></div>
      <div class="field"><label>用户名</label><input id="lgUser" autocomplete="username" placeholder="admin"></div>
      <div class="field"><label>口令</label><input id="lgPass" type="password" autocomplete="current-password" placeholder="口令"></div>
      <button class="btn primary" onclick="doLogin()">登录</button>
      <p class="small muted mt16">演示账号：zhangwei / admin / viewer，默认口令 demo1234（生产环境请设 CHSM_DEMO=0）</p>
    </div>
  </div>`;
}

async function doLogin() {
  const u = document.getElementById('lgUser').value.trim();
  const p = document.getElementById('lgPass').value;
  const errEl = document.getElementById('loginErr');
  errEl.textContent = '';
  try {
    await api('POST', '/api/v1/auth/login', { username: u, password: p });
    await refreshMe();
    S.page = pageFromHash() || 'home';
    render();
  } catch (e) {
    errEl.textContent = e.message + (e.hint ? '（' + e.hint + '）' : '');
  }
}

async function doLogout() {
  try { await api('POST', '/api/v1/auth/logout', {}); } catch (_) { /* ignore */ }
  S.user = null; S.csrf = '';
  location.hash = '';
  render();
}

async function refreshMe() {
  try {
    const me = await api('GET', '/api/v1/auth/me');
    S.user = me;
    S.csrf = me.csrf || '';
  } catch (_) { S.user = null; }
}

/* ---------------- 首页 ---------------- */

async function renderHome() {
  const app = document.getElementById('app');
  app.innerHTML = shell('<div class="muted">加载中…</div>');
  let d;
  try { d = await api('GET', '/api/v1/system/dashboard'); S.dash = d; }
  catch (e) { showErr(e); return; }
  const a = d.assets || {}, sec = d.security || {};
  const acts = d.recent_activity || [];
  const actRows = acts.length ? acts.map((x) =>
    `<td class="nowrap small mono">${esc((x.ts || '').slice(0, 19).replace('T', ' '))}</td>
     <td>${esc(x.actor)}</td><td>${esc(x.action)}</td><td>${esc(x.result || '')}</td>`
  ).join('') : '';

  const html = `
    <div class="stats">
      <div class="stat"><div class="num">${a.total ?? '-'}</div><div class="lbl">主机总数</div></div>
      <div class="stat ok"><div class="num">${a.online ?? '-'}</div><div class="lbl">在线</div></div>
      <div class="stat ${(sec.noncompliant_items || 0) > 0 ? 'bad' : 'ok'}"><div class="num">${sec.noncompliant_items ?? '-'}</div><div class="lbl">待处理风险</div></div>
      <div class="stat ${sec.compliance_rate == null ? '' : (sec.compliance_rate >= 80 ? 'ok' : 'warn')}"><div class="num">${sec.compliance_rate == null ? '—' : sec.compliance_rate + '%'}</div><div class="lbl">平均合规率</div></div>
    </div>

    <div class="card mt16">
      <h3>工作流程</h3>
      <div class="flow">
        <div class="flow-item" onclick="go('hosts')"><div class="n">1</div><div class="t">添加主机</div><div class="d">录入或导入主机</div></div>
        <div class="flow-item" onclick="go('hosts')"><div class="n">2</div><div class="t">连通测试</div><div class="d">SSH 可达与指纹登记</div></div>
        <div class="flow-item" onclick="go('check')"><div class="n">3</div><div class="t">一键体检</div><div class="d">按基线规则检查</div></div>
        <div class="flow-item" onclick="go('check')"><div class="n">4</div><div class="t">一键修复</div><div class="d">自动修复可修项</div></div>
        <div class="flow-item" onclick="go('report')"><div class="n">5</div><div class="t">安全报告</div><div class="d">查看 / 导出报告</div></div>
      </div>
      <div class="row mt16">
        <button class="btn success" onclick="go('check')">&#128274; 一键体检</button>
        <button class="btn primary" onclick="go('hosts')">&#128421; 主机管理</button>
        <button class="btn" onclick="go('report')">&#128196; 安全报告</button>
      </div>
    </div>

    <div class="card mt16">
      <h3>风险主机</h3>
      ${(sec.top_risk && sec.top_risk.length) ? `
      <table class="tbl">
        <thead><tr><th>主机</th><th>环境</th><th>未达标项</th><th>合规率</th><th></th></tr></thead>
        <tbody>${sec.top_risk.map((r) =>
          `<tr><td><b>${esc(r.hostname)}</b></td><td>${esc(r.environment_label || r.environment)}</td>
           <td>${r.noncompliant}</td><td>${r.rate == null ? '—' : r.rate + '%'}</td>
           <td class="nowrap"><button class="btn sm" onclick="openCheck('${esc(r.asset_id)}')">去体检</button></td></tr>`
        ).join('')}</tbody>
      </table>` : '<div class="muted small">暂无风险主机。先对主机做一次体检。</div>'}
    </div>

    <div class="card mt16">
      <h3>最近操作</h3>
      ${actRows ? `<table class="tbl"><thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>结果</th></tr></thead><tbody>${actRows}</tbody></table>`
        : '<div class="muted small">暂无操作记录</div>'}
    </div>`;
  app.innerHTML = shell(html);
}

/* ---------------- 主机管理 ---------------- */

async function loadAssets() {
  S.assets = await api('GET', '/api/v1/assets');
}

async function renderHosts() {
  const app = document.getElementById('app');
  app.innerHTML = shell('<div class="muted">加载中…</div>');
  try { await loadAssets(); } catch (e) { showErr(e); return; }

  const rows = S.assets.map((a) => {
    const comp = a.compliance || {};
    const rate = comp.rate;
    return `
    <tr>
      <td><b>${esc(a.hostname)}</b><div class="small muted mono">${esc(a.management_ip)}</div></td>
      <td>${esc(a.os_label)}<div class="small muted">${esc(a.arch || '')}</div></td>
      <td>${esc(a.environment_label)}</td>
      <td>${a.status === 'online' ? '<span class="badge ok">在线</span>' : (a.status === 'offline' ? '<span class="badge err">不可达</span>' : '<span class="badge">未检测</span>')}</td>
      <td>${rate == null ? '<span class="muted">未体检</span>' : `<b>${rate}%</b>${comp.noncompliant ? `<div class="small" style="color:var(--danger)">${comp.noncompliant} 项未达标</div>` : ''}`}</td>
      <td class="nowrap">
        <button class="btn sm primary" onclick="openCheck('${esc(a.id)}')">体检</button>
        <button class="btn sm" onclick="hostAction('${esc(a.id)}','test')">连通测试</button>
        <button class="btn sm" onclick="hostAction('${esc(a.id)}','trust-host')">信任</button>
        <button class="btn sm danger" onclick="hostDelete('${esc(a.id)}','${esc(a.hostname)}')">删除</button>
      </td>
    </tr>`;
  }).join('');

  const html = `
    <div class="row">
      <button class="btn primary" onclick="openHostModal()">+ 新增主机</button>
      <button class="btn" onclick="openImportModal()">批量导入</button>
      <a class="btn" href="/api/v1/assets/import/template" target="_blank">下载 CSV 模板</a>
      <span class="muted small right">共 ${S.assets.length} 台</span>
    </div>
    <div class="card mt12">
      ${S.assets.length ? `
      <table class="tbl">
        <thead><tr><th>主机</th><th>操作系统</th><th>环境</th><th>状态</th><th>合规</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>` : '<div class="muted">还没有主机。点击「新增主机」录入，或批量导入 CSV。</div>'}
    </div>
    <div id="modalRoot"></div>`;
  app.innerHTML = shell(html);
}

function openCheck(assetId) {
  S.hostId = assetId;
  try { localStorage.setItem('chsm_host', assetId); } catch (_) { /* ignore */ }
  S.state = null; S.task = null;
  go('check');
}

async function hostAction(assetId, action) {
  try {
    const r = await api('POST', `/api/v1/assets/${assetId}/${action}`, {});
    toast(action === 'test' ? '连通测试完成' : '已登记主机指纹');
    await renderHosts();
    if (action === 'test') alert(JSON.stringify(r, null, 2));
  } catch (e) { showErr(e); }
}

async function hostDelete(assetId, name) {
  if (!confirm(`确认删除主机「${name}」？`)) return;
  try {
    await api('DELETE', `/api/v1/assets/${assetId}`);
    toast('已删除');
    await renderHosts();
  } catch (e) { showErr(e); }
}

function openHostModal() {
  const html = `
  <div class="mask" id="mask" onclick="if(event.target.id==='mask')closeModal()">
    <div class="modal">
      <h3>新增主机</h3>
      <div class="form-grid">
        <div class="field"><label>主机名 *</label><input id="f_hostname" placeholder="ctyun-test-01"></div>
        <div class="field"><label>管理 IP *</label><input id="f_ip" placeholder="10.0.0.21"></div>
        <div class="field"><label>操作系统名称 *</label><input id="f_os_name" placeholder="Ubuntu / Rocky Linux"></div>
        <div class="field"><label>版本 *</label><input id="f_os_version" placeholder="24.04 / 9.4"></div>
        <div class="field"><label>系统族</label>
          <select id="f_os_family"><option value="debian">debian</option><option value="rhel">rhel</option><option value="openeuler">openeuler</option><option value="kylin">kylin</option><option value="other">other</option></select></div>
        <div class="field"><label>环境</label>
          <select id="f_env"><option value="delivery">初始交付</option><option value="test">测试环境</option><option value="staging">预生产</option><option value="production">生产环境</option></select></div>
        <div class="field"><label>SSH 端口</label><input id="f_port" value="22"></div>
        <div class="field"><label>登录凭据引用</label><input id="f_cred" placeholder="taoge / 密钥名"></div>
        <div class="field"><label>提权方式</label>
          <select id="f_priv"><option value="none">不提权</option><option value="sudo">sudo -n 提权</option></select></div>
        <div class="field"><label>负责人</label><input id="f_owner" placeholder="可选"></div>
      </div>
      <div class="row mt8">
        <button class="btn primary" onclick="submitHost()">保存</button>
        <button class="btn" onclick="closeModal()">取消</button>
      </div>
    </div>
  </div>`;
  document.getElementById('modalRoot').innerHTML = html;
}

function closeModal() {
  const m = document.getElementById('modalRoot');
  if (m) m.innerHTML = '';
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
  try {
    await api('POST', '/api/v1/assets', payload);
    closeModal();
    toast('主机已添加');
    await renderHosts();
  } catch (e) { showErr(e); }
}

function openImportModal() {
  const html = `
  <div class="mask" id="mask" onclick="if(event.target.id==='mask')closeModal()">
    <div class="modal">
      <h3>批量导入（CSV）</h3>
      <div class="field"><label>粘贴 CSV 内容（首行表头；可先下载模板参考）</label>
        <textarea id="f_csv" placeholder="hostname,management_ip,os_name,os_version,environment,os_family,..."></textarea></div>
      <div class="row">
        <button class="btn primary" onclick="submitImport()">导入</button>
        <button class="btn" onclick="closeModal()">取消</button>
      </div>
    </div>
  </div>`;
  document.getElementById('modalRoot').innerHTML = html;
}

async function submitImport() {
  const csv = (document.getElementById('f_csv') || {}).value || '';
  try {
    const r = await api('POST', '/api/v1/assets/import', { csv });
    closeModal();
    toast(`导入完成：新增 ${r.created ?? r.added ?? ''} 台`);
    await renderHosts();
  } catch (e) { showErr(e); }
}

/* ---------------- 体检与修复 ---------------- */

function stopPoll() {
  if (S.poll) { clearInterval(S.poll); S.poll = null; }
}

async function renderCheck() {
  const app = document.getElementById('app');
  app.innerHTML = shell('<div class="muted">加载中…</div>');
  try {
    await loadAssets();
    if (!S.bps.length) S.bps = await api('GET', '/api/v1/blueprints');
  } catch (e) { showErr(e); return; }

  if (!S.hostId) {
    try { S.hostId = localStorage.getItem('chsm_host'); } catch (_) { S.hostId = null; }
  }
  if (!S.assets.some((a) => a.id === S.hostId)) S.hostId = S.assets.length ? S.assets[0].id : null;

  const opts = S.assets.map((a) =>
    `<option value="${esc(a.id)}" ${a.id === S.hostId ? 'selected' : ''}>${esc(a.hostname)}（${esc(a.management_ip)} · ${esc(a.environment_label)}）</option>`
  ).join('');
  const bpOpts = `<option value="">自动（按系统推荐）</option>` + S.bps.map((b) =>
    `<option value="${esc(b.blueprint_id)}">${esc(b.name)}</option>`).join('');

  app.innerHTML = shell(`
    <div class="card">
      <div class="row">
        <div class="field" style="margin:0;min-width:320px"><label>选择主机</label>
          <select id="selHost">${opts || '<option value="">（暂无主机）</option>'}</select></div>
        <div class="field" style="margin:0;min-width:240px"><label>体检蓝图</label>
          <select id="selBp">${bpOpts}</select></div>
        <button class="btn success" id="btnCheck" onclick="doCheck()" ${S.hostId ? '' : 'disabled'}>一键体检</button>
      </div>
    </div>
    <div id="checkBody" class="mt12"></div>
  `);

  const sel = document.getElementById('selHost');
  sel.onchange = () => { S.hostId = sel.value; S.state = null; S.task = null; stopPoll(); loadState(); };
  await loadState();
}

async function loadState() {
  if (!S.hostId) { renderCheckBody(); return; }
  try {
    const st = await api('GET', `/api/v1/assets/${S.hostId}/state`);
    S.state = st;
    const run = st.run;
    S.task = run && run.task ? run.task : null;
    renderCheckBody();
    if (S.task && S.task.status === 'running') startPoll(S.task.id);
  } catch (e) { showErr(e); }
}

function itemBadge(it) {
  if (it.action === 'compliant') return '<span class="badge ok">通过</span>';
  if (it.action === 'auto' || it.action === 'confirm') {
    return it.skipped ? '<span class="badge warn">已跳过</span>' : '<span class="badge err">待修复</span>';
  }
  if (it.action === 'manual') return '<span class="badge warn">需人工</span>';
  if (it.action === 'forbidden') return '<span class="badge warn">禁止自动</span>';
  return '<span class="badge">仅检查</span>';
}

function renderCheckBody() {
  const el = document.getElementById('checkBody');
  if (!el) return;
  const st = S.state;
  if (!st) { el.innerHTML = '<div class="card muted">加载中…</div>'; return; }
  const run = st.run;
  if (!run) {
    el.innerHTML = `<div class="card"><div class="muted">该主机还没有体检记录。点击上方「一键体检」开始。</div></div>`;
    return;
  }
  const plan = run.plan;
  if (!plan) {
    el.innerHTML = `<div class="card"><div class="muted">体检未生成计划（可能被阻断）。</div></div>`;
    return;
  }
  const host = plan.hosts[0] || { items: [] };
  const s = plan.stats || {};
  const items = host.items || [];
  const runStatus = run.status;
  const busy = runStatus === 'executing' || (S.task && S.task.status === 'running');
  const fixable = items.filter((i) => (i.action === 'auto' || i.action === 'confirm') && !i.skipped);

  const itemRows = items.map((it) => {
    const canFix = (it.action === 'auto' || it.action === 'confirm') && !it.skipped;
    const sev = it.severity || '';
    return `
    <tr>
      <td class="nowrap">${itemBadge(it)}</td>
      <td><b>${esc(it.name)}</b>
        <div class="small muted"><span class="mono">${esc(it.code)}</span>${it.category_label ? ' · ' + esc(it.category_label) : ''}${it.requires_restart ? ' · 需重启服务' : ''}</div>
        ${it.note ? `<div class="small muted">${esc(it.note)}</div>` : ''}</td>
      <td class="mono small">${esc(it.current)}</td>
      <td class="mono small">${esc(it.target)}</td>
      <td class="nowrap">${esc(it.action_label)}</td>
      <td class="nowrap">${canFix ? `<button class="btn sm primary" ${busy ? 'disabled' : ''} onclick="doFix(['${esc(it.code)}'])">修复此项</button>` : ''}</td>
    </tr>`;
  }).join('');

  const taskHtml = S.task ? renderTaskHtml(S.task) : '';
  const verify = run.verify;
  const verifyHtml = verify ? `
    <div class="card mt12">
      <h3>复验结果</h3>
      <div class="verdict ${esc(verify.conclusion)}">
        <b>${esc(verify.conclusion_label)}</b>
        <div class="small mt8">检查项 ${verify.summary.total} 项 · 达标 ${verify.summary.compliant} 项 · 执行后仍未达标 ${verify.summary.still_bad} 项 · 遗留风险 ${verify.summary.residual} 项</div>
        ${(verify.still_bad || []).map((r) => `<div class="small" style="color:var(--danger)">仍未达标：${esc(r.code)} ${esc(r.name)}（${esc(r.current)} → ${esc(r.target)}）</div>`).join('')}
        ${(verify.residual || []).map((r) => `<div class="small muted">遗留：${esc(r.code)} ${esc(r.name)} — ${esc(r.reason)}</div>`).join('')}
      </div>
      <div class="small muted mt8">复验时间：${esc((verify.verified_at || '').replace('T', ' ').slice(0, 19))}</div>
    </div>` : '';

  el.innerHTML = `
    <div class="card">
      <div class="row">
        <div><b>${esc(host.hostname || '')}</b>
          <span class="muted small">${esc(host.management_ip || '')} · ${esc(host.os || '')} · ${esc(host.environment_label || '')}</span></div>
        <span class="badge info right">${esc(run.status_label || run.status)}</span>
      </div>
      <div class="row mt8 small muted">
        <span>体检时间：${esc((run.created_at || '').replace('T', ' ').slice(0, 19))}</span>
        <span>蓝图：${esc(run.blueprint_name)} ${esc(run.blueprint_version || '')}</span>
        <span>规则包：${esc(run.rules_pack_version)}</span>
      </div>
      <div class="row mt12">
        <span class="badge ok">通过 ${s.compliant || 0}</span>
        <span class="badge err">待修复 ${(s.changes || 0)}</span>
        <span class="badge warn">需人工 ${s.manual || 0}</span>
        <span class="badge warn">禁止自动 ${s.forbidden || 0}</span>
        <span class="badge">仅检查 ${s.check_only || 0}</span>
      </div>
    </div>

    <div class="card mt12">
      <div class="row">
        <h3 style="margin:0">检查项（${items.length}）</h3>
        <div class="right row">
          <button class="btn success" id="btnFixAll" ${fixable.length && !busy ? '' : 'disabled'}
            onclick="doFix(null)">&#128295; 一键修复（${fixable.length} 项）</button>
          <button class="btn" id="btnVerify" ${busy ? 'disabled' : ''} onclick="doVerify(false)">复验</button>
          <button class="btn" onclick="go('report')">查看报告</button>
        </div>
      </div>
      <table class="tbl mt8">
        <thead><tr><th>状态</th><th>检查项</th><th>当前值</th><th>目标值</th><th>处理方式</th><th></th></tr></thead>
        <tbody>${itemRows}</tbody>
      </table>
    </div>

    <div id="taskPanel">${taskHtml}</div>
    ${verifyHtml}
  `;
}

function renderTaskHtml(t) {
  const host = (t.hosts || [])[0] || {};
  const steps = host.steps || [];
  const stepIcons = { success: '&#9989;', failed: '&#10060;', skipped: '&#9197;', running: '&#128994;', pending: '&#9899;' };
  return `
  <div class="card mt12">
    <div class="row">
      <h3 style="margin:0">修复任务 <span class="mono small muted">${esc(t.id)}</span></h3>
      <span class="badge ${t.status === 'running' ? 'info' : (t.status === 'success' || t.status === 'partial' ? 'ok' : 'err')} right">${esc(t.status)}</span>
    </div>
    <div class="small muted mt8">${esc(t.current_step || '')}${t.progress != null ? ' · 进度 ' + t.progress + '%' : ''}
      ${host.rolled_back ? ' · <b style="color:var(--danger)">已回滚</b>' : ''}</div>
    ${steps.length ? `<ul class="steps">${steps.map((st) =>
      `<li><span class="dot">${stepIcons[st.status] || ''}</span><span>${esc(st.name)}${st.detail ? ' — ' + esc(st.detail) : ''}</span></li>`).join('')}</ul>` : ''}
    ${t.status === 'running' ? `<div class="row mt8"><button class="btn sm danger" onclick="doStop('${esc(t.id)}')">急停</button></div>` : ''}
  </div>`;
}

async function doCheck() {
  if (!S.hostId) return;
  const selBp = document.getElementById('selBp');
  const bp = selBp ? selBp.value : '';
  const btn = document.getElementById('btnCheck');
  if (btn) { btn.disabled = true; btn.textContent = '体检中…'; }
  try {
    const run = await api('POST', `/api/v1/assets/${S.hostId}/check`, bp ? { blueprint_id: bp } : {});
    S.state = { asset: (S.state && S.state.asset) || null, run };
    S.task = run.task || null;
    toast('体检完成');
    renderCheckBody();
  } catch (e) { showErr(e); }
  if (btn) { btn.disabled = false; btn.textContent = '一键体检'; }
}

async function doFix(codes) {
  const run = S.state && S.state.run;
  if (!run) return;
  try {
    const r = await api('POST', `/api/v1/assets/${S.hostId}/fix`, { run_id: run.id, codes });
    S.task = r.task;
    toast('修复任务已下发');
    renderCheckBody();
    if (S.task && S.task.status === 'running') startPoll(S.task.id);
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
      renderCheckBody();
      if (t.status !== 'running') {
        stopPoll();
        toast('修复任务结束：' + t.status);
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
  app.innerHTML = shell('<div class="muted">加载中…</div>');
  try { await loadAssets(); } catch (e) { showErr(e); return; }
  if (!S.hostId) {
    try { S.hostId = localStorage.getItem('chsm_host'); } catch (_) { S.hostId = null; }
  }
  if (!S.assets.some((a) => a.id === S.hostId)) S.hostId = S.assets.length ? S.assets[0].id : null;
  const opts = S.assets.map((a) =>
    `<option value="${esc(a.id)}" ${a.id === S.hostId ? 'selected' : ''}>${esc(a.hostname)}（${esc(a.management_ip)}）</option>`
  ).join('');

  app.innerHTML = shell(`
    <div class="card">
      <div class="row">
        <div class="field" style="margin:0;min-width:320px"><label>选择主机</label>
          <select id="selRepHost">${opts || '<option value="">（暂无主机）</option>'}</select></div>
        <button class="btn primary" id="btnGenRep" onclick="genReport()" ${S.hostId ? '' : 'disabled'}>生成报告</button>
        <span id="repLinks" class="right row"></span>
      </div>
    </div>
    <div id="repBody" class="mt12">
      ${S.report ? '' : '<div class="card muted">选择主机后点击「生成报告」，可查看/导出 HTML 或 Markdown。</div>'}
    </div>
  `);
  const sel = document.getElementById('selRepHost');
  sel.onchange = () => { S.hostId = sel.value; S.report = null; renderReport(); };
  if (S.report) paintReport();
}

async function genReport() {
  if (!S.hostId) return;
  try {
    const data = await api('GET', `/api/v1/assets/${S.hostId}/report?format=json`);
    S.report = data;
    paintReport();
    toast('报告已生成');
  } catch (e) { showErr(e); }
}

function paintReport() {
  const r = S.report;
  if (!r) return;
  const links = document.getElementById('repLinks');
  if (links) links.innerHTML = `
    <a class="btn" target="_blank" href="/api/v1/assets/${esc(S.hostId)}/report?format=html">新窗口打开 HTML</a>
    <a class="btn" download href="/api/v1/assets/${esc(S.hostId)}/report?format=md">下载 Markdown</a>`;
  const body = document.getElementById('repBody');
  if (!body) return;
  body.innerHTML = `
    <div class="card">
      <div class="row">
        <div><b>${esc(r.report_no)}</b></div>
        <span class="small muted right">SHA-256 ${esc(r.sha256 || '')}</span>
      </div>
      <div class="small muted mt8">生成时间：${esc((r.generated_at || '').replace('T', ' ').slice(0, 19))}</div>
    </div>
    <div class="card mt12" style="padding:0;overflow:hidden">
      <iframe style="width:100%;height:820px;border:0" src="/api/v1/assets/${esc(S.hostId)}/report?format=html"></iframe>
    </div>`;
}

/* ---------------- 设置 ---------------- */

async function renderSettings() {
  const app = document.getElementById('app');
  app.innerHTML = shell('<div class="muted">加载中…</div>');
  let ver = null, logs = null, sc = null, users = null;
  try { ver = await api('GET', '/api/v1/health/version'); } catch (_) { /* ignore */ }
  try { logs = await api('GET', '/api/v1/system/audit?limit=50'); } catch (_) { /* ignore */ }
  if (S.user.role === 'admin') {
    try { sc = await api('GET', '/api/v1/system/self-check'); } catch (_) { /* ignore */ }
    try { users = await api('GET', '/api/v1/users'); } catch (_) { /* ignore */ }
  }
  const p = (ver && ver.platform) || {};
  const pack = (ver && ver.rules_pack) || {};
  const ex = (ver && ver.executor) || {};

  const html = `
    <div class="card">
      <h3>当前用户</h3>
      <div class="row">
        <span><b>${esc(S.user.display || S.user.username)}</b> <span class="muted">@${esc(S.user.username)} · ${esc(S.user.role_label || S.user.role)}</span></span>
        <button class="btn sm right" onclick="doLogout()">退出登录</button>
      </div>
      <div class="form-grid mt16">
        <div class="field"><label>原口令</label><input id="pw_old" type="password"></div>
        <div class="field"><label>新口令（至少 8 位）</label><input id="pw_new" type="password"></div>
      </div>
      <button class="btn primary" onclick="changePw()">修改口令</button>
    </div>

    <div class="card mt12">
      <h3>平台信息</h3>
      <table class="tbl">
        <tbody>
          <tr><td class="muted" style="width:160px">平台版本</td><td>${esc(p.version || '-')}${p.commit ? ' <span class="mono small muted">' + esc(p.commit) + '</span>' : ''}</td></tr>
          <tr><td class="muted">数据库 schema</td><td>v${esc(ver ? ver.schema_version : '-')}</td></tr>
          <tr><td class="muted">执行通道</td><td>${ex.simulated ? '<span class="badge warn">仿真（不连接真实主机）</span>' : '<span class="badge ok">SSH 真实执行（' + esc(ex.mode) + '）</span>'}</td></tr>
          <tr><td class="muted">规则包</td><td>${esc(pack.active || '-')} · ${pack.rule_count ?? '-'} 条规则</td></tr>
        </tbody>
      </table>
      ${S.user.role === 'admin' ? `
      <div class="row mt12">
        <button class="btn" onclick="reloadRules()">重新加载规则包</button>
        <button class="btn" onclick="runSelfCheck()">运行系统自检</button>
      </div>
      <div id="selfCheckBox" class="mt12">${sc ? selfCheckHtml(sc) : ''}</div>` : ''}
    </div>

    ${users ? `
    <div class="card mt12">
      <h3>用户</h3>
      <table class="tbl">
        <thead><tr><th>用户名</th><th>显示名</th><th>角色</th><th>最近登录</th></tr></thead>
        <tbody>${users.map((u) => `<tr><td class="mono">${esc(u.username)}</td><td>${esc(u.display)}</td><td>${esc(u.role_label || u.role)}</td><td class="small muted">${esc((u.last_login_at || '—').replace('T', ' ').slice(0, 19))}</td></tr>`).join('')}</tbody>
      </table>
    </div>` : ''}

    <div class="card mt12">
      <h3>操作日志</h3>
      ${logs && logs.entries && logs.entries.length ? `
      <table class="tbl">
        <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>结果</th></tr></thead>
        <tbody>${logs.entries.slice().reverse().map((x) =>
          `<tr><td class="nowrap small mono">${esc((x.ts || '').replace('T', ' ').slice(0, 19))}</td>
           <td>${esc(x.actor)}</td><td>${esc(x.action)}</td><td class="mono small">${esc(x.target || '')}</td><td>${esc(x.result || '')}</td></tr>`).join('')}</tbody>
      </table>` : '<div class="muted small">暂无操作记录</div>'}
    </div>`;
  app.innerHTML = shell(html);
}

function selfCheckHtml(sc) {
  const rows = (sc.checks || []).map((c) => {
    const mark = c.ok === true ? '<span class="badge ok">通过</span>' : (c.ok === false ? '<span class="badge err">失败</span>' : '<span class="badge warn">提示</span>');
    return `<tr><td class="nowrap">${mark}</td><td>${esc(c.label)}</td><td class="small">${esc(c.detail || '')}${c.hint && c.ok !== true ? '<div class="muted">建议：' + esc(c.hint) + '</div>' : ''}</td></tr>`;
  }).join('');
  return `<div class="small">自检：${sc.errors} 个错误 / ${sc.warnings} 个提示</div>
    <table class="tbl mt8"><tbody>${rows}</tbody></table>`;
}

async function changePw() {
  const o = document.getElementById('pw_old').value;
  const n = document.getElementById('pw_new').value;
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
    renderSettings();
  } catch (e) { showErr(e); }
}

async function runSelfCheck() {
  try {
    const sc = await api('GET', '/api/v1/system/self-check');
    const box = document.getElementById('selfCheckBox');
    if (box) box.innerHTML = selfCheckHtml(sc);
    toast(sc.ok ? '自检通过' : `自检发现 ${sc.errors} 个错误`);
  } catch (e) { showErr(e); }
}

/* ---------------- 启动 ---------------- */

(async function boot() {
  await refreshMe();
  S.page = pageFromHash();
  render();
})();
