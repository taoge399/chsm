/* CHSM 控制台（v1.0）
 *
 * 原生 JS + 哈希路由，无构建步骤：现场离线部署时少一个工具链就少一类故障。
 * 约定：
 *  - 所有写请求由 api() 统一带 X-CSRF-Token，服务端按会话校验（双提交）。
 *  - 任何状态变化后重新拉数据再渲染，避免"界面与数据库不一致"。
 *  - 一线人员只看一条主线（交付向导）；规则库/审计/系统属于专家视图。
 */

const S = {
  user: null,
  csrf: null,
  system: null,
  demoPassword: 'demo1234',
  route: '',
  taskTimer: null,
  order: null,
  orderId: null,
  blueprints: null,
  toastTimer: null,
  drawer: null,
};

const ENV_BADGE = { production: 'b-danger', staging: 'b-warn', test: 'b-info', delivery: 'b-brand' };
const ENV_LABEL = { production: '生产环境', staging: '预生产', test: '测试环境', delivery: '初始交付' };
const SEV_BADGE = { low: 'b-gray', medium: 'b-warn', high: 'b-danger', critical: 'b-danger' };
const SEV_LABEL = { low: '低', medium: '中', high: '高', critical: '严重' };
const MODE_BADGE = {
  auto: 'b-ok', confirm: 'b-warn', manual: 'b-warn', check: 'b-info', forbidden: 'b-danger', compliant: 'b-gray',
};
const MODE_LABEL = {
  auto: '自动执行', confirm: '确认后执行', manual: '人工处理', check: '仅检查',
  forbidden: '禁止自动执行', compliant: '已合规',
};
const ORDER_STATUS = {
  draft: ['b-gray', '草稿'], prechecked: ['b-info', '已体检'], planned: ['b-info', '已生成计划'],
  pending_approval: ['b-warn', '待审批'], approved: ['b-ok', '已放行'], executing: ['b-brand', '执行中'],
  executed: ['b-ok', '已执行'], verified: ['b-ok', '已复验'], failed: ['b-danger', '执行失败'],
  rejected: ['b-danger', '已驳回'], cancelled: ['b-gray', '已取消'],
};
const TASK_STATUS = {
  running: ['b-brand', '执行中'], success: ['b-ok', '成功'], partial: ['b-warn', '部分成功'],
  failed: ['b-danger', '失败'], stopped: ['b-gray', '已急停'], interrupted: ['b-danger', '已中断'],
};
const COMPAT = { verified: ['b-ok', '已验证'], pending: ['b-warn', '未验证'], eol: ['b-danger', '已 EOL'] };

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
));
const badge = (text, cls = 'b-gray') => `<span class="badge ${cls}">${esc(text)}</span>`;
const envBadge = (env, label) => badge(label || ENV_LABEL[env] || env, ENV_BADGE[env] || 'b-gray');
const sevBadge = (sev) => badge(SEV_LABEL[sev] || sev, SEV_BADGE[sev] || 'b-gray');
const modeBadge = (mode) => badge(MODE_LABEL[mode] || mode, MODE_BADGE[mode] || 'b-gray');
const orderBadge = (st) => { const [c, t] = ORDER_STATUS[st] || ['b-gray', st]; return badge(t, c); };
const taskBadge = (st) => { const [c, t] = TASK_STATUS[st] || ['b-gray', st]; return badge(t, c); };
const compatBadge = (c) => { const [k, t] = COMPAT[c] || ['b-gray', c]; return badge(t, k); };
const pct = (v) => (v === null || v === undefined ? '—' : `${v}%`);
const fmtTime = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};

function toast(msg, isErr = false, hint = '') {
  const el = $('#toast');
  if (!el) return;
  el.textContent = msg + (hint ? `　·　${hint}` : '');
  el.className = `toast on${isErr ? ' err' : ''}`;
  clearTimeout(S.toastTimer);
  S.toastTimer = setTimeout(() => { el.className = 'toast'; }, isErr ? 6500 : 3200);
}

async function api(method, path, body, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (S.csrf && method !== 'GET') headers['X-CSRF-Token'] = S.csrf;
  Object.assign(headers, opts.headers || {});
  let res;
  try {
    res = await fetch(path, {
      method, headers, credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    throw { message: '无法连接平台服务', hint: '请确认服务是否在运行' };
  }
  let data;
  try { data = await res.json(); } catch (e) { throw { message: `响应格式异常（${res.status}）` }; }
  if (res.status === 401 || data.code === 1002) {
    S.user = null;
    renderLogin('登录已过期，请重新登录');
    throw { silent: true };
  }
  if (data.code !== 0) throw data;
  return data.data;
}

function guard(fn) {
  return (...args) => {
    Promise.resolve()
      .then(() => fn(...args))
      .catch((e) => {
        if (e && e.silent) return;
        toast(e && e.message ? e.message : '操作失败', true, (e && e.hint) || '');
      });
  };
}

/* ------------------------------------------------------------------ 外壳 */

const NAV = [
  { grp: '交付' },
  { id: 'dashboard', t: '工作台', href: '#/dashboard' },
  { id: 'orders', t: '交付任务', href: '#/orders' },
  { id: 'new', t: '新建交付', href: '#/new' },
  { grp: '资产与风险' },
  { id: 'assets', t: '主机资产', href: '#/assets' },
  { id: 'approvals', t: '审批中心', href: '#/approvals' },
  { id: 'tasks', t: '任务中心', href: '#/tasks' },
  { grp: '专家视图' },
  { id: 'rules', t: '规则库', href: '#/rules' },
  { id: 'audit', t: '审计日志', href: '#/audit' },
  { id: 'system', t: '系统与自检', href: '#/system' },
];

function shell(active, title, sub, bodyHTML) {
  const nav = NAV.map((item) => {
    if (item.grp) return `<div class="grp">${esc(item.grp)}</div>`;
    return `<a href="${item.href}" class="${active === item.id ? 'active' : ''}"><span class="dot"></span>${esc(item.t)}</a>`;
  }).join('');
  const sim = S.system && S.system.executor && S.system.executor.simulated
    ? '<span class="badge b-info" title="仿真执行器：不会连接任何真实主机">仿真</span>' : '';
  const demo = S.system && S.system.mode && S.system.mode.demo
    ? '<span class="badge b-warn" title="演示模式：内置账号与演练接口可用">演示</span>' : '';
  $('#app').innerHTML = `
    <div class="shell">
      <aside class="sidebar">
        <div class="brand"><b>CHSM</b><small>云主机初始化与安全管理</small></div>
        <nav class="nav">${nav}</nav>
        <div class="side-foot">
          v${esc((S.system && S.system.platform && S.system.platform.version) || '—')} ·
          ${esc((S.system && S.system.rules_pack && S.system.rules_pack.active) || '无规则包')}<br>
          ${sim}${demo}
        </div>
      </aside>
      <div class="main">
        <header class="topbar">
          <div class="left">${esc(title)}</div>
          <div class="identity">
            <span class="muted small">${esc(S.user ? S.user.display : '')}</span>
            ${badge(S.user ? S.user.role_label : '', 'b-brand')}
            <button class="btn sm ghost" onclick="G.logout()">退出</button>
          </div>
        </header>
        <main class="content">
          ${sub ? `<div class="page-sub">${sub}</div>` : ''}
          ${bodyHTML}
        </main>
      </div>
    </div>
    <div id="drawer-root"></div>`;
  renderDrawer();
}

/* ------------------------------------------------------------------ 登录 */

function renderLogin(msg = '') {
  clearInterval(S.taskTimer);
  document.body.innerHTML = `
    <div id="app"></div>
    <div class="login-wrap">
      <div class="login-card">
        <div class="login-logo"><i></i>CHSM 安全管理平台</div>
        <h1>登录</h1>
        <p class="sub">云主机标准化初始化 · 安全基线 · 可签字交付报告</p>
        ${msg ? `<div class="banner warn" style="margin-bottom:14px"><div>${esc(msg)}</div></div>` : ''}
        <form id="login-form" onsubmit="G.login(event)">
          <label class="small muted">账号</label>
          <input id="username" type="text" autocomplete="username" style="width:100%;margin:6px 0 14px" placeholder="用户名">
          <label class="small muted">口令</label>
          <input id="password" type="password" autocomplete="current-password" style="width:100%;margin:6px 0 18px" placeholder="口令">
          <button class="btn primary" type="submit" id="login-btn" style="width:100%">登录</button>
        </form>
        <div class="demo-accounts">
          <div class="t">演示账号（口令 ${esc(S.demoPassword)}）：点一下即可切换身份</div>
          <button onclick="G.quick('zhangwei')">张伟 · 一线运维（建单、执行）</button>
          <button onclick="G.quick('liyun')">李云 · 安全审批（只审批，不能自己建单）</button>
          <button onclick="G.quick('auditor')">王敏 · 审计员（只读 + 审计导出）</button>
          <button onclick="G.quick('viewer')">赵强 · 只读查看</button>
          <button onclick="G.quick('admin')">管理员（规则 / 自检 / 重置）</button>
        </div>
      </div>
    </div>
    <div id="toast" class="toast"></div>`;
}

async function doLogin(username, password) {
  const btn = $('#login-btn');
  if (btn) { btn.textContent = '登录中…'; btn.disabled = true; }
  try {
    const data = await api('POST', '/api/v1/auth/login', { username, password });
    S.user = data.user;
    S.csrf = data.csrf;
    await bootSystem();
    location.hash = '#/dashboard';
    render();
    toast(`欢迎，${data.user.display}`);
  } catch (e) {
    if (btn) { btn.textContent = '登录'; btn.disabled = false; }
    toast((e && e.message) || '登录失败', true, (e && e.hint) || '');
  }
}

/* ------------------------------------------------------------------ 路由 */

function parseRoute() {
  const hash = location.hash.replace(/^#\/?/, '');
  const parts = hash.split('/').filter(Boolean);
  if (!parts.length) return { name: 'dashboard' };
  if (parts[0] === 'assets' && parts[1]) return { name: 'asset', id: parts[1] };
  if (parts[0] === 'orders' && parts[1]) return { name: 'order', id: parts[1], step: Number(parts[2] || 2) };
  return { name: parts[0] };
}

async function render() {
  clearInterval(S.taskTimer);
  if (!S.user) return renderLogin();
  const r = parseRoute();
  S.route = r.name + (r.id ? `/${r.id}` : '');
  const views = {
    dashboard: viewDashboard, orders: viewOrders, order: viewOrder, new: viewNew,
    assets: viewAssets, asset: viewAsset, approvals: viewApprovals, tasks: viewTasks,
    rules: viewRules, audit: viewAudit, system: viewSystem,
  };
  try {
    await (views[r.name] || viewDashboard)(r);
  } catch (e) {
    if (e && e.silent) return;
    shell(r.name, '页面加载失败', '', `<div class="card"><div class="bd"><div class="banner danger"><div>
      ${esc((e && e.message) || '未知错误')}<br>
      <span class="small">${esc((e && e.hint) || '请刷新重试；如持续失败请到「系统与自检」查看')}</span>
    </div></div></div></div>`);
  }
}

/* ------------------------------------------------------------------ 工作台 */

function distBlock(items) {
  if (!items || !items.length) return '<div class="muted small">暂无数据</div>';
  return items.map((i) => `<div class="row" style="justify-content:space-between;padding:4px 0">
    <span class="small">${esc(i.label || i.key)}</span><span class="small muted">${i.count} 台</span></div>`).join('');
}

async function viewDashboard() {
  const d = await api('GET', '/api/v1/system/dashboard');
  const risk = d.security.top_risk.length
    ? `<table class="tbl"><thead><tr><th>主机</th><th>环境</th><th class="num">不合规</th><th class="num">合规率</th><th></th></tr></thead><tbody>
        ${d.security.top_risk.map((r) => `<tr>
          <td><b>${esc(r.hostname)}</b></td><td>${envBadge(r.environment, r.environment_label)}</td>
          <td class="num">${r.noncompliant}</td><td class="num">${pct(r.rate)}</td>
          <td class="num"><a class="btn sm" href="#/asset/${esc(r.asset_id)}">查看</a></td></tr>`).join('')}
      </tbody></table>`
    : '<div class="empty">暂无风险主机：先做一次体检</div>';
  const activity = d.recent_activity.length
    ? `<ul class="tl">${d.recent_activity.map((a) => `<li>
        <span class="pt ${a.result === 'success' ? 'success' : a.result === 'failure' ? 'failed' : ''}"></span>
        <div><div class="nm">${esc(actionLabel(a.action))}</div>
        <div class="dt">${esc(a.actor)} · ${fmtTime(a.ts)}${a.target ? ' · ' + esc(a.target) : ''}</div></div></li>`).join('')}</ul>`
    : '<div class="empty">暂无活动</div>';

  const body = `
    <h2 class="page-title">工作台</h2>
    <p class="page-sub">一眼看清：纳管了多少主机、合规到什么程度、有什么在等我处理。</p>
    <div class="stats">
      <div class="stat"><div class="k">纳管主机</div><div class="v">${d.assets.total}<small>台</small></div>
        <div class="small muted mt8">在线 ${d.assets.online} · 离线 ${d.assets.offline}</div></div>
      <div class="stat"><div class="k">基线合规率</div><div class="v">${pct(d.security.compliance_rate)}</div>
        <div class="small muted mt8">${d.security.rated_hosts} 台已体检</div></div>
      <div class="stat"><div class="k">待审批</div><div class="v">${d.pending_approvals}<small>单</small></div>
        <div class="small muted mt8"><a href="#/approvals">去审批中心 →</a></div></div>
      <div class="stat"><div class="k">不合规项</div><div class="v">${d.security.noncompliant_items}<small>项</small></div>
        <div class="small muted mt8">含待处理与已豁免</div></div>
    </div>
    <div class="row mt16" style="align-items:stretch;gap:14px">
      <div class="card" style="flex:1 1 320px"><div class="hd"><h3>环境与平台</h3></div>
        <div class="bd"><div class="small muted">按环境</div>${distBlock(d.assets.by_environment)}
          <div class="small muted mt12">按平台</div>${distBlock(d.assets.by_provider)}</div></div>
      <div class="card" style="flex:1 1 320px"><div class="hd"><h3>操作系统</h3></div>
        <div class="bd">${distBlock(d.assets.by_os)}
          <div class="small muted mt12">兼容性未验证 ${d.assets.unverified_compat} 台 · 已 EOL ${d.assets.eol} 台</div></div></div>
      <div class="card" style="flex:1 1 320px"><div class="hd"><h3>最近活动</h3><a class="small" href="#/audit">全部</a></div>
        <div class="bd">${activity}</div></div>
    </div>
    <div class="card mt16"><div class="hd"><h3>风险主机</h3><span class="small muted">按不合规项数排序</span></div>
      <div class="bd tight">${risk}</div></div>`;
  shell('dashboard', '工作台', '', body);
}

function actionLabel(action) {
  const map = {
    'auth.login': '登录', 'auth.logout': '退出', 'order.created': '新建交付单', 'order.precheck': '执行体检',
    'order.plan_built': '生成变更计划', 'approval.requested': '提交审批', 'approval.approved': '审批通过',
    'approval.rejected': '审批驳回', 'task.created': '下发任务', 'task.finished': '任务结束',
    'task.emergency_stop': '急停', 'order.verified': '复验', 'report.generated': '生成报告',
    'asset.created': '新增主机', 'asset.detached': '解除纳管', 'asset.connection_test': '连通性测试',
    'demo.drift': '模拟配置漂移', 'demo.reset': '重置演示数据', 'plan.item_toggled': '调整变更项',
    'asset.updated': '修改主机', 'system.rules_reloaded': '重载规则包', 'asset.trust_host': '登记主机指纹',
    'order.blueprint_changed': '更换蓝图', 'task.host_failed': '单机失败隔离', 'task.interrupted': '任务中断收敛',
    'order.cancelled': '取消交付单', 'auth.login_failed': '登录失败', 'order.auto_approved': '免审批放行',
    'patch.applied': '安装补丁', 'patch.apply_failed': '补丁安装失败', 'patch.rolled_back': '回滚补丁',
    'user.created': '新增账号', 'user.password_changed': '修改口令', 'user.unlocked': '解锁账号',
    'audit.exported': '导出审计', 'system.self_check': '执行自检',
  };
  return map[action] || action;
}

/* ------------------------------------------------------------------ 资产 */

const ASSET_FILTER = { environment: '', provider: '', keyword: '' };

async function viewAssets() {
  const qs = new URLSearchParams(Object.entries(ASSET_FILTER).filter(([, v]) => v)).toString();
  const assets = await api('GET', `/api/v1/assets${qs ? '?' + qs : ''}`);
  const rows = assets.map((a) => {
    const c = a.compliance || {};
    const bar = (c.rate === null || c.rate === undefined)
      ? '<span class="small muted">未体检</span>'
      : `<div class="row" style="gap:8px"><div class="bar" style="width:70px"><i style="width:${c.rate}%"></i></div><span class="small">${c.rate}%</span></div>`;
    return `<tr>
      <td><a href="#/asset/${esc(a.id)}"><b>${esc(a.hostname)}</b></a><div class="small muted mono">${esc(a.management_ip)}</div></td>
      <td>${esc(a.os_label)}<div class="small muted">${esc(a.arch)}</div></td>
      <td>${envBadge(a.environment, a.environment_label)}<div class="small muted">${esc(a.provider_label)}</div></td>
      <td>${badge(a.status === 'online' ? '在线' : a.status === 'offline' ? '离线' : '未知',
        a.status === 'online' ? 'b-ok' : a.status === 'offline' ? 'b-danger' : 'b-gray')}
        ${a.lifecycle === 'eol' ? badge('EOL', 'b-danger') : ''}</td>
      <td>${compatBadge(a.compat)}</td>
      <td>${bar}</td>
      <td class="num"><button class="btn sm" onclick="G.testAsset('${esc(a.id)}')">测连通</button></td>
    </tr>`;
  }).join('');
  const opts = (map, cur) => Object.entries(map)
    .map(([v, l]) => `<option value="${v}"${cur === v ? ' selected' : ''}>${l}</option>`).join('');

  const body = `
    <h2 class="page-title">主机资产</h2>
    <p class="page-sub">纳管云上与云下主机。平台只做软删除，永不删除你的云主机。</p>
    <div class="card"><div class="hd" style="flex-wrap:wrap;gap:10px">
      <div class="row">
        <select onchange="G.filterAsset('environment', this.value)">
          <option value="">全部环境</option>${opts(ENV_LABEL, ASSET_FILTER.environment)}</select>
        <select onchange="G.filterAsset('provider', this.value)">
          <option value="">全部平台</option>${opts({ ctyun: '天翼云', idc: 'IDC', vmware: 'VMware', kvm: 'KVM', other: '其他' }, ASSET_FILTER.provider)}</select>
        <input type="text" id="asset-kw" placeholder="搜索主机名 / IP / 业务" value="${esc(ASSET_FILTER.keyword)}"
               onkeydown="if(event.key==='Enter')G.filterAsset('keyword', this.value)" style="width:190px">
        <button class="btn sm" onclick="G.filterAsset('keyword', document.getElementById('asset-kw').value)">搜索</button>
      </div>
      <div class="row">
        <button class="btn sm" onclick="G.download('/api/v1/assets/import/template')">导入模板</button>
        <button class="btn sm" onclick="G.importAssets()">批量导入</button>
        <button class="btn sm primary" onclick="location.hash='#/new'">新建交付</button>
      </div>
    </div>
    <div class="bd tight">
      ${assets.length ? `<table class="tbl"><thead><tr><th>主机</th><th>系统</th><th>环境 / 平台</th><th>状态</th><th>兼容性</th><th>合规率</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty">没有符合条件的主机</div>'}
    </div></div>`;
  shell('assets', '主机资产', `共 ${assets.length} 台`, body);
}

async function viewAsset(r) {
  const d = await api('GET', `/api/v1/assets/${r.id}`);
  const a = d.asset;
  const findings = d.findings.map((f) => `<tr>
    <td class="mono small">${esc(f.code)}</td>
    <td>${esc(f.name)}<div class="small muted">${esc(f.category_label || '')}</div></td>
    <td>${sevBadge(f.severity)}</td>
    <td>${f.status === 'compliant' ? badge('合规', 'b-ok') : f.status === 'unknown' ? badge('读取失败', 'b-warn') : badge('不合规', 'b-danger')}</td>
    <td class="small">${esc(f.current)}</td>
    <td class="small muted">${esc(f.target)}</td>
    <td>${modeBadge(f.mode)}</td>
  </tr>`).join('');
  const body = `
    <div class="spread"><div>
      <h2 class="page-title">${esc(a.hostname)}</h2>
      <p class="page-sub">${esc(a.management_ip)} · ${esc(a.os_label)} · ${esc(a.provider_label)}</p></div>
      <div class="btn-row">
        <button class="btn" onclick="G.testAsset('${esc(a.id)}')">测试连通性</button>
        <button class="btn primary" onclick="G.createFromAsset('${esc(a.id)}')">用它新建交付</button>
      </div></div>
    <div class="stats">
      <div class="stat"><div class="k">合规率</div><div class="v">${pct(d.summary.rate)}</div>
        <div class="small muted mt8">${d.summary.compliant}/${d.summary.total} 项达标</div></div>
      <div class="stat"><div class="k">环境</div><div class="v" style="font-size:18px">${esc(a.environment_label)}</div>
        <div class="small muted mt8">${a.readonly_protected ? '默认只读保护' : '可变更（仍需审批）'}</div></div>
      <div class="stat"><div class="k">兼容性</div><div class="v" style="font-size:18px">${esc((COMPAT[a.compat] || [0, a.compat])[1])}</div>
        <div class="small muted mt8">规则包 ${esc(d.pack_version)}</div></div>
      <div class="stat"><div class="k">执行通道</div><div class="v" style="font-size:18px">${d.executor === 'simulate' ? '仿真' : 'SSH'}</div>
        <div class="small muted mt8">${d.executor === 'simulate' ? '不连接真实主机' : '真实下发'}</div></div>
    </div>
    <div class="card mt16"><div class="hd"><h3>逐项检查结果</h3><span class="small muted">读取于 ${fmtTime(a.updated_at)}</span></div>
      <div class="bd tight">${findings ? `<table class="tbl"><thead><tr><th>编号</th><th>检查项</th><th>风险</th><th>结论</th><th>当前值</th><th>目标</th><th>处理方式</th></tr></thead><tbody>${findings}</tbody></table>` : '<div class="empty">没有适用规则</div>'}</div></div>`;
  shell('assets', '主机详情', '', body);
}

async function viewNew() {
  const [assets, blueprints] = await Promise.all([api('GET', '/api/v1/assets'), api('GET', '/api/v1/blueprints')]);
  S.blueprints = blueprints;
  const bpMap = Object.fromEntries(blueprints.map((b) => [b.blueprint_id, b]));
  const cards = assets.map((a) => {
    const rec = a.recommended_blueprint;
    return `<label class="host-pick" data-id="${esc(a.id)}">
      <input type="checkbox" value="${esc(a.id)}" onchange="G.toggleHost()">
      <div style="flex:1">
        <div class="hn">${esc(a.hostname)} <span class="small muted mono">${esc(a.management_ip)}</span></div>
        <div class="meta">${esc(a.os_label)} · ${esc(a.environment_label)} · ${esc(a.provider_label)}<br>
          ${compatBadge(a.compat)} ${a.lifecycle === 'eol' ? badge('已 EOL', 'b-danger') : ''}
          ${a.compat === 'pending' ? '<span class="small">（只能只读体检）</span>' : ''}</div>
      </div>
      <span class="badge b-brand">推荐 ${esc((bpMap[rec] || {}).name || rec)}</span>
    </label>`;
  }).join('');
  const body = `
    <h2 class="page-title">新建交付</h2>
    <p class="page-sub">选主机 → 体检 → 选蓝图 → 看风险 → 审批 → 执行 → 复验出报告。中途关掉页面也不会丢进度。</p>
    <div class="card"><div class="hd"><h3>第 1 步 · 选择主机</h3><span class="small muted" id="pick-hint">已选 0 台</span></div>
      <div class="bd"><div class="host-grid">${cards || '<div class="empty">还没有主机：请先在「主机资产」中新增或导入</div>'}</div>
        <div class="row mt16">
          <input id="order-name" type="text" placeholder="交付单名称（可留空自动生成）" style="flex:1 1 260px">
          <select id="order-bp">${blueprints.map((b) => `<option value="${esc(b.blueprint_id)}">${esc(b.name)}（${b.rule_count} 项${b.check_only ? ' · 只读' : ''}）</option>`).join('')}</select>
          <button class="btn primary" onclick="G.createOrder()">创建并开始体检</button>
        </div>
        <div class="banner info mt16"><div>混选多个环境时，交付单按其中最高风险环境处理（生产 &gt; 预生产 &gt; 初始交付 &gt; 测试）。</div></div>
      </div></div>`;
  shell('new', '新建交付', '', body);
  updatePickHint();
}

function updatePickHint() {
  const n = document.querySelectorAll('.host-pick input:checked').length;
  const el = $('#pick-hint');
  if (el) el.textContent = `已选 ${n} 台`;
}

/* ------------------------------------------------------------------ 交付单 */

async function viewOrders() {
  const orders = await api('GET', '/api/v1/orders');
  const rows = orders.map((o) => `<tr>
    <td><a href="#/order/${esc(o.id)}/2"><b>${esc(o.name)}</b></a><div class="small muted mono">${esc(o.id)}</div></td>
    <td>${orderBadge(o.status)}</td>
    <td>${envBadge(o.environment, o.environment_label)}</td>
    <td>${esc(o.blueprint_name)}<div class="small muted">${o.asset_count} 台 · ${esc(o.rules_pack_version)}</div></td>
    <td class="num">${o.changes === null || o.changes === undefined ? '—' : o.changes}</td>
    <td>${o.verify_conclusion
      ? badge({ pass: '全部达标', partial: '有遗留风险', fail: '未达标' }[o.verify_conclusion],
        o.verify_conclusion === 'pass' ? 'b-ok' : o.verify_conclusion === 'partial' ? 'b-warn' : 'b-danger')
      : '<span class="small muted">未复验</span>'}</td>
    <td class="small muted">${esc(o.created_by_display)}<div>${fmtTime(o.created_at)}</div></td>
    <td class="num"><a class="btn sm" href="#/order/${esc(o.id)}/2">打开</a></td>
  </tr>`).join('');
  const body = `
    <div class="spread"><div>
      <h2 class="page-title">交付任务</h2>
      <p class="page-sub">每个交付单是一条可追溯的变更链：体检结论、计划指纹、审批记录、执行日志、复验报告。</p></div>
      <button class="btn primary" onclick="location.hash='#/new'">新建交付</button></div>
    <div class="card"><div class="bd tight">
      ${orders.length ? `<table class="tbl"><thead><tr><th>交付单</th><th>状态</th><th>环境</th><th>蓝图 / 规模</th><th class="num">变更项</th><th>复验</th><th>创建</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty">还没有交付单：点右上角「新建交付」</div>'}
    </div></div>`;
  shell('orders', '交付任务', '', body);
}

const WIZARD = [
  ['选主机', '确认范围'], ['体检', '只读读取现状'], ['蓝图与计划', '当前值→目标值'],
  ['风险确认', '影响与回滚'], ['审批', '职责分离'], ['执行', '分批 + 急停'], ['复验与报告', '出签字件'],
];

function stepper(cur) {
  return `<div class="steps mt12">${WIZARD.map(([t, d], i) => {
    const n = i + 1;
    const cls = n < cur ? 'done' : n === cur ? 'active' : '';
    return `<a class="step ${cls}" href="#/order/${esc(S.orderId)}/${n}">
      <span class="n">${n < cur ? '✓' : n}</span>
      <div><div class="t">${esc(t)}</div><div class="d">${esc(d)}</div></div></a>`;
  }).join('')}</div>`;
}

async function viewOrder(r) {
  const o = await api('GET', `/api/v1/orders/${r.id}`);
  S.order = o;
  S.orderId = o.id;
  if (!S.blueprints) {
    try { S.blueprints = await api('GET', '/api/v1/blueprints'); } catch (e) { S.blueprints = []; }
  }
  const step = Math.min(Math.max(r.step || 2, 1), 7);
  const body = `
    <div class="spread" style="align-items:flex-start">
      <div><h2 class="page-title">${esc(o.name)}</h2>
        <p class="page-sub" style="margin-bottom:0">${esc(o.id)} · ${esc(o.blueprint_name)} ${esc(o.blueprint_version)} · 规则包 ${esc(o.rules_pack_version)}</p></div>
      <div class="btn-row">${orderBadge(o.status)} ${envBadge(o.environment, o.environment_label)}
        ${o.plan ? `<a class="btn sm" href="#/order/${esc(o.id)}/4">风险一页纸</a>` : ''}</div>
    </div>
    ${stepper(step)}
    <div class="mt16" id="step-body">${stepBody(o, step)}</div>`;
  shell('orders', `交付单 ${o.id}`, '', body);
  if (step === 6 && o.task && o.task.status === 'running') startPolling(o.id, o.task.id);
}

function stepBody(o, step) {
  if (step === 1) return stepScope(o);
  if (step === 2) return stepPrecheck(o);
  if (step === 3) return stepPlan(o);
  if (step === 4) return stepRisk(o);
  if (step === 5) return stepApproval(o);
  if (step === 6) return stepExecute(o);
  return stepVerify(o);
}

function stepScope(o) {
  const rows = o.assets.map((a) => `<tr>
    <td><b>${esc(a.hostname)}</b><div class="small muted mono">${esc(a.management_ip)}</div></td>
    <td>${esc(a.os_label)}</td><td>${envBadge(a.environment, a.environment_label)}</td>
    <td>${compatBadge(a.compat)}</td>
    <td>${a.lifecycle === 'eol' ? badge('已 EOL', 'b-danger') : badge('支持中', 'b-ok')}</td></tr>`).join('');
  return `<div class="card"><div class="hd"><h3>第 1 步 · 交付范围</h3>
      <span class="small muted">${o.assets.length} 台 · ${esc(o.environment_label)}</span></div>
    <div class="bd tight"><table class="tbl"><thead><tr><th>主机</th><th>系统</th><th>环境</th><th>兼容性</th><th>生命周期</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <span class="small muted">范围在建单时确定；要调整请新建交付单，保证历史可追溯。</span>
      <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/2'">下一步：体检</button></div></div>`;
}

function stepPrecheck(o) {
  const pre = o.precheck;
  if (!pre) {
    return `<div class="card"><div class="hd"><h3>第 2 步 · 体检（只读）</h3></div>
      <div class="bd">
        <div class="banner info"><div>体检只读取配置与状态，不写任何文件。读不到会明确标「读取失败」，不会当成合规。</div></div>
        <div class="btn-row mt16"><button class="btn primary" onclick="G.runPrecheck()">开始体检</button></div>
      </div></div>`;
  }
  const rows = pre.hosts.map((h) => `<tr>
    <td><b>${esc(h.hostname)}</b><div class="small muted mono">${esc(h.management_ip)}</div></td>
    <td>${esc(h.os)}</td>
    <td>${h.status === 'blocked' ? badge('已隔离', 'b-danger') : badge('可执行', 'b-ok')}</td>
    <td class="num">${h.summary.total}</td><td class="num">${h.summary.compliant}</td>
    <td class="num">${h.summary.noncompliant}</td><td class="num">${pct(h.summary.rate)}</td>
    <td class="small">${h.blockers.map((b) => `<div style="color:var(--danger)">${esc(b)}</div>`).join('')}
      ${h.warnings.map((w) => `<div style="color:var(--warn)">${esc(w)}</div>`).join('')}
      ${h.probe_detail ? `<div class="muted">${esc(h.probe_detail)}</div>` : ''}</td></tr>`).join('');
  const concl = {
    pass: ['ok', '全部主机可执行，且所有检查项已达标'],
    warn: ['warn', '有主机被隔离或存在风险项：可以继续，但请先看右侧原因'],
    blocked: ['danger', '全部主机不可执行：请先解决连通性 / 兼容性问题'],
  }[pre.summary.conclusion] || ['info', ''];
  return `<div class="card"><div class="hd"><h3>第 2 步 · 体检结果</h3>
      <span class="small muted">${fmtTime(pre.checked_at)} · ${pre.executor === 'simulate' ? '仿真读取' : 'SSH 读取'}</span></div>
    <div class="bd"><div class="banner ${concl[0]}"><div>${esc(concl[1])}</div></div></div>
    <div class="bd tight"><table class="tbl"><thead><tr><th>主机</th><th>系统</th><th>结论</th><th class="num">项数</th><th class="num">达标</th><th class="num">不合规</th><th class="num">合规率</th><th>说明</th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <button class="btn" onclick="G.runPrecheck()">重新体检</button>
      <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/3'">下一步：选蓝图与计划</button></div></div>`;
}

function stepPlan(o) {
  const plan = o.plan;
  const bps = S.blueprints || [];
  const picker = `<div class="bd" style="padding-bottom:0"><div class="row" style="gap:10px">
      <select id="bp-select">${bps.map((b) => `<option value="${esc(b.blueprint_id)}"${o.blueprint_id === b.blueprint_id ? ' selected' : ''}>${esc(b.name)}（${b.rule_count} 项${b.check_only ? ' · 只读' : ''}）</option>`).join('')}</select>
      <button class="btn" onclick="G.changeBlueprint()">更换蓝图（会重新体检）</button></div></div>`;
  if (!plan) {
    return `<div class="card"><div class="hd"><h3>第 3 步 · 蓝图与变更计划</h3></div>${picker}
      <div class="bd"><div class="banner info"><div>计划只描述「当前值 → 目标值、影响、是否重启、能否回滚」，本身不执行写操作。生成后才能提交审批。</div></div>
        <div class="btn-row mt16"><button class="btn primary" onclick="G.buildPlan()">生成变更计划</button></div></div></div>`;
  }
  const blocks = plan.hosts.map((h) => {
    if (h.status === 'blocked') {
      return `<div class="card mt16"><div class="hd"><h3>${esc(h.hostname)}</h3>${badge('已隔离', 'b-danger')}</div>
        <div class="bd"><div class="banner danger"><div>${esc(h.reason)}</div></div></div></div>`;
    }
    const rows = h.items.map((i) => `<tr class="item-row${i.skipped ? ' item-skip' : ''}">
      <td class="mono small">${esc(i.code)}</td>
      <td>${esc(i.name)}<div class="small muted">${esc(i.note || '')}</div></td>
      <td>${sevBadge(i.severity)}</td>
      <td class="small">${esc(i.current)}</td>
      <td class="small">${esc(i.target)}</td>
      <td>${modeBadge(i.action)}</td>
      <td class="small">${i.requires_restart ? badge('需重启', 'b-warn') : '否'}</td>
      <td class="small">${i.rollback === 'auto' ? '自动' : i.rollback === 'manual' ? '人工' : '不可'}</td>
      <td class="num">${(i.action === 'auto' || i.action === 'confirm')
        ? `<button class="btn sm" onclick="G.toggleItem('${esc(h.asset_id)}','${esc(i.code)}',${!i.skipped})">${i.skipped ? '恢复' : '跳过'}</button>`
        : '<span class="small muted">—</span>'}</td></tr>`).join('');
    return `<div class="card mt16"><div class="hd">
        <h3>${esc(h.hostname)} <span class="small muted mono">${esc(h.management_ip)}</span></h3>
        <span class="small muted">${esc(h.os)} · ${esc(h.environment_label)}</span></div>
      <div class="bd tight"><table class="tbl"><thead><tr><th>编号</th><th>检查项</th><th>风险</th><th>当前值</th><th>目标</th><th>处理</th><th>重启</th><th>回滚</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
  }).join('');
  return `<div class="card"><div class="hd"><h3>第 3 步 · 变更计划</h3>
      <span class="small muted">${esc(plan.plan_id)} · 指纹 ${esc(plan.digest)}</span></div>
    <div class="bd"><div class="summary-tiles">
      <div class="tile"><div class="k">将变更</div><div class="v">${plan.stats.changes}</div></div>
      <div class="tile"><div class="k">已合规</div><div class="v">${plan.stats.compliant}</div></div>
      <div class="tile"><div class="k">需人工</div><div class="v">${plan.stats.manual}</div></div>
      <div class="tile"><div class="k">禁止自动</div><div class="v">${plan.stats.forbidden}</div></div>
      <div class="tile"><div class="k">涉及重启</div><div class="v">${plan.stats.restart}</div></div>
    </div></div>${blocks}
    <div class="card mt16"><div class="hd" style="border-bottom:none">
      <span class="small muted">跳过某项会改变计划指纹，已发出的审批自动失效。</span>
      <div class="btn-row"><button class="btn" onclick="G.buildPlan()">重新生成</button>
        <button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/4'">下一步：风险确认</button></div></div></div>`;
}

function noPlanCard(o) {
  return `<div class="card"><div class="bd"><div class="banner warn"><div>还没有变更计划。
    <a href="#/order/${esc(o.id)}/3">回到第 3 步生成计划</a></div></div></div></div>`;
}

function stepRisk(o) {
  const plan = o.plan;
  if (!plan) return noPlanCard(o);
  const changes = plan.hosts.flatMap((h) => h.items
    .filter((i) => i.action === 'auto' || i.action === 'confirm').map((i) => ({ ...i, hostname: h.hostname })));
  const forbidden = plan.hosts.flatMap((h) => h.items.filter((i) => i.action === 'forbidden').map((i) => ({ ...i, hostname: h.hostname })));
  const manual = plan.hosts.flatMap((h) => h.items.filter((i) => i.action === 'manual').map((i) => ({ ...i, hostname: h.hostname })));
  const risky = changes.filter((i) => i.severity === 'high' || i.severity === 'critical');
  const pending = o.approval && o.approval.status === 'pending';
  return `<div class="card"><div class="hd"><h3>第 4 步 · 风险一页纸</h3>
      <span class="small muted">审批人只需要看这一页</span></div>
    <div class="bd">
      <div class="banner ${plan.risk_level === 'high' || plan.risk_level === 'critical' ? 'danger' : 'warn'}"><div>
        <b>风险等级：${esc(SEV_LABEL[plan.risk_level] || plan.risk_level)}</b>　
        将变更 <b>${changes.length}</b> 项，涉及 <b>${plan.stats.hosts}</b> 台主机；需重启 <b>${plan.stats.restart}</b> 项；
        不可回滚 <b>${changes.filter((i) => i.rollback === 'none').length}</b> 项。
        ${plan.requires_window ? '<br>该环境要求<b>维护窗口</b>内执行，审批时需勾选确认。' : ''}</div></div>
      <div class="mt16"><div class="small muted">高风险变更（逐条确认）</div>
        ${risky.length ? `<table class="tbl"><thead><tr><th>主机</th><th>编号</th><th>检查项</th><th>变更前 → 目标</th><th>回滚</th><th>影响</th></tr></thead><tbody>
          ${risky.map((i) => `<tr><td>${esc(i.hostname)}</td><td class="mono small">${esc(i.code)}</td><td>${esc(i.name)}</td>
            <td class="small">${esc(i.current)} → <b>${esc(i.target)}</b></td>
            <td class="small">${i.rollback === 'auto' ? '自动' : i.rollback === 'manual' ? '人工' : '不可'}</td>
            <td class="small muted">${esc(i.note || '')}</td></tr>`).join('')}</tbody></table>`
          : '<div class="small muted">无高风险变更</div>'}</div>
      <div class="row mt16" style="align-items:flex-start;gap:14px">
        <div style="flex:1 1 280px"><div class="small muted">需人工处理</div>
          ${manual.length ? manual.map((i) => `<div class="small">· ${esc(i.hostname)} · ${esc(i.name)}</div>`).join('') : '<div class="small muted">无</div>'}</div>
        <div style="flex:1 1 280px"><div class="small muted">平台拒绝自动执行</div>
          ${forbidden.length ? forbidden.map((i) => `<div class="small">· ${esc(i.hostname)} · ${esc(i.name)}</div>`).join('') : '<div class="small muted">无</div>'}</div>
      </div>
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <span class="small muted">${pending ? '已提交审批，等待审批人处理。' : '提交后进入审批：生产环境由他人审批，你不能自己批自己。'}</span>
      ${pending ? '<a class="btn" href="#/approvals">去审批中心</a>'
        : '<button class="btn primary" onclick="G.submitOrder()">提交审批</button>'}
    </div></div>`;
}

function stepApproval(o) {
  const plan = o.plan;
  if (!plan) return noPlanCard(o);
  const ap = o.approval;
  let inner;
  if (!plan.requires_approval) {
    inner = `<div class="banner ok"><div>该环境免审批，提交后可直接执行；审计仍会记录每一步。</div></div>
      <div class="btn-row mt16"><button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/6'">去执行</button></div>`;
  } else if (!ap) {
    inner = `<div class="banner warn"><div>计划尚未提交审批。</div></div>
      <div class="btn-row mt16"><button class="btn primary" onclick="G.submitOrder()">提交审批</button></div>`;
  } else if (ap.status === 'pending') {
    inner = `<div class="banner info"><div><b>等待审批</b>　申请人：${esc(ap.requested_by)}　提交于 ${fmtTime(ap.requested_at)}<br>
      审批有效期至 ${fmtTime(ap.expires_at)}。审批人需${plan.requires_window ? '确认维护窗口并' : ''}核对变更明细后放行。</div></div>
      <div class="btn-row mt16"><a class="btn" href="#/approvals">去审批中心</a></div>
      ${ap.requested_by === (S.user && S.user.username)
        ? '<div class="small muted mt12">你是申请人，按职责分离原则不能审批自己的单。</div>' : ''}`;
  } else if (ap.status === 'approved') {
    inner = `<div class="banner ok"><div><b>已放行</b>　审批人：${esc(ap.approver_id || '—')}　${fmtTime(ap.decided_at)}
      ${ap.window_confirmed ? '（已确认维护窗口）' : ''}${ap.comment ? '<br>意见：' + esc(ap.comment) : ''}</div></div>
      <div class="btn-row mt16"><button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/6'">去执行</button></div>`;
  } else {
    inner = `<div class="banner danger"><div><b>已驳回</b>　${esc(ap.approver_id || '')}　${esc(ap.comment || '')}</div></div>
      <div class="btn-row mt16"><button class="btn" onclick="G.buildPlan()">重新生成计划</button></div>`;
  }
  return `<div class="card"><div class="hd"><h3>第 5 步 · 审批</h3>
      <span class="small muted">状态：${esc(ap ? ap.status : '未提交')}</span></div>
    <div class="bd">${inner}
      <div class="mt16 small muted">计划指纹 ${esc(plan.digest)}　·　审批对象是这份指纹，计划一变审批即失效。</div>
    </div></div>`;
}

function stepExecute(o) {
  const plan = o.plan;
  if (!plan) return noPlanCard(o);
  const t = o.task;
  if (!t) {
    const canRun = o.status === 'approved';
    return `<div class="card"><div class="hd"><h3>第 6 步 · 执行</h3>
        <span class="small muted">并发上限 ${plan.concurrency_limit} 台 · 首批灰度 ${plan.gray_batch} 台</span></div>
      <div class="bd">
        ${canRun ? '' : `<div class="banner warn"><div>当前状态（${esc((ORDER_STATUS[o.status] || [0, o.status])[1])}）不能执行。${o.status === 'pending_approval' ? '请先完成审批。' : ''}</div></div>`}
        <div class="banner info mt12"><div>将对 <b>${plan.hosts.filter((h) => h.status === 'change').length}</b> 台主机执行变更；单台失败立即回滚该主机，不影响其它主机。
          执行前采集快照，涉及 sshd 的变更先跑 sshd -t，通过后才 reload。</div></div>
        <label class="row small mt16" style="cursor:pointer"><input type="checkbox" id="inject"> 注入单机故障（演示失败隔离 + 自动回滚）</label>
        <div class="banner warn mt12"><div>平台不承诺所有操作都能自动回滚：内核升级、文件系统改动属于「不可回滚」，只能前滚修复。</div></div>
      </div>
      <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
        <span class="small muted">急停随时可用：已完成的变更保持完成，未下发的标记为未执行。</span>
        <button class="btn primary" onclick="G.runExecute()"${canRun ? '' : ' disabled'}>开始执行</button></div></div>`;
  }
  return renderTaskCard(o, t);
}

function renderTaskCard(o, t) {
  const hosts = t.hosts.map((h) => `<tr>
    <td><b>${esc(h.hostname)}</b><div class="small muted">${esc(h.asset_id)}</div></td>
    <td>${taskBadge(h.status)}${h.rolled_back ? ' ' + badge('已回滚', 'b-info') : ''}</td>
    <td class="small">${esc(h.error || '')}</td>
    <td style="width:46%"><ul class="tl">${h.steps.map((s) => `<li>
      <span class="pt ${esc(s.status)}"></span>
      <div><div class="nm">${esc(s.name)}</div><div class="dt">${esc(s.detail || '')}${s.created_at ? ' · ' + fmtTime(s.created_at) : ''}</div></div>
    </li>`).join('')}</ul></td></tr>`).join('');
  const done = ['success', 'partial', 'failed', 'stopped', 'interrupted'].indexOf(t.status) >= 0;
  return `<div class="card"><div class="hd"><h3>第 6 步 · 执行</h3>
      <div class="row">${taskBadge(t.status)}<span class="small muted">${esc(t.current_step || '')}</span></div></div>
    <div class="bd">
      <div class="row" style="justify-content:space-between"><span class="small muted">任务 ${esc(t.id)}</span><span class="small">${t.progress}%</span></div>
      <div class="bar ${t.status === 'failed' ? 'bad' : t.status === 'success' ? 'ok' : ''} mt8"><i style="width:${t.progress}%"></i></div>
      <div class="summary-tiles mt16">
        <div class="tile"><div class="k">成功</div><div class="v">${t.summary.success || 0}</div></div>
        <div class="tile"><div class="k">失败</div><div class="v">${t.summary.failed || 0}</div></div>
        <div class="tile"><div class="k">未执行</div><div class="v">${t.summary.skipped || 0}</div></div>
      </div>
    </div>
    <div class="bd tight"><table class="tbl"><thead><tr><th>主机</th><th>状态</th><th>失败原因</th><th>执行步骤</th></tr></thead><tbody>${hosts}</tbody></table></div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="btn-row">
        ${t.status === 'running'
          ? `<button class="btn danger" onclick="G.stopTask('${esc(t.id)}')">急停</button>`
          : `<button class="btn" onclick="G.refreshTask()">刷新</button>`}
        ${done ? `<button class="btn primary" onclick="location.hash='#/order/${esc(o.id)}/7'">下一步：复验</button>` : ''}
      </div>
      <span class="small muted">${done ? '执行结束不等于达标，请继续复验。' : '日志实时刷新中…'}</span>
    </div></div>`;
}

function stepVerify(o) {
  const v = o.verify;
  if (!v) {
    const canVerify = ['executed', 'failed', 'approved', 'verified', 'executing'].indexOf(o.status) >= 0;
    return `<div class="card"><div class="hd"><h3>第 7 步 · 复验与报告</h3></div>
      <div class="bd"><div class="banner info"><div>复验会重新读取主机真实状态，逐项比对目标值。只有复验通过的报告才能作为交付证明。</div></div>
        <div class="btn-row mt16"><button class="btn primary" onclick="G.runVerify()"${canVerify ? '' : ' disabled'}>开始复验</button></div>
        ${canVerify ? '' : '<div class="small muted mt12">当前状态还不能复验：请先执行变更。</div>'}</div></div>`;
  }
  const concl = {
    pass: ['ok', '全部达标'], partial: ['warn', '达标但有遗留风险'], fail: ['danger', '仍有执行后未达标项'],
  }[v.conclusion] || ['info', v.conclusion];
  const bad = v.still_bad.length
    ? `<table class="tbl"><thead><tr><th>主机</th><th>编号</th><th>检查项</th><th>当前值</th><th>目标</th></tr></thead><tbody>
        ${v.still_bad.map((b) => `<tr><td>${esc(b.hostname)}</td><td class="mono small">${esc(b.code)}</td>
          <td>${esc(b.name)}</td><td class="small">${esc(b.current)}</td><td class="small">${esc(b.target)}</td></tr>`).join('')}
      </tbody></table>` : '<div class="small muted">无</div>';
  const residual = v.residual.length
    ? `<table class="tbl"><thead><tr><th>主机</th><th>编号</th><th>检查项</th><th>原因</th><th>当前值</th></tr></thead><tbody>
        ${v.residual.map((b) => `<tr><td>${esc(b.hostname)}</td><td class="mono small">${esc(b.code)}</td>
          <td>${esc(b.name)}</td><td class="small">${esc(b.reason)}</td><td class="small">${esc(b.current)}</td></tr>`).join('')}
      </tbody></table>` : '<div class="small muted">无</div>';
  return `<div class="card"><div class="hd"><h3>第 7 步 · 复验结论</h3>
      <span class="small muted">${fmtTime(v.verified_at)} · ${v.executor === 'simulate' ? '仿真读取' : 'SSH 读取'}</span></div>
    <div class="bd">
      <div class="banner ${concl[0]}"><div><b>${esc(concl[1])}</b>　检查 ${v.summary.total} 项 / 达标 ${v.summary.compliant} 项 /
        执行后仍未达标 ${v.summary.still_bad} 项 / 遗留风险 ${v.summary.residual} 项</div></div>
      <div class="mt16"><div class="small muted">执行后仍未达标（需立即处理）</div>${bad}</div>
      <div class="mt16"><div class="small muted">平台按设计未自动处理（人工或后续变更）</div>${residual}</div>
    </div>
    <div class="hd" style="border-top:1px solid var(--line);border-bottom:none">
      <div class="btn-row">
        <button class="btn" onclick="G.runVerify()">重新复验</button>
        <button class="btn primary" onclick="G.download('/api/v1/orders/${esc(o.id)}/report?format=md')">下载 MD</button>
        <button class="btn" onclick="G.download('/api/v1/orders/${esc(o.id)}/report?format=html')">下载签字版</button>
        <button class="btn" onclick="G.showReport('${esc(o.id)}')">预览报告</button>
      </div>
      <span class="small muted">报告含版本冻结信息与报告指纹</span></div></div>`;
}

/* ------------------------------------------------------------------ 审批 */

async function viewApprovals() {
  const list = await api('GET', '/api/v1/approvals?status=pending');
  const cards = list.map((a) => `<div class="card mt12"><div class="hd">
      <div><h3>${esc(a.order_name || a.order_id)}</h3>
        <div class="small muted">${esc(a.order_id)} · ${esc(a.environment_label)} · 申请人 ${esc(a.requested_by)} · ${fmtTime(a.requested_at)}</div></div>
      <div class="row">${badge(`风险 ${SEV_LABEL[a.risk_level] || a.risk_level || '—'}`,
        (a.risk_level === 'high' || a.risk_level === 'critical') ? 'b-danger' : 'b-warn')}
        ${a.requires_window ? badge('需维护窗口', 'b-warn') : ''}</div></div>
    <div class="bd">
      <div class="summary-tiles">
        <div class="tile"><div class="k">变更项</div><div class="v">${a.changes === null || a.changes === undefined ? '—' : a.changes}</div></div>
        <div class="tile"><div class="k">涉及重启</div><div class="v">${a.restart_count || 0}</div></div>
        <div class="tile"><div class="k">计划指纹</div><div class="v mono" style="font-size:12px">${esc(a.plan_digest)}</div></div>
        <div class="tile"><div class="k">有效期至</div><div class="v" style="font-size:12px">${fmtTime(a.expires_at)}</div></div>
      </div>
      ${a.self ? '<div class="banner warn mt12"><div>这是你自己提交的单，按职责分离原则不能自己审批。</div></div>' : ''}
      ${a.can_decide ? `<div class="mt16">
          <label class="row small" style="cursor:pointer"><input type="checkbox" id="win-${esc(a.id)}"${a.requires_window ? '' : ' checked'}>
            我确认在约定的维护窗口内执行，并已知晓回滚方式${a.requires_window ? '（必勾）' : ''}</label>
          <input id="cm-${esc(a.id)}" type="text" placeholder="审批意见（可选）" style="width:100%;margin-top:10px">
          <div class="btn-row mt12">
            <button class="btn primary" onclick="G.decide('${esc(a.id)}','approve')">通过并放行</button>
            <button class="btn" onclick="G.decide('${esc(a.id)}','reject')">驳回</button>
            <a class="btn ghost" href="#/order/${esc(a.order_id)}/4">看风险一页纸</a>
          </div></div>` : ''}
    </div></div>`).join('');
  const body = `<h2 class="page-title">审批中心</h2>
    <p class="page-sub">审批对象是「计划指纹」。计划被修改后这条审批自动失效，防止批的是 A、执行的是 B。</p>
    ${list.length ? cards : '<div class="card"><div class="empty">没有待审批的交付单</div></div>'}`;
  shell('approvals', '审批中心', '', body);
}

/* ------------------------------------------------------------------ 任务 */

async function viewTasks() {
  const tasks = await api('GET', '/api/v1/tasks');
  const rows = tasks.map((t) => `<tr>
    <td class="mono small">${esc(t.id)}</td>
    <td>${taskBadge(t.status)}</td>
    <td>${envBadge(t.environment)}</td>
    <td style="min-width:170px"><div class="bar"><i style="width:${t.progress}%"></i></div>
      <div class="small muted mt8">${esc(t.current_step || '')}</div></td>
    <td class="small">成功 ${t.summary.success || 0} / 失败 ${t.summary.failed || 0} / 未执行 ${t.summary.skipped || 0}</td>
    <td class="small muted">${esc(t.created_by)}<div>${fmtTime(t.created_at)}</div></td>
    <td class="num"><button class="btn sm" onclick="G.openTask('${esc(t.id)}')">详情</button></td></tr>`).join('');
  const body = `<h2 class="page-title">任务中心</h2>
    <p class="page-sub">所有执行都落在这里：谁发起的、对哪些主机、每一步做了什么、失败是否已回滚。</p>
    <div class="card"><div class="bd tight">
      ${tasks.length ? `<table class="tbl"><thead><tr><th>任务</th><th>状态</th><th>环境</th><th>进度</th><th>结果</th><th>发起</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty">还没有执行记录</div>'}</div></div>`;
  shell('tasks', '任务中心', '', body);
}

/* ------------------------------------------------------------------ 规则库 */

async function viewRules() {
  const d = await api('GET', '/api/v1/rules');
  const rows = d.rules.map((r) => `<tr>
    <td class="mono small">${esc(r.code)}</td>
    <td>${esc(r.name)}<div class="small muted">${esc(r.category_label)}</div></td>
    <td>${sevBadge(r.severity)}</td><td class="small">${esc(r.target)}</td>
    <td>${modeBadge(r.mode)}</td>
    <td class="small">${r.requires_restart ? badge('需重启', 'b-warn') : '—'}</td>
    <td class="small">${r.rollback === 'auto' ? '自动' : r.rollback === 'manual' ? '人工' : '不可'}</td>
    <td class="small muted">${esc((r.applies_to || []).join(' / '))}</td></tr>`).join('');
  const body = `<div class="spread"><div>
      <h2 class="page-title">规则库</h2>
      <p class="page-sub">规则是独立对象：怎么读、怎么改、风险多高、能否回滚都由规则声明；代码只执行白名单动作。</p></div>
      ${S.user && S.user.role === 'admin' ? '<button class="btn" onclick="G.reloadRules()">重新加载规则包</button>' : ''}</div>
    <div class="stats">
      <div class="stat"><div class="k">生效规则包</div><div class="v" style="font-size:18px">${esc(d.pack.active)}</div>
        <div class="small muted mt8">${d.pack.rule_count} 条规则</div></div>
      <div class="stat"><div class="k">校验和</div><div class="v mono" style="font-size:12px;word-break:break-all">${esc((d.pack.checksum || '').slice(0, 20))}…</div>
        <div class="small muted mt8">改规则包会改变校验和</div></div>
      <div class="stat"><div class="k">执行通道</div><div class="v" style="font-size:18px">${d.executor.simulated ? '仿真' : 'SSH'}</div>
        <div class="small muted mt8">${d.executor.simulated ? '不连接真实主机' : '真实下发'}</div></div>
      <div class="stat"><div class="k">校验错误</div><div class="v">${Object.keys(d.pack.errors || {}).length}</div>
        <div class="small muted mt8">坏包会整包拒绝</div></div>
    </div>
    <div class="card mt16"><div class="bd tight"><table class="tbl"><thead><tr><th>编号</th><th>检查项</th><th>风险</th><th>目标</th><th>处理方式</th><th>重启</th><th>回滚</th><th>适用系统</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
  shell('rules', '规则库', '', body);
}

/* ------------------------------------------------------------------ 审计 */

async function viewAudit() {
  const d = await api('GET', '/api/v1/system/audit?limit=200');
  const rows = d.entries.slice().reverse().map((e) => `<tr>
    <td class="small muted">${e.seq}</td><td class="small">${fmtTime(e.ts)}</td>
    <td class="small">${esc(e.actor)}</td>
    <td class="small">${esc(actionLabel(e.action))}${actionLabel(e.action) === e.action ? '' : `<div class="small muted mono">${esc(e.action)}</div>`}</td>
    <td class="small">${esc(e.target || '—')}</td>
    <td>${e.result === 'success' ? badge('成功', 'b-ok') : e.result === 'failure' ? badge('失败', 'b-danger') : badge(e.result, 'b-gray')}</td>
    <td class="hash">${esc((e.hash || '').slice(0, 16))}…</td></tr>`).join('');
  const body = `<div class="spread"><div>
      <h2 class="page-title">审计日志</h2>
      <p class="page-sub">只追加 + 哈希链；数据库触发器禁止改删。链断裂说明有人绕过应用直接改了库。</p></div></div>
    <div class="banner ${d.chain.ok ? 'ok' : 'danger'}"><div>
      链完整性：<b>${d.chain.ok ? '通过' : '断裂'}</b>　记录 ${d.chain.entries} 条　链头
      <span class="hash">${esc((d.chain.head || '').slice(0, 24))}…</span>
      ${d.chain.ok ? '' : `　断裂位置：第 ${d.chain.broken_at} 条`}</div></div>
    <div class="card mt16"><div class="bd tight"><table class="tbl"><thead><tr><th>#</th><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>结果</th><th>哈希</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
  shell('audit', '审计日志', '', body);
}

/* ------------------------------------------------------------------ 系统 */

async function viewSystem() {
  const tasks = [api('GET', '/api/v1/health/version')];
  tasks.push(S.user && S.user.role === 'admin' ? api('GET', '/api/v1/system/self-check') : Promise.resolve(null));
  const [ver, check] = await Promise.all(tasks);
  const p = ver.platform;
  const checks = check ? check.checks.map((c) => `<tr>
    <td>${c.ok === true ? badge('正常', 'b-ok') : c.ok === false ? badge('异常', 'b-danger') : badge('提示', 'b-warn')}</td>
    <td><b>${esc(c.label)}</b></td><td class="small">${esc(c.detail)}</td>
    <td class="small ${c.ok === true ? 'muted' : ''}">${c.ok === true ? '—' : esc(c.hint || '')}</td></tr>`).join('') : '';
  const patches = ver.applied_patches.length
    ? `<table class="tbl"><thead><tr><th>补丁</th><th>类型</th><th>版本</th><th>安装结果</th><th>当前状态</th><th>时间</th></tr></thead><tbody>
        ${ver.applied_patches.map((x) => `<tr><td class="mono small">${esc(x.patch_id)}</td><td>${esc(x.kind)}</td>
        <td>${esc(x.version)}</td><td>${x.result === 'success' ? badge('成功', 'b-ok') : badge(x.result, 'b-danger')}</td>
        <td>${x.state === 'applied' ? badge('生效中', 'b-ok') : x.state === 'rolled_back' ? badge('已回滚', 'b-warn') : badge(x.state || '未知', 'b-gray')}</td>
        <td class="small muted">${fmtTime(x.applied_at)}</td></tr>`).join('')}</tbody></table>`
    : '<div class="empty">还没有应用过补丁（用 scripts/chsmctl.py 构建与安装）</div>';
  const body = `<h2 class="page-title">系统与自检</h2>
    <p class="page-sub">现场排障入口：版本、数据库、规则包、磁盘、备份、执行通道是否正常，一页看完。</p>
    <div class="stats">
      <div class="stat"><div class="k">平台版本</div><div class="v" style="font-size:20px">${esc(p.version)}</div>
        <div class="small muted mt8" title="${esc(p.git_error || '')}">${p.git === false ? '发布包形态 · 无法读取 git 信息'
          : esc(p.build) + (p.tag ? ' · ' + esc(p.tag) : ' · 无 tag') + (p.commit ? ' · 提交 ' + esc(p.commit) : '') + (p.dirty ? ' · 有未提交改动' : '')}</div></div>
      <div class="stat"><div class="k">数据库</div><div class="v" style="font-size:18px">schema v${ver.schema_version}</div>
        <div class="small muted mt8 mono" style="word-break:break-all">${esc(ver.db_path)}</div></div>
      <div class="stat"><div class="k">规则包</div><div class="v" style="font-size:18px">${esc(ver.rules_pack.active || '无')}</div>
        <div class="small muted mt8">${ver.rules_pack.rule_count || 0} 条规则</div></div>
      <div class="stat"><div class="k">执行通道</div><div class="v" style="font-size:18px">${ver.executor.simulated ? '仿真' : 'SSH'}</div>
        <div class="small muted mt8">${ver.executor.simulated ? '不连接真实主机' : '真实下发'}</div></div>
    </div>
    ${check ? `<div class="banner ${check.ok ? 'ok' : 'danger'} mt16"><div>
      自检结论：<b>${check.ok ? '全部通过' : check.errors + ' 个错误'}</b>　${check.warnings} 个提示　${fmtTime(check.checked_at)}</div></div>
      <div class="card mt12"><div class="bd tight"><table class="tbl"><thead><tr><th>状态</th><th>检查项</th><th>详情</th><th>建议</th></tr></thead><tbody>${checks}</tbody></table></div></div>` : ''}
    <div class="card mt16"><div class="hd"><h3>补丁与升级记录</h3><span class="small muted">打补丁必须能校验、能回滚、能审计</span></div>
      <div class="bd tight">${patches}</div></div>
    ${S.user && S.user.role === 'admin' ? `<div class="card mt16"><div class="hd"><h3>维护操作</h3></div>
      <div class="bd"><div class="btn-row">
        <button class="btn" onclick="G.reloadRules()">重新加载规则包</button>
        <button class="btn" onclick="G.download('/api/v1/system/audit?limit=500')">导出审计</button>
        ${S.system && S.system.mode && S.system.mode.demo ? '<button class="btn danger" onclick="G.resetDemo()">重置演示数据</button>' : ''}
      </div><div class="small muted mt12">重置只清空业务数据，审计记录保留（审计禁止删除）。</div></div></div>` : ''}`;
  shell('system', '系统与自检', '', body);
}

/* ------------------------------------------------------------------ 抽屉 */

function renderDrawer() {
  const root = $('#drawer-root');
  if (!root) return;
  if (!S.drawer) { root.innerHTML = ''; return; }
  root.innerHTML = `<div style="position:fixed;inset:0;background:rgba(15,23,42,.35);z-index:60" onclick="G.closeDrawer()">
      <div style="position:absolute;right:0;top:0;bottom:0;width:min(600px,94vw);background:#fff;
        box-shadow:-8px 0 30px rgba(15,23,42,.18);display:flex;flex-direction:column" onclick="event.stopPropagation()">
        <div style="padding:16px 18px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center">
          <b>${esc(S.drawer.title)}</b><button class="btn sm ghost" onclick="G.closeDrawer()">关闭</button></div>
        <div style="padding:18px;overflow:auto;flex:1">${S.drawer.html}</div>
      </div></div>`;
}

/* ------------------------------------------------------------------ 动作 */

const G = {
  login: (e) => { e.preventDefault(); doLogin($('#username').value.trim(), $('#password').value); },
  quick: (u) => doLogin(u, S.demoPassword),
  logout: guard(async () => {
    try { await api('POST', '/api/v1/auth/logout', {}); } catch (e) { /* 已失效也照样退出 */ }
    S.user = null; S.csrf = null; clearInterval(S.taskTimer); renderLogin();
  }),
  toggleHost: () => updatePickHint(),
  filterAsset: (key, value) => { ASSET_FILTER[key] = value; render(); },
  openAsset: (id) => { location.hash = `#/asset/${id}`; },
  testAsset: guard(async (id) => {
    const d = await api('POST', `/api/v1/assets/${id}/test`, {});
    toast(d.reachable ? `连通正常：${d.detail}` : `不可达：${d.detail}`, !d.reachable);
    render();
  }),
  createOrder: guard(async () => {
    const ids = Array.from(document.querySelectorAll('.host-pick input:checked')).map((i) => i.value);
    if (!ids.length) return toast('请先勾选至少一台主机', true);
    const name = $('#order-name').value.trim();
    const o = await api('POST', '/api/v1/orders', { name: name || undefined, asset_ids: ids, blueprint_id: $('#order-bp').value });
    toast('交付单已创建');
    location.hash = `#/order/${o.id}/2`;
    render();
  }),
  createFromAsset: guard(async (id) => {
    const a = await api('GET', `/api/v1/assets/${id}`);
    const bp = a.asset.compat !== 'verified' ? 'bp-check-linux'
      : (a.asset.environment === 'production' || a.asset.environment === 'staging') ? 'bp-hardened-linux' : 'bp-std-linux';
    const o = await api('POST', '/api/v1/orders', { asset_ids: [id], blueprint_id: bp });
    toast('已按推荐蓝图创建交付单');
    location.hash = `#/order/${o.id}/2`;
    render();
  }),
  runPrecheck: guard(async () => {
    await api('POST', `/api/v1/orders/${S.order.id}/precheck`, {});
    toast('体检完成');
    render();
  }),
  buildPlan: guard(async () => {
    await api('POST', `/api/v1/orders/${S.order.id}/plan`, {});
    toast('变更计划已生成');
    location.hash = `#/order/${S.order.id}/3`;
    render();
  }),
  changeBlueprint: guard(async () => {
    await api('POST', `/api/v1/orders/${S.order.id}/blueprint`, { blueprint_id: $('#bp-select').value });
    toast('蓝图已更换，请重新体检');
    location.hash = `#/order/${S.order.id}/2`;
    render();
  }),
  toggleItem: guard(async (assetId, code, skipped) => {
    await api('POST', `/api/v1/orders/${S.order.id}/plan/toggle`, { asset_id: assetId, code, skipped });
    toast(skipped ? '已跳过（计划指纹已更新）' : '已恢复该变更项');
    render();
  }),
  submitOrder: guard(async () => {
    const d = await api('POST', `/api/v1/orders/${S.order.id}/submit`, {});
    toast(d.status === 'pending_approval' ? '已提交审批' : '该环境免审批，已放行');
    location.hash = `#/order/${S.order.id}/5`;
    render();
  }),
  runExecute: guard(async () => {
    const inject = $('#inject') ? $('#inject').checked : false;
    const key = `exec-${S.order.id}-${Date.now()}`;
    const d = await api('POST', `/api/v1/orders/${S.order.id}/execute`, { inject_failure: inject },
      { headers: { 'Idempotency-Key': key } });
    toast('任务已下发');
    startPolling(S.order.id, d.task.id);
    render();
  }),
  stopTask: guard(async (taskId) => {
    await api('POST', `/api/v1/tasks/${taskId}/stop`, {});
    toast('急停已请求：不再下发改动');
    render();
  }),
  refreshTask: guard(async () => { render(); }),
  runVerify: guard(async () => {
    const v = await api('POST', `/api/v1/orders/${S.order.id}/verify`, {});
    toast(v.conclusion === 'pass' ? '复验通过：全部达标'
      : v.conclusion === 'partial' ? '复验完成：达标但有遗留风险' : '复验完成：仍有未达标项', v.conclusion !== 'pass');
    render();
  }),
  decide: guard(async (id, decision) => {
    const win = $(`#win-${id}`);
    const cm = $(`#cm-${id}`);
    await api('POST', `/api/v1/approvals/${id}/decide`, {
      decision, comment: cm ? cm.value : '', window_confirmed: win ? win.checked : false,
    });
    toast(decision === 'approve' ? '已通过并放行' : '已驳回');
    render();
  }),
  openTask: guard(async (id) => {
    const t = await api('GET', `/api/v1/tasks/${id}`);
    S.drawer = {
      title: `任务 ${t.id}`,
      html: `<div class="kv"><dt>状态</dt><dd>${taskBadge(t.status)}</dd>
        <dt>计划</dt><dd class="mono small">${esc(t.plan_id)} · ${esc(t.plan_digest)}</dd>
        <dt>发起</dt><dd>${esc(t.created_by)} · ${fmtTime(t.created_at)}</dd>
        <dt>结果</dt><dd>成功 ${t.summary.success || 0} / 失败 ${t.summary.failed || 0} / 未执行 ${t.summary.skipped || 0}</dd></div>
        ${t.hosts.map((h) => `<div class="mt16"><div class="row" style="justify-content:space-between">
          <b>${esc(h.hostname)}</b>${taskBadge(h.status)}</div>
          ${h.error ? `<div class="small" style="color:var(--danger);margin-top:4px">${esc(h.error)}</div>` : ''}
          <ul class="tl mt8">${h.steps.map((s) => `<li><span class="pt ${esc(s.status)}"></span>
            <div><div class="nm">${esc(s.name)}</div><div class="dt">${esc(s.detail || '')}</div></div></li>`).join('')}</ul></div>`).join('')}`,
    };
    renderDrawer();
  }),
  closeDrawer: () => { S.drawer = null; renderDrawer(); },
  showReport: guard(async (orderId) => {
    const d = await api('GET', `/api/v1/orders/${orderId}/report`);
    S.drawer = {
      title: `报告 ${d.report_no}`,
      html: `<div class="btn-row" style="margin-bottom:12px">
          <a class="btn sm" href="/api/v1/orders/${esc(orderId)}/report?format=md">下载 MD</a>
          <a class="btn sm" href="/api/v1/orders/${esc(orderId)}/report?format=html">下载签字版</a></div>
        <pre style="white-space:pre-wrap;font-size:12px;line-height:1.7">${esc(d.markdown)}</pre>`,
    };
    renderDrawer();
  }),
  download: (path) => { window.location.href = path; },
  importAssets: () => {
    S.drawer = {
      title: '批量导入主机',
      html: `<div class="banner info"><div>先下载模板，按表头填写。逐行校验，失败行会告诉你原因。</div></div>
        <div class="btn-row mt12"><a class="btn sm" href="/api/v1/assets/import/template">下载模板</a></div>
        <div class="mt16"><input type="file" id="csv-file" accept=".csv,text/csv"></div>
        <div class="mt12"><textarea id="csv-text" style="width:100%;height:190px;font-family:monospace;font-size:12px;
          padding:8px;border:1px solid var(--line);border-radius:8px" placeholder="或直接粘贴 CSV 内容"></textarea></div>
        <div class="btn-row mt12"><button class="btn primary" onclick="G.doImport()">开始导入</button></div>
        <div id="import-result" class="mt12"></div>`,
    };
    renderDrawer();
    const input = $('#csv-file');
    input.onchange = () => {
      const f = input.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => { $('#csv-text').value = reader.result; };
      reader.readAsText(f, 'utf-8');
    };
  },
  doImport: guard(async () => {
    const d = await api('POST', '/api/v1/assets/import', { csv: $('#csv-text').value });
    const box = $('#import-result');
    if (box) {
      box.innerHTML = `<div class="banner ${d.failed ? 'warn' : 'ok'}"><div>成功 ${d.created} 台，失败 ${d.failed} 行</div></div>
        ${d.errors.length ? `<ul class="tl mt8">${d.errors.map((e) => `<li><span class="pt failed"></span>
          <div>第 ${e.line} 行 ${esc(e.hostname)}：${esc(e.reason)}</div></li>`).join('')}</ul>` : ''}`;
    }
    toast(`导入完成：成功 ${d.created}，失败 ${d.failed}`);
  }),
  reloadRules: guard(async () => {
    await api('POST', '/api/v1/system/reload-rules', {});
    await bootSystem();
    toast('规则包已重新加载');
    render();
  }),
  resetDemo: guard(async () => {
    if (!confirm('确定重置演示数据？将清空交付单 / 任务 / 审批，审计记录保留。')) return;
    await api('POST', '/api/v1/demo/reset', {});
    toast('演示数据已重置');
    render();
  }),
};
window.G = G;

/* ------------------------------------------------------------------ 轮询与启动 */

function startPolling(orderId, taskId) {
  clearInterval(S.taskTimer);
  S.taskTimer = setInterval(async () => {
    if (S.route !== `order/${orderId}`) { clearInterval(S.taskTimer); return; }
    try {
      const t = await api('GET', `/api/v1/tasks/${taskId}`);
      const holder = $('#step-body');
      if (holder && S.order) holder.innerHTML = renderTaskCard(S.order, t);
      if (['running', 'pending'].indexOf(t.status) < 0) {
        clearInterval(S.taskTimer);
        S.order = await api('GET', `/api/v1/orders/${orderId}`);
      }
    } catch (e) {
      clearInterval(S.taskTimer);
    }
  }, 900);
}

async function bootSystem() {
  try { S.system = await api('GET', '/api/v1/health/version'); } catch (e) { /* 不阻塞界面 */ }
}

async function boot() {
  window.addEventListener('hashchange', () => render());
  try {
    const me = await api('GET', '/api/v1/auth/me');
    S.user = me;
    S.csrf = me.csrf;
    await bootSystem();
    render();
  } catch (e) {
    renderLogin(e && e.message ? e.message : '');
  }
}

boot();
