(() => {
  'use strict';
  const BASE = (() => {
    const path = window.location.pathname;
    const loginSuffix = /\/(?:login|password-change)\/?$/;
    if (loginSuffix.test(path)) return path.replace(loginSuffix, '/');
    return path.endsWith('/') ? path : `${path}/`;
  })();
  const ERROR_RE = /error|exception|failed|failure|traceback|fatal|panic|critical/i;
  let csrfToken = '';
  let services = [];
  let autostartCandidates = [];
  let activeTab = 'overview';
  let normalTimer = null;
  let mainRefresh = null;
  let overviewDiagnostics = null;
  let performanceTimer = null;
  let historyTimer = null;
  let currentLogService = '';
  let fullLogHtml = '';
  let telegramEnabled = false;
  let managementServiceId = 'vpsops';
  let securityLoading = false;
  let programTrafficItems = [];
  let lastHost = null;
  const series = {cpu: [], memory: [], network: []};

  const byId = id => document.getElementById(id);
  const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  }[char]));
  const fmtBytes = value => {
    if (value === null || value === undefined) return '—';
    const units = ['B','KB','MB','GB','TB'];
    let number = Number(value), index = 0;
    if (!Number.isFinite(number)) return '—';
    while (number >= 1024 && index < units.length - 1) { number /= 1024; index += 1; }
    const formatted = number >= 100 || index === 0 ? number.toFixed(0) : number.toFixed(1);
    return `${formatted.replace(/\.0$/, '')} ${units[index]}`;
  };
  const numeric = value => {
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
  };
  const trimNumber = (value, digits = 2) => {
    const number = Number(value);
    if (!Number.isFinite(number)) return '—';
    const fixed = number.toFixed(digits);
    return digits === 0 ? fixed : fixed.replace(/\.?0+$/, '');
  };
  const fmtPercent = value => {
    const number = numeric(value);
    return number === null ? '—' : `${trimNumber(number, 1)}%`;
  };
  const fmtCores = value => {
    const number = numeric(value);
    return number === null ? '—' : `${trimNumber(number / 100, 2)} 核`;
  };
  const capacityFree = (total, used, explicitFree) => {
    const free = numeric(explicitFree);
    if (free !== null) return Math.max(0, free);
    const totalNumber = numeric(total), usedNumber = numeric(used);
    return totalNumber !== null && usedNumber !== null ? Math.max(0, totalNumber - usedNumber) : null;
  };
  const cpuHostPercent = (cpuPercent, cpuCount) => {
    const percent = numeric(cpuPercent), count = numeric(cpuCount);
    return percent !== null && count !== null && count > 0 ? percent / count : null;
  };
  const cpuResourceText = (cpuPercent, cpuCount) => {
    const raw = numeric(cpuPercent);
    if (raw === null) return '—';
    const hostPercent = cpuHostPercent(raw, cpuCount);
    return `${fmtCores(raw)}${hostPercent === null ? '（多核累计）' : `（整机 ${fmtPercent(hostPercent)}）`}`;
  };
  const cpuResourceCell = (cpuPercent, cpuCount) => {
    const raw = numeric(cpuPercent);
    if (raw === null) return '<div class="resource-cell"><strong>—</strong></div>';
    const hostPercent = cpuHostPercent(raw, cpuCount);
    const note = hostPercent === null ? '多核累计 · 1 核 = 100%' : `整机 ${fmtPercent(hostPercent)} · 1 核 = 100%`;
    return `<div class="resource-cell" title="原始 CPU：${fmtPercent(raw)}（1 核 = 100%）"><strong>${fmtCores(raw)}</strong><small>${note}</small></div>`;
  };
  const fmtDuration = seconds => {
    seconds = Math.max(0, Number(seconds || 0));
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    if (days) return `${days}天 ${hours}小时`;
    if (hours) return `${hours}小时 ${minutes}分`;
    return `${minutes}分`;
  };
  const fmtTime = value => value ? new Date(value).toLocaleString('zh-CN', {hour12:false}) : '—';
  const boolState = (label, value, neutral = false) =>
    `<span class="state ${neutral ? 'neutral' : value ? 'ok' : 'bad'}">${escapeHtml(label)} ${value ? '是' : '否'}</span>`;
  const ACTION_LABELS = {start:'启动', stop:'临时停止', retire:'持久停用', resume:'恢复并启动', restart:'重启', enable:'开启自启', disable:'关闭自启'};
  const ALIGNMENT_LABELS = {
    consistent: '一致',
    expected_running_but_stopped: '该跑没跑',
    unexpectedly_active: '不该跑却跑着',
    undeclared: '未声明',
    unknown: '实际态未知'
  };
  const RISK_LABELS = {readonly:'只读服务', product_write:'产品写入', trading_write:'交易写入'};
  const EXPOSURE_LABELS = {public:'公网入口', private:'仅内部', internal:'仅内部'};

  function declaredRuntimeText(service) {
    if (service.runtime_expected_state === 'active') return '应运行';
    if (service.runtime_expected_state === 'stopped') return '声明停用';
    return '未声明';
  }

  function actualRuntimeText(service) {
    if (service.systemd?.query_ok === false) return '未知';
    return service.active ? '运行中' : '已停止';
  }

  function runtimeAlignment(service) {
    const code = service.state_alignment;
    if (code && ALIGNMENT_LABELS[code]) return {code, label: ALIGNMENT_LABELS[code]};
    if (service.systemd?.query_ok === false) return {code:'unknown', label:ALIGNMENT_LABELS.unknown};
    if (service.runtime_expected_state === 'active' && !service.active) return {code:'expected_running_but_stopped', label:ALIGNMENT_LABELS.expected_running_but_stopped};
    if (service.runtime_expected_state === 'stopped' && service.active) return {code:'unexpectedly_active', label:ALIGNMENT_LABELS.unexpectedly_active};
    if (!service.runtime_expected_state) return {code:'undeclared', label:ALIGNMENT_LABELS.undeclared};
    return {code:'consistent', label:ALIGNMENT_LABELS.consistent};
  }

  function runtimeState(label, value, className = 'neutral') {
    return `<span class="state ${className}">${escapeHtml(label)} ${escapeHtml(value)}</span>`;
  }

  async function request(path, options = {}) {
    const headers = {'Accept': 'application/json', ...(options.headers || {})};
    if (options.method && options.method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      headers['X-CSRF-Token'] = csrfToken;
    }
    const response = await fetch(`${BASE}${path.replace(/^\//, '')}`, {
      cache: 'no-store',
      credentials: 'same-origin',
      ...options,
      headers
    });
    const payload = await response.json().catch(() => ({}));
    if (response.status === 401 && !location.pathname.endsWith('/login')) {
      location.replace(`${BASE}login`);
      throw new Error('登录已失效');
    }
    if (!response.ok || payload.ok === false) {
      throw new Error(payload?.error?.message || `请求失败 (${response.status})`);
    }
    return payload.data ?? payload;
  }

  function toast(message, error = false) {
    const element = byId('toast');
    if (!element) return;
    element.textContent = message;
    element.classList.toggle('error', error);
    element.classList.add('show');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => element.classList.remove('show'), 2600);
  }

  async function initSession() {
    const response = await fetch(`${BASE}api/session`, {cache:'no-store', credentials:'same-origin'});
    const payload = await response.json();
    csrfToken = payload.csrf_token;
    managementServiceId = payload.management_service_id || managementServiceId;
    return payload;
  }

  async function initLogin() {
    const session = await initSession();
    if (session.authenticated) {
      location.replace(session.password_change_required ? `${BASE}password-change` : BASE);
      return;
    }
    byId('login-form').addEventListener('submit', async event => {
      event.preventDefault();
      const error = byId('login-error');
      error.textContent = '';
      const button = event.currentTarget.querySelector('button');
      button.disabled = true;
      try {
        const result = await request('api/login', {
          method: 'POST',
          body: JSON.stringify({password: byId('password').value})
        });
        csrfToken = result.csrf_token;
        byId('password').value = '';
        location.replace(result.password_change_required ? `${BASE}password-change` : BASE);
      } catch (exception) {
        error.textContent = exception.message;
      } finally {
        button.disabled = false;
      }
    });
  }

  async function initPasswordChange() {
    const session = await initSession();
    if (!session.authenticated) {
      location.replace(`${BASE}login`);
      return;
    }
    if (!session.password_change_required) {
      location.replace(BASE);
      return;
    }
    const form = byId('password-change-form');
    const error = byId('password-change-error');
    form.addEventListener('submit', async event => {
      event.preventDefault();
      error.textContent = '';
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      try {
        const result = await request('api/password', {
          method: 'POST',
          body: JSON.stringify({
            current_password: byId('current-password').value,
            new_password: byId('new-password').value,
            confirm_password: byId('confirm-password').value
          })
        });
        csrfToken = result.csrf_token;
        form.reset();
        location.replace(BASE);
      } catch (exception) {
        error.textContent = exception.message;
      } finally {
        button.disabled = false;
      }
    });
    byId('password-logout-button').addEventListener('click', async () => {
      try { await request('api/logout', {method:'POST', body:'{}'}); } finally { location.replace(`${BASE}login`); }
    });
  }

  function metric(label, value, note = '') {
    return `<article class="metric-card"><span class="label">${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong><small title="${escapeHtml(note)}">${escapeHtml(note)}</small></article>`;
  }

  function initOverviewNotice() {
    byId('smart-summary').insertAdjacentHTML('afterend', '<p id="summary-guidance" class="summary-guidance" aria-live="polite">正在读取服务和系统任务状态。</p>');
    const badge = byId('summary-badge');
    badge.insertAdjacentHTML('afterend', '<div class="summary-actions"><button id="summary-details" class="button subtle" type="button" aria-haspopup="dialog">查看详情</button></div>');
    byId('summary-details').parentElement.prepend(badge);
    // layout-ok: 用户主动打开的诊断弹窗不占页面布局。
    document.body.insertAdjacentHTML('beforeend', `
      <dialog id="summary-dialog" class="dialog summary-dialog" aria-labelledby="summary-dialog-title">
        <form method="dialog">
          <h2 id="summary-dialog-title">服务器状态</h2>
          <p id="summary-dialog-guidance">正在读取服务和系统任务状态。</p>
          <ul id="summary-dialog-tasks"></ul>
          <div class="dialog-actions">
            <button id="summary-go-service" class="button subtle" type="button" hidden>查看对应服务</button>
            <button class="button ghost" autofocus>关闭</button>
          </div>
        </form>
      </dialog>`);
    const dialog = byId('summary-dialog');
    byId('summary-details').addEventListener('click', () => dialog.showModal());
    byId('summary-go-service').addEventListener('click', event => {
      dialog.close();
      manageService(event.currentTarget.dataset.service);
    });
  }

  function renderOverviewNotice(data) {
    const notice = data.notice || {
      title: data.summary, guidance: '请查看当前状态。如有异常，可把详情发给运维。',
      severity: data.summary.startsWith('全部正常') ? 'ok' : 'warn',
    };
    const badge = byId('summary-badge');
    badge.className = `summary-badge ${notice.severity}`;
    badge.textContent = {ok:'正常', warn:'注意', bad:'需处理'}[notice.severity] || '检查中';
    const summary = byId('smart-summary');
    summary.textContent = summary.title = notice.title;
    const guidance = byId('summary-guidance');
    guidance.textContent = guidance.title = notice.guidance;
    byId('summary-dialog-title').textContent = notice.title;
    byId('summary-dialog-guidance').textContent = notice.guidance;
    const tasks = byId('summary-dialog-tasks');
    tasks.replaceChildren();
    if (['failed_units', 'auxiliary'].includes(notice.kind)) {
      for (const task of data.failed_unit_items || []) {
        const row = document.createElement('li');
        const name = document.createElement('code');
        name.textContent = task.unit;
        row.append(name, document.createTextNode(` · ${task.reason || '原因待核实'}`));
        tasks.append(row);
      }
    }
    const serviceLink = byId('summary-go-service');
    serviceLink.dataset.service = notice.service_id || '';
    // layout-ok: 服务入口位于用户主动打开的弹窗。
    serviceLink.hidden = !notice.service_id;
  }

  function renderOverview(data) {
    if (data.summary) renderOverviewNotice(data);
    const host = data.host;
    lastHost = host;
    const memoryFree = capacityFree(host.memory_total_bytes, host.memory_used_bytes, host.memory_available_bytes);
    const diskFree = capacityFree(host.disk_total_bytes, host.disk_used_bytes, host.disk_free_bytes);
    const cpuCount = numeric(host.cpu_count);
    const cpuCapacity = cpuCount === null ? '— vCPU' : `${trimNumber(cpuCount, 0)} vCPU`;
    byId('overview-metrics').innerHTML = [
      metric('CPU', `${fmtPercent(host.cpu_percent)} · ${cpuCapacity}`, `Load ${host.load.join(' / ')}`),
      metric('内存', `${fmtBytes(host.memory_used_bytes)} / ${fmtBytes(host.memory_total_bytes)}`, `可用 ${fmtBytes(memoryFree)} · ${fmtPercent(host.memory_percent)}`),
      metric('Swap', `${fmtBytes(host.swap_used_bytes)} / ${fmtBytes(host.swap_total_bytes)}`, `已用 ${fmtPercent(host.swap_percent)}`),
      metric(`磁盘 ${host.disk_mount || '/'}`, `${fmtBytes(host.disk_used_bytes)} / ${fmtBytes(host.disk_total_bytes)}`, `剩余 ${fmtBytes(diskFree)} · ${fmtPercent(host.disk_percent)}`),
      metric('网络速率', `↓ ${fmtBytes(host.network.rx_bytes_per_second)}/s`, `↑ ${fmtBytes(host.network.tx_bytes_per_second)}/s`),
      metric('VPS / Caddy', fmtDuration(host.uptime_seconds), data.caddy_active === undefined
        ? 'Caddy 检查中'
        : `Caddy ${data.caddy_active ? '正常' : '停止'} · ${failedUnitStatus(data)}`)
    ].join('');
  }

  function failedUnitStatus(data) {
    const actionableCount = Number(data.failed_units_actionable ?? data.failed_units ?? 0);
    if (actionableCount > 0) return '有待核实的系统任务';
    if (data.failed_units > 0) return '有辅助任务记录';
    return '未发现失败任务';
  }

  function serviceVisualState(service) {
    const alignment = runtimeAlignment(service);
    if (alignment.code === 'unexpectedly_active') return {label:'声明停用但仍在运行', className:'unhealthy', note:'登记声明不应运行，当前实际仍为 active'};
    if (alignment.code === 'expected_running_but_stopped') return {label:'应运行但已停止', className:'stopped', note:'登记声明应运行，当前实际没有运行'};
    if (!service.active) return {label:service.runtime_expected_state === 'stopped' ? '已停用' : '已停止', className:'stopped', note:service.runtime_expected_state === 'stopped' ? '登记声明为停用' : '当前没有运行'};
    if (service.health?.configured && service.healthy !== true) return {label:'运行异常', className:'unhealthy', note:'进程运行，但健康检查未通过'};
    if (!service.health?.configured) return {label:'运行中', className:'running', note:healthCheckNotNeeded(service) ? '无需健康检查' : '未配置健康检查'};
    return {label:'运行正常', className:'healthy', note:'进程与健康检查均正常'};
  }

  function healthCheckNotNeeded(service) {
    return service?.health?.configured !== true
      && service?.exposure === 'private'
      && !service?.bind
      && !service?.port;
  }

  function actionButton(service, action, label, danger = false) {
    const self = service.id === managementServiceId;
    const stateBlocked = (action === 'start' && (service.active || service.runtime_expected_state === 'stopped'))
      || (action === 'stop' && !service.active)
      || (action === 'restart' && (!service.active || service.runtime_expected_state === 'stopped'))
      || (action === 'resume' && service.runtime_expected_state !== 'stopped');
    const disabled = self || stateBlocked;
    const title = self
      ? '管理控制台自身只能查看'
      : stateBlocked
          ? (service.active ? '服务已在运行' : '服务当前未运行')
          : '';
    return `<button class="button ${danger ? 'danger' : 'subtle'}" type="button"
      data-service="${escapeHtml(service.id)}" data-action="${action}" ${disabled ? 'disabled' : ''} title="${escapeHtml(title)}">${escapeHtml(label)}</button>`;
  }

  function serviceCard(service, compact = false) {
    const visual = serviceVisualState(service);
    const healthConfigured = Boolean(service.health?.configured);
    const healthValue = healthConfigured && service.healthy === true;
    const healthBadge = healthConfigured
      ? boolState('健康', healthValue)
      : `<span class="state neutral">${healthCheckNotNeeded(service) ? '无需健康检查' : '健康检查未配置'}</span>`;
    const riskLabel = RISK_LABELS[service.risk_class] || service.risk_class || '未知风险';
    const exposureLabel = service.public_url && service.exposure === 'private'
      ? '独立 Web 入口'
      : (EXPOSURE_LABELS[service.exposure] || service.exposure || '未配置');
    const details = compact ? '' : `
      <div class="service-details">
        <div>MainPID<span>${service.main_pid || '—'}</span></div>
        <div>运行时间<span>${fmtDuration(service.uptime_seconds)}</span></div>
        <div>CPU（核等效） / 内存<span>${cpuResourceText(service.cpu_percent, lastHost?.cpu_count)} / ${fmtBytes(service.memory_bytes)}</span></div>
        <div>systemd 重启<span>${service.systemd?.restart_count ?? 0} 次</span></div>
        <div>内部监听<span>${escapeHtml(service.bind || '—')}:${service.port || '—'}</span></div>
        <div>公开方式<span>${escapeHtml(exposureLabel)}</span></div>
      </div>`;
    const self = service.id === managementServiceId;
    const primaryActions = self ? `
      <div class="self-control-note">管理台自身仅允许查看，避免从页面锁死管理入口。</div>` : `
      <div class="service-actions primary-actions" aria-label="${escapeHtml(service.name)}主要操作">
        ${service.runtime_expected_state === 'stopped' ? actionButton(service, 'resume', '恢复并启动') : actionButton(service, 'start', '启动')}
        ${actionButton(service, 'stop', '临时停止', true)}
        ${actionButton(service, 'retire', '持久停用', true)}
        ${actionButton(service, 'restart', '重启')}
      </div>`;
    const actions = compact ? `
      <button class="button subtle manage-service-button" data-manage-service="${escapeHtml(service.id)}" type="button">管理这个服务</button>` : `
      ${primaryActions}
      <div class="service-actions secondary-actions">
        ${self ? '' : actionButton(service, service.enabled ? 'disable' : 'enable', service.enabled ? '关闭自启' : '开启自启')}
        <button class="button ghost" data-log-service="${escapeHtml(service.id)}" type="button">查看日志</button>
        ${service.public_url ? `<a class="button ghost" href="${escapeHtml(service.public_url)}" target="_blank" rel="noopener noreferrer">打开 Web</a>` : ''}
      </div>`;
    const last = service.last_operation;
    const lastOperation = compact ? '' : `<div class="service-id">最近操作：${
      last ? `${escapeHtml(ACTION_LABELS[last.operation] || last.operation || '—')} · ${last.success ? '成功' : '失败'} · ${fmtTime(last.time)}` : '暂无'
    }</div>`;
    return `<article class="service-card ${compact ? 'compact' : ''} ${visual.className}" data-service-card="${escapeHtml(service.id)}">
      <div class="service-card-head"><div><h3 class="service-name">${escapeHtml(service.name)}</h3><div class="service-id">${escapeHtml(service.id)}</div></div><span class="risk ${escapeHtml(service.risk_class)}" title="${escapeHtml(service.risk_class)}">${escapeHtml(riskLabel)}</span></div>
      <div class="service-status-line ${visual.className}">
        <i aria-hidden="true"></i>
        <div><strong>${visual.label}</strong><small>${visual.note}</small></div>
      </div>
      <div class="state-row">
        ${runtimeState('声明', declaredRuntimeText(service), service.runtime_expected_state === 'stopped' ? 'neutral' : service.runtime_expected_state === 'active' ? 'ok' : 'neutral')}
        ${runtimeState('实际', actualRuntimeText(service), service.active ? 'ok' : 'bad')}
        ${runtimeState('一致性', runtimeAlignment(service).label, runtimeAlignment(service).code === 'consistent' ? 'ok' : runtimeAlignment(service).code === 'undeclared' || runtimeAlignment(service).code === 'unknown' ? 'neutral' : 'bad')}
        ${runtimeState('开机一致性', service.boot_alignment_label || '未知', service.boot_alignment === 'consistent' ? 'ok' : ['unknown', 'undeclared', undefined].includes(service.boot_alignment) ? 'neutral' : 'bad')}
        ${healthBadge}
        ${boolState('systemd自启', service.enabled)}
      </div>
      ${details}${lastOperation}${actions}
    </article>`;
  }

  function renderServices(items) {
    services = items;
    const full = items.length ? items.map(item => serviceCard(item)).join('') : '<div class="empty">暂无登记服务</div>';
    const compact = items.length ? items.map(item => serviceCard(item, true)).join('') : '<div class="empty">暂无登记服务</div>';
    const assign = (element, html) => { element.innerHTML = html; };
    const render = globalThis.hostopsRender || ((element, html, update) => update(element, html));
    render(byId('service-grid'), full, assign);
    render(byId('overview-services'), compact, assign);
    const running = items.filter(item => item.active).length;
    const abnormal = items.filter(item => {
      const alignment = runtimeAlignment(item).code;
      return ['expected_running_but_stopped', 'unexpectedly_active'].includes(alignment)
        || (item.active && item.health?.configured && item.healthy !== true);
    }).length;
    byId('service-summary').textContent = `${items.length} 个服务 · ${running} 个运行${abnormal ? ` · ${abnormal} 个异常` : ' · 无异常'}`;
  }

  function renderAutostartCandidates(items) {
    autostartCandidates = Array.isArray(items) ? items : [];
    const container = byId('autostart-list');
    if (!autostartCandidates.length) {
      container.innerHTML = '<div class="autostart-empty">暂时没有可一键设置的程序。需要时由管理员先完成安全检查，之后会自动出现在这里。</div>';
      return;
    }
    container.innerHTML = autostartCandidates.map(item => {
      const ready = item.ready === true && item.state === 'ready';
      const managed = item.state === 'already_managed';
      const note = ready
        ? `${RISK_LABELS[item.risk_class] || '已审核'} · ${EXPOSURE_LABELS[item.exposure] || '已检查'}`
        : managed
          ? '已纳入管理，可在下方服务卡片查看'
          : (item.reason || '暂时不能开启，请稍后重试');
      const label = ready ? '现在启动并设为开机自启' : managed ? '已完成' : '暂不可用';
      return `<div class="autostart-item">
        <div><h4>${escapeHtml(item.name)}</h4><p>${escapeHtml(note)}</p></div>
        <button class="button ${ready ? 'primary' : 'ghost'}" type="button" data-autostart-candidate="${escapeHtml(item.id)}" ${ready ? '' : 'disabled'}>${label}</button>
      </div>`;
    }).join('');
  }

  async function refreshAutostartCandidates(signal) {
    try {
      const data = await request('api/autostart-candidates', {signal});
      if (!signal?.aborted) renderAutostartCandidates(data.candidates);
    } catch (exception) {
      if (signal?.aborted) return;
      autostartCandidates = [];
      byId('autostart-list').innerHTML = `<div class="autostart-empty">暂时无法检查可用程序：${escapeHtml(exception.message)}</div>`;
    }
  }

  function renderRemoteAccess() {
    const status = byId('telegram-status');
    status.textContent = telegramEnabled ? 'Telegram · 已启用' : 'Telegram · 未启用（可选）';
    status.classList.toggle('ok', telegramEnabled);
  }

  async function refreshMain() {
    if (document.visibilityState !== 'visible') return;
    mainRefresh?.abort();
    mainRefresh = new AbortController();
    const {signal} = mainRefresh;
    const overview = request('api/overview?brief=1', {signal}).then(data => {
      if (!signal.aborted) renderOverview({...overviewDiagnostics, ...data});
      return data;
    });
    const serviceList = request('api/services', {signal}).then(data => {
      if (!signal.aborted) renderServices(data.services);
    });
    // The diagnostic handler shares the service snapshot. Start it now, then paint
    // the service list independently of the slower host checks.
    const diagnostics = Promise.allSettled([request('api/overview', {signal})]);
    const [overviewResult, serviceResult] = await Promise.allSettled([overview, serviceList]);
    if (signal.aborted) return;
    const failure = [overviewResult, serviceResult].find(result => result.status === 'rejected');
    if (failure) {
      toast(failure.reason.message, true);
      byId('last-refresh').textContent = '连接异常';
    } else {
      byId('last-refresh').textContent = `更新 ${new Date().toLocaleTimeString('zh-CN', {hour12:false})}`;
    }
    const candidates = refreshAutostartCandidates(signal);
    try {
      const [result] = await diagnostics;
      if (result.status === 'rejected') throw result.reason;
      const data = result.value;
      if (!signal.aborted) {
        overviewDiagnostics = data;
        renderOverview(data);
      }
    } catch (exception) {
      if (!signal.aborted) {
        if (!failure) toast(exception.message, true);
        renderOverviewNotice({notice: {
          title: '暂时无法确认服务器状态', severity: 'warn', guidance: '请点刷新重试。如持续失败，请联系运维。',
        }});
      }
    }
    await candidates;
    if (mainRefresh?.signal === signal) mainRefresh = null;
  }

  function pushSeries(key, value) {
    const list = series[key];
    list.push(Number(value || 0));
    if (list.length > 60) list.shift();
  }

  function drawSpark(canvas, values, color) {
    const context = canvas.getContext('2d');
    const width = canvas.width, height = canvas.height;
    context.clearRect(0, 0, width, height);
    context.strokeStyle = '#233247';
    context.lineWidth = 1;
    context.beginPath();
    context.moveTo(0, height - 1);
    context.lineTo(width, height - 1);
    context.stroke();
    if (values.length < 2) return;
    const maximum = Math.max(...values, 1);
    context.strokeStyle = color;
    context.lineWidth = 2;
    context.beginPath();
    values.forEach((value, index) => {
      const x = index / (values.length - 1) * width;
      const y = height - 5 - value / maximum * (height - 12);
      if (index === 0) context.moveTo(x, y); else context.lineTo(x, y);
    });
    context.stroke();
  }

  function drawHistoryChart(canvas, samples, key, color, retentionHours) {
    const context = canvas.getContext('2d');
    const width = canvas.width, height = canvas.height;
    const plot = {left:42, right:12, top:12, bottom:27};
    const plotWidth = width - plot.left - plot.right;
    const plotHeight = height - plot.top - plot.bottom;
    context.clearRect(0, 0, width, height);
    context.font = '10px ui-sans-serif, system-ui, sans-serif';
    context.textBaseline = 'middle';
    [0, 25, 50, 75, 100].forEach(value => {
      const y = plot.top + (100 - value) / 100 * plotHeight;
      context.strokeStyle = value === 0 ? '#34465a' : '#223043';
      context.lineWidth = 1;
      context.beginPath();
      context.moveTo(plot.left, y);
      context.lineTo(width - plot.right, y);
      context.stroke();
      context.fillStyle = '#718196';
      context.fillText(`${value}%`, 4, y);
    });
    context.textBaseline = 'alphabetic';
    context.fillStyle = '#718196';
    context.fillText(`${retentionHours}小时前`, plot.left, height - 5);
    const nowLabel = '现在';
    context.fillText(nowLabel, width - plot.right - context.measureText(nowLabel).width, height - 5);
    const now = Date.now() / 1000;
    const cutoff = now - retentionHours * 3600;
    const points = samples.map(sample => {
      const value = Number(sample[key]);
      const timestamp = Number(sample.timestamp);
      if (!Number.isFinite(value) || !Number.isFinite(timestamp)) return null;
      return {
        x: plot.left + Math.max(0, Math.min(1, (timestamp - cutoff) / (now - cutoff))) * plotWidth,
        y: plot.top + (100 - Math.max(0, Math.min(100, value))) / 100 * plotHeight
      };
    }).filter(Boolean);
    if (!points.length) {
      context.fillStyle = '#8d9baa';
      context.textAlign = 'center';
      context.fillText('等待第一条历史样本', plot.left + plotWidth / 2, plot.top + plotHeight / 2);
      context.textAlign = 'start';
      return;
    }
    context.strokeStyle = color;
    context.lineWidth = 3;
    context.lineJoin = 'round';
    context.lineCap = 'round';
    context.beginPath();
    points.forEach((point, index) => {
      if (index === 0) context.moveTo(point.x, point.y);
      else context.lineTo(point.x, point.y);
    });
    context.stroke();
    const latest = points[points.length - 1];
    context.fillStyle = color;
    context.beginPath();
    context.arc(latest.x, latest.y, 4, 0, Math.PI * 2);
    context.fill();
  }

  function renderResourceHistory(data) {
    const samples = Array.isArray(data.samples) ? data.samples : [];
    const retentionHours = Number(data.retention_hours || 24);
    const intervalMinutes = Math.round(Number(data.sample_seconds || 300) / 60);
    const cpuValues = samples.map(item => Number(item.cpu_percent)).filter(Number.isFinite);
    const memoryValues = samples.map(item => Number(item.memory_percent)).filter(Number.isFinite);
    const average = values => values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
    const percent = value => value === null ? '—' : `${value.toFixed(1)}%`;
    const latest = samples[samples.length - 1];
    byId('history-caption').textContent = !data.enabled
      ? '历史采样已关闭'
      : samples.length
        ? `每 ${intervalMinutes} 分钟 · ${samples.length} 个样本`
        : `每 ${intervalMinutes} 分钟采样 · 等待第一条样本`;
    byId('history-summary').innerHTML = [
      `CPU 平均 ${percent(average(cpuValues))}`,
      `CPU 峰值 ${percent(cpuValues.length ? Math.max(...cpuValues) : null)}`,
      `内存平均 ${percent(average(memoryValues))}`,
      `内存峰值 ${percent(memoryValues.length ? Math.max(...memoryValues) : null)}`
    ].map(item => `<span>${item}</span>`).join('');
    byId('cpu-history-latest').textContent = `最新 ${latest ? percent(Number(latest.cpu_percent)) : '—'}`;
    byId('memory-history-latest').textContent = `最新 ${latest ? percent(Number(latest.memory_percent)) : '—'}`;
    drawHistoryChart(byId('cpu-history-chart'), samples, 'cpu_percent', '#63a9ff', retentionHours);
    drawHistoryChart(byId('memory-history-chart'), samples, 'memory_percent', '#49d79b', retentionHours);
  }

  function renderPerformance(data) {
    const host = data.host;
    lastHost = host;
    pushSeries('cpu', host.cpu_percent);
    pushSeries('memory', host.memory_percent);
    pushSeries('network', host.network.rx_bytes_per_second);
    drawSpark(byId('cpu-spark'), series.cpu, '#63a9ff');
    drawSpark(byId('memory-spark'), series.memory, '#49d79b');
    drawSpark(byId('network-spark'), series.network, '#f3c969');
    const memoryFree = capacityFree(host.memory_total_bytes, host.memory_used_bytes, host.memory_available_bytes);
    const diskFree = capacityFree(host.disk_total_bytes, host.disk_used_bytes, host.disk_free_bytes);
    const cpuCount = numeric(host.cpu_count);
    const cpuCapacity = cpuCount === null ? '— vCPU' : `${trimNumber(cpuCount, 0)} vCPU`;
    byId('performance-metrics').innerHTML = [
      metric('CPU', `${fmtPercent(host.cpu_percent)} · ${cpuCapacity}`, '整机 CPU · 1 核 = 100%'),
      metric('Load', host.load.join(' / '), '1 / 5 / 15 分钟'),
      metric('内存', `${fmtBytes(host.memory_used_bytes)} / ${fmtBytes(host.memory_total_bytes)}`, `可用 ${fmtBytes(memoryFree)} · ${fmtPercent(host.memory_percent)}`),
      metric('Swap', `${fmtBytes(host.swap_used_bytes)} / ${fmtBytes(host.swap_total_bytes)}`, `已用 ${fmtPercent(host.swap_percent)}`),
      metric(`磁盘 ${host.disk_mount || '/'}`, `${fmtBytes(host.disk_used_bytes)} / ${fmtBytes(host.disk_total_bytes)}`, `剩余 ${fmtBytes(diskFree)} · ${fmtPercent(host.disk_percent)}`),
      metric('网络', `↓ ${fmtBytes(host.network.rx_bytes_per_second)}/s`, `↑ ${fmtBytes(host.network.tx_bytes_per_second)}/s`)
    ].join('');
    renderPerformanceServices(data.services, cpuCount);
    byId('process-table').innerHTML = data.processes.map(item => `<tr><td>${item.pid}</td><td>${escapeHtml(item.user)}</td><td>${escapeHtml(item.name)}</td><td>${cpuResourceCell(item.cpu_percent, cpuCount)}</td><td>${fmtBytes(item.memory_bytes)}</td><td>${fmtDuration(item.uptime_seconds)}</td></tr>`).join('') || '<tr><td colspan="6">暂无数据</td></tr>';
    byId('port-table').innerHTML = data.ports.map(item => `<tr><td>${escapeHtml(item.protocol)}</td><td>${escapeHtml(item.address)}</td><td>${item.port}</td><td>${escapeHtml(item.process || '—')}</td><td>${item.pid || '—'}</td></tr>`).join('') || '<tr><td colspan="5">暂无监听端口</td></tr>';
  }

  function renderPerformanceServices(items, cpuCount) {
    const sort = byId('service-sort').value;
    const sorted = [...items].sort((a, b) => {
      if (sort === 'memory') return (b.memory_bytes || 0) - (a.memory_bytes || 0);
      if (sort === 'uptime') return (b.uptime_seconds || 0) - (a.uptime_seconds || 0);
      return (b.cpu_percent || 0) - (a.cpu_percent || 0);
    });
    byId('performance-services').innerHTML = sorted.map(item => `<tr><td>${escapeHtml(item.name)}</td><td>${item.main_pid || '—'}</td><td>${cpuResourceCell(item.cpu_percent, cpuCount)}</td><td>${fmtBytes(item.memory_bytes)}</td><td>${fmtDuration(item.uptime_seconds)}</td></tr>`).join('');
  }

  async function refreshPerformance() {
    if (document.visibilityState !== 'visible' || activeTab !== 'performance') return;
    try { renderPerformance(await request('api/performance')); }
    catch (exception) { toast(exception.message, true); }
  }

  async function refreshHistory() {
    if (document.visibilityState !== 'visible' || activeTab !== 'performance') return;
    try { renderResourceHistory(await request('api/performance/history')); }
    catch (exception) { toast(exception.message, true); }
  }

  function stopPerformancePolling() {
    if (performanceTimer !== null) {
      clearInterval(performanceTimer);
      performanceTimer = null;
    }
    if (historyTimer !== null) {
      clearInterval(historyTimer);
      historyTimer = null;
    }
  }

  function startPerformancePolling() {
    stopPerformancePolling();
    if (document.visibilityState !== 'visible' || activeTab !== 'performance') return;
    refreshPerformance();
    refreshHistory();
    performanceTimer = setInterval(refreshPerformance, 5000);
    historyTimer = setInterval(refreshHistory, 300000);
  }

  function syncPolling() {
    if (document.visibilityState === 'visible' && activeTab === 'performance') startPerformancePolling();
    else stopPerformancePolling();
  }

  function securityStatus(item) {
    const tags = [];
    if (item.current_browser) tags.push('<span class="tiny-tag">当前浏览器</span>');
    if (item.manual_blocked) tags.push('<span class="tiny-tag bad">手工封锁</span>');
    if (item.fail2ban_blocked) tags.push('<span class="tiny-tag warn">fail2ban</span>');
    return tags.join(' ') || '<span class="tiny-tag">仅观察</span>';
  }

  function programName(programId) {
    const service = services.find(item => item.id === programId);
    return service?.name || programId;
  }

  function locationLabel(location) {
    return location?.display || '暂未定位';
  }

  function programTrafficMatches(item, query, status) {
    const clientErrors = Number(item.status_4xx || 0);
    const serverErrors = Number(item.status_5xx || 0);
    if (status === 'normal' && (clientErrors || serverErrors)) return false;
    if (status === 'errors' && !clientErrors && !serverErrors) return false;
    if (status === 'client-error' && !clientErrors) return false;
    if (status === 'server-error' && !serverErrors) return false;
    if (!query) return true;
    const searchable = [
      programName(item.program_id),
      item.program_id,
      ...(item.top_ips || []).flatMap(row => [row.ip, locationLabel(row.location)])
    ].join(' ').toLocaleLowerCase();
    return searchable.includes(query);
  }

  function renderProgramTrafficRows() {
    const query = (byId('program-traffic-filter').value || '').trim().toLocaleLowerCase();
    const status = byId('program-traffic-status').value;
    const programs = programTrafficItems.filter(item => programTrafficMatches(item, query, status));
    byId('program-traffic-count').textContent = query || status !== 'all'
      ? `${programs.length} / ${programTrafficItems.length} 个程序`
      : `${programTrafficItems.length} 个程序`;
    byId('program-traffic-table').innerHTML = programs.map(item => {
      const total = Number(item.web_hits || 0);
      const responses = [
        ['2xx', item.status_2xx, 'ok'],
        ['3xx', item.status_3xx, 'neutral'],
        ['4xx', item.status_4xx, 'warn'],
        ['5xx', item.status_5xx, 'bad']
      ].filter(([, value]) => Number(value || 0) > 0);
      const topIps = (item.top_ips || []).map(row =>
        `<span><span class="program-ip-place"><code>${escapeHtml(row.ip)}</code><small>${escapeHtml(locationLabel(row.location))}</small></span><b>${Number(row.hits || 0)} 次</b></span>`
      ).join('');
      return `<tr>
        <td><div class="program-list-name"><strong>${escapeHtml(programName(item.program_id))}</strong><code>${escapeHtml(item.program_id)}</code></div></td>
        <td><div class="program-ip-list">${topIps || '<small>暂无来源 IP</small>'}</div></td>
        <td><strong class="program-hit-count">${total}</strong></td>
        <td>${Number(item.unique_ips || 0)}</td>
        <td>${fmtTime(item.last_seen)}</td>
        <td><div class="program-response-row">${responses.map(([label, value, tone]) =>
          `<span class="tiny-tag ${tone}">${label} ${Number(value || 0)}</span>`
        ).join('') || '<span class="tiny-tag">暂无状态码</span>'}</div></td>
      </tr>`;
    }).join('') || '<tr><td colspan="6">没有符合筛选条件的程序访问记录</td></tr>';
  }

  function renderProgramTraffic(items) {
    programTrafficItems = Array.isArray(items) ? items : [];
    renderProgramTrafficRows();
  }

  function renderSecurity(data) {
    const firewall = data.firewall || {};
    const fail2ban = data.fail2ban || {};
    const geoip = data.geoip || {};
    const browserIp = data.browser_ip || '无法识别';
    byId('security-summary').innerHTML = [
      `<article class="security-stat ok"><span>防护模式</span><strong>默认黑名单</strong><small>未列入黑名单的来源正常访问</small></article>`,
      `<article class="security-stat ${firewall.active && firewall.default_incoming_deny ? 'ok' : 'bad'}"><span>UFW</span><strong>${firewall.active ? '已启用' : '异常'}</strong><small>入站默认${firewall.default_incoming_deny ? '拒绝' : '未确认'} · ${escapeHtml((firewall.exposed_tcp_ports || []).join('/')) || '—'}</small></article>`,
      `<article class="security-stat ${fail2ban.active ? 'ok' : 'bad'}"><span>fail2ban</span><strong>${fail2ban.active ? `${Number(fail2ban.current_banned || 0)} 个封禁中` : '未运行'}</strong><small>累计自动封禁 ${Number(fail2ban.total_banned || 0)} 次</small></article>`,
      `<article class="security-stat"><span>当前浏览器 IP</span><strong>${escapeHtml(browserIp)}</strong><small>页面禁止封锁这个地址</small></article>`
    ].join('');
    const geoipStatus = byId('geoip-status');
    geoipStatus.textContent = geoip.available
      ? `${geoip.database || '本地城市库'} · 已定位 ${Number(geoip.resolved || 0)} / ${Number(geoip.queried || 0)} 个来源 · 中文城市 ${Number(geoip.chinese_cities || 0)} 个`
      : `本地城市定位不可用${geoip.message ? `：${geoip.message}` : ''}`;
    geoipStatus.classList.toggle('bad-text', !geoip.available);

    renderProgramTraffic(data.programs);

    const sources = Array.isArray(data.sources) ? data.sources : [];
    byId('source-count').textContent = `${sources.length} 个来源 · 记录为抽样观察值`;
    byId('security-source-table').innerHTML = sources.map(item => {
      const disabled = item.current_browser || item.manual_blocked;
      const title = item.current_browser ? '当前浏览器 IP 受保护' : item.manual_blocked ? '已经在手工黑名单中' : '';
      return `<tr>
        <td><div class="ip-cell"><code>${escapeHtml(item.ip)}</code></div><small>${escapeHtml((item.programs || []).map(programName).join(' · ') || (item.hosts || []).join(' · '))}</small></td>
        <td><span class="source-location">${escapeHtml(locationLabel(item.location))}</span></td>
        <td>${fmtTime(item.last_seen)}</td>
        <td>${Number(item.web_hits || 0)}</td>
        <td>${Number(item.ssh_hits || 0)}</td>
        <td>${Number(item.firewall_hits || 0)}</td>
        <td>${securityStatus(item)}</td>
        <td><button class="button danger table-action" type="button" data-ip-action="block" data-ip="${escapeHtml(item.ip)}" ${disabled ? 'disabled' : ''} title="${escapeHtml(title)}">封锁</button></td>
      </tr>`;
    }).join('') || '<tr><td colspan="8">最近 24 小时暂无可显示的公网来源</td></tr>';

    const blacklist = Array.isArray(data.manual_blacklist) ? data.manual_blacklist : [];
    byId('blacklist-count').textContent = `${blacklist.length} 个`;
    byId('blacklist-table').innerHTML = blacklist.map(item => `<tr>
      <td><code>${escapeHtml(item.ip)}</code></td>
      <td>${fmtTime(item.blocked_at)}</td>
      <td><span class="state ${item.rule_active ? 'ok' : 'bad'}">${item.rule_active ? '生效' : '需检查'}</span></td>
      <td><button class="button subtle table-action" type="button" data-ip-action="unblock" data-ip="${escapeHtml(item.ip)}">解封</button></td>
    </tr>`).join('') || '<tr><td colspan="4">手工黑名单为空</td></tr>';

    const operations = Array.isArray(data.operations) ? data.operations : [];
    byId('security-operation-table').innerHTML = operations.map(item => `<tr>
      <td>${fmtTime(item.time)}</td>
      <td><code>${escapeHtml(item.ip)}</code></td>
      <td>${item.action === 'block' ? '封锁' : '解封'}</td>
      <td><span class="state ${item.success ? 'ok' : 'bad'}">${item.success ? '成功' : '失败'}</span></td>
    </tr>`).join('') || '<tr><td colspan="4">暂无安全操作</td></tr>';
  }

  async function refreshSecurity() {
    if (securityLoading || document.visibilityState !== 'visible' || activeTab !== 'security') return;
    securityLoading = true;
    byId('security-refresh').disabled = true;
    try { renderSecurity(await request('api/security/network')); }
    catch (exception) { toast(exception.message, true); }
    finally {
      securityLoading = false;
      byId('security-refresh').disabled = false;
    }
  }

  function confirmIpAction(address, action) {
    return new Promise(resolve => {
      const dialog = byId('ip-confirm-dialog');
      const block = action === 'block';
      byId('ip-dialog-title').textContent = block ? `封锁 ${address}` : `解封 ${address}`;
      byId('ip-dialog-copy').textContent = block
        ? '该 IP 将无法新建到这台服务器的 SSH、HTTP 或 HTTPS 连接。规则不会修改任何项目。'
        : '只移除由本管理台创建的这条全端口黑名单，不会改变 UFW 或 SSH 防爆破规则。';
      byId('ip-confirm-input-wrap').hidden = !block;
      byId('ip-confirm-input').value = '';
      byId('ip-confirm-input').placeholder = address;
      byId('ip-dialog-confirm').disabled = block;
      const inputHandler = () => {
        byId('ip-dialog-confirm').disabled = block && byId('ip-confirm-input').value !== address;
      };
      byId('ip-confirm-input').addEventListener('input', inputHandler);
      dialog.addEventListener('close', () => {
        byId('ip-confirm-input').removeEventListener('input', inputHandler);
        resolve(dialog.returnValue === 'confirm');
      }, {once:true});
      dialog.showModal();
      if (block) setTimeout(() => byId('ip-confirm-input').focus(), 50);
    });
  }

  async function runIpAction(address, action) {
    address = String(address || '').trim();
    if (!address) return toast('请输入需要封锁的公网 IP', true);
    if (!await confirmIpAction(address, action)) return;
    toast(action === 'block' ? '正在写入整机黑名单…' : '正在解除整机黑名单…');
    try {
      await request('api/security/ip', {
        method: 'POST',
        body: JSON.stringify({
          ip: address,
          action,
          confirm_ip: action === 'block' ? address : ''
        })
      });
      byId('ip-block-input').value = '';
      toast(action === 'block' ? `已封锁 ${address}` : `已解封 ${address}`);
      await refreshSecurity();
    } catch (exception) { toast(exception.message, true); }
  }

  async function loadOperations() {
    try {
      const data = await request('api/operations');
      byId('operation-table').innerHTML = data.operations.map(item => {
        const intent = item.intent === 'retire' ? '（停用）' : item.intent === 'resume' ? '（恢复）' : '';
        return `<tr><td>${fmtTime(item.time)}</td><td>${escapeHtml(item.operator || '—')}</td><td>${escapeHtml(item.service || '—')}</td><td>${escapeHtml(item.operation || '—')}${intent}</td><td><span class="state ${item.success ? 'ok' : 'bad'}">${item.success ? '成功' : `失败 ${escapeHtml(item.code || '')}`}</span></td><td>${item.healthy === true ? '健康' : item.healthy === false ? `异常 ${escapeHtml(item.health_status || '')}` : '—'}</td></tr>`;
      }).join('') || '<tr><td colspan="6">暂无操作记录</td></tr>';
    } catch (exception) { toast(exception.message, true); }
  }

  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll('.tab').forEach(item => item.classList.toggle('active', item.dataset.tab === tab));
    document.querySelectorAll('.panel').forEach(item => item.classList.toggle('active', item.dataset.panel === tab));
    syncPolling();
    if (tab === 'security') refreshSecurity();
    if (tab === 'operations') loadOperations();
  }

  function manageService(serviceId) {
    switchTab('services');
    requestAnimationFrame(() => {
      const card = byId('service-grid').querySelector(`[data-service-card="${CSS.escape(serviceId)}"]`);
      if (!card) return;
      card.tabIndex = -1;
      card.focus({preventScroll:true});
      card.scrollIntoView({behavior:'smooth', block:'center'});
      card.classList.add('focus-flash');
      setTimeout(() => card.classList.remove('focus-flash'), 1200);
    });
  }

  function confirmAutostart(candidate) {
    return new Promise(resolve => {
      const dialog = byId('autostart-dialog');
      byId('autostart-dialog-title').textContent = `开启 ${candidate.name}`;
      dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), {once:true});
      dialog.showModal();
    });
  }

  async function runAutostart(candidateId) {
    const candidate = autostartCandidates.find(item => item.id === candidateId);
    if (!candidate || candidate.ready !== true || candidate.state !== 'ready') {
      return toast('程序状态已变化，请刷新后再试', true);
    }
    if (!await confirmAutostart(candidate)) return;
    document.querySelectorAll('[data-autostart-candidate]').forEach(button => { button.disabled = true; });
    toast(`正在为 ${candidate.name} 开启开机自动运行…`);
    try {
      await request(`api/autostart-candidates/${encodeURIComponent(candidateId)}/adopt`, {
        method: 'POST',
        body: JSON.stringify({confirm_candidate_id: candidateId})
      });
      toast(`${candidate.name}：已启动，以后开机会自动运行`);
      await refreshMain();
    } catch (exception) {
      toast(exception.message, true);
      await refreshAutostartCandidates();
    }
  }

  function confirmAction(service, action) {
    return new Promise(resolve => {
      const dialog = byId('confirm-dialog');
      const sensitive = ['retire', 'resume'].includes(action);
      const actionLabel = ACTION_LABELS[action] || action;
      byId('dialog-title').textContent = `${actionLabel} · ${service.name}`;
      byId('dialog-copy').textContent = action === 'stop'
        ? '这是临时停止：不会改变登记声明，不会顺带关闭 systemd 自启，也不会删除代码、配置、数据或公网入口。'
        : action === 'retire'
          ? '这是持久停用：会停止服务、关闭 systemd 开机自启并写入停用声明；恢复必须使用“恢复并启动”。'
          : action === 'resume'
            ? '这是显式恢复：会恢复运行期期望并启动服务，同时恢复 systemd 开机自启声明。'
        : `即将对已登记服务 ${service.id} 执行“${actionLabel}”。`;
      byId('confirm-input-wrap').hidden = !sensitive;
      byId('confirm-input').value = '';
      byId('confirm-input').placeholder = service.id;
      byId('dialog-confirm').disabled = sensitive;
      const inputHandler = () => { byId('dialog-confirm').disabled = sensitive && byId('confirm-input').value !== service.id; };
      byId('confirm-input').addEventListener('input', inputHandler);
      dialog.addEventListener('close', () => {
        byId('confirm-input').removeEventListener('input', inputHandler);
        resolve(dialog.returnValue === 'confirm' ? {confirmed: sensitive} : null);
      }, {once:true});
      dialog.showModal();
      if (sensitive) setTimeout(() => byId('confirm-input').focus(), 50);
    });
  }

  async function runAction(serviceId, action) {
    const service = services.find(item => item.id === serviceId);
    if (!service) return toast('服务状态已过期，请刷新', true);
    const decision = await confirmAction(service, action);
    if (!decision) return;
    const actionLabel = ACTION_LABELS[action] || action;
    toast(`正在${actionLabel}…`);
    try {
      await request(`api/services/${encodeURIComponent(serviceId)}/action`, {
        method: 'POST',
        body: JSON.stringify({action})
      });
      toast(`${service.name}：${actionLabel}已完成`);
      await refreshMain();
    } catch (exception) { toast(exception.message, true); }
  }

  function filteredLogHtml() {
    if (!byId('log-errors-only').checked) return fullLogHtml;
    return fullLogHtml.split('\n').filter(line => ERROR_RE.test(line)).join('\n') || '没有匹配的明显错误。';
  }

  async function loadLogs() {
    if (!currentLogService) return;
    byId('log-output').textContent = '正在读取…';
    try {
      const data = await request(`api/services/${encodeURIComponent(currentLogService)}/logs?lines=${byId('log-lines').value}`);
      fullLogHtml = data.text;
      byId('log-output').innerHTML = filteredLogHtml();
    } catch (exception) { byId('log-output').textContent = exception.message; }
  }

  function openLogs(serviceId) {
    currentLogService = serviceId;
    fullLogHtml = '';
    byId('log-title').textContent = `${serviceId} · 最近日志`;
    byId('log-output').textContent = '尚未加载';
    byId('log-dialog').showModal();
    loadLogs();
  }

  async function initConsole() {
    initOverviewNotice();
    const session = await initSession();
    if (!session.authenticated) {
      location.replace(`${BASE}login`);
      return;
    }
    if (session.password_change_required) {
      location.replace(`${BASE}password-change`);
      return;
    }
    telegramEnabled = Boolean(session.telegram_enabled);
    renderRemoteAccess();
    document.querySelectorAll('.tab').forEach(button => button.addEventListener('click', () => switchTab(button.dataset.tab)));
    document.querySelectorAll('[data-go-tab]').forEach(button => button.addEventListener('click', () => switchTab(button.dataset.goTab)));
    byId('refresh-button').addEventListener('click', async () => {
      await refreshMain();
      if (activeTab === 'performance') {
        refreshPerformance();
        refreshHistory();
      }
      if (activeTab === 'security') refreshSecurity();
      if (activeTab === 'operations') loadOperations();
    });
    byId('logout-button').addEventListener('click', async () => {
      try { await request('api/logout', {method:'POST', body:'{}'}); } finally { location.replace(`${BASE}login`); }
    });
    byId('service-grid').addEventListener('click', event => {
      const action = event.target.closest('[data-action]');
      const log = event.target.closest('[data-log-service]');
      if (action) runAction(action.dataset.service, action.dataset.action);
      if (log) openLogs(log.dataset.logService);
    });
    byId('autostart-list').addEventListener('click', event => {
      const button = event.target.closest('[data-autostart-candidate]');
      if (button) runAutostart(button.dataset.autostartCandidate);
    });
    byId('overview-services').addEventListener('click', event => {
      const manage = event.target.closest('[data-manage-service]');
      if (manage) manageService(manage.dataset.manageService);
    });
    byId('reload-logs').addEventListener('click', loadLogs);
    byId('log-lines').addEventListener('change', loadLogs);
    byId('log-errors-only').addEventListener('change', () => { byId('log-output').innerHTML = filteredLogHtml(); });
    byId('service-sort').addEventListener('change', refreshPerformance);
    byId('security-refresh').addEventListener('click', refreshSecurity);
    byId('program-traffic-filter').addEventListener('input', renderProgramTrafficRows);
    byId('program-traffic-status').addEventListener('change', renderProgramTrafficRows);
    byId('ip-block-button').addEventListener('click', () => runIpAction(byId('ip-block-input').value, 'block'));
    byId('ip-block-input').addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        runIpAction(byId('ip-block-input').value, 'block');
      }
    });
    byId('security-source-table').addEventListener('click', event => {
      const button = event.target.closest('[data-ip-action]');
      if (button) runIpAction(button.dataset.ip, button.dataset.ipAction);
    });
    byId('blacklist-table').addEventListener('click', event => {
      const button = event.target.closest('[data-ip-action]');
      if (button) runIpAction(button.dataset.ip, button.dataset.ipAction);
    });
    byId('doctor-button').addEventListener('click', async () => {
      try {
        const doctor = await request('api/doctor');
        const data = doctor.data || {};
        toast(`doctor：${data.overall_healthy ? '健康' : '异常'}，${data.warning_count ?? 0} 项告警`, !data.overall_healthy);
      } catch (exception) { toast(exception.message, true); }
    });
    document.addEventListener('visibilitychange', () => {
      syncPolling();
      if (document.visibilityState === 'visible' && activeTab !== 'performance') refreshMain();
    });
    window.addEventListener('pagehide', stopPerformancePolling);
    normalTimer = (globalThis.hostopsPoll || setInterval)(() => {
      if (!mainRefresh && document.visibilityState === 'visible' && ['overview', 'services'].includes(activeTab)) return refreshMain();
    }, 15000);
    await refreshMain();
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (byId('login-form')) initLogin().catch(exception => { byId('login-error').textContent = exception.message; });
    else if (byId('password-change-form')) initPasswordChange().catch(exception => { byId('password-change-error').textContent = exception.message; });
    else initConsole().catch(exception => toast(exception.message, true));
  });
})();
