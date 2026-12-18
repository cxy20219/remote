let drawerLoaded = false;
let deviceList = [];
let gwlIPs = [];

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[ch]);
}

// Encodes a value for use as a JavaScript argument inside an HTML attribute.
function jsArg(value) {
  return esc(JSON.stringify(String(value ?? '')));
}

function fmtDate(value, withTime = true) {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '-';
  return withTime ? date.toLocaleString() : date.toLocaleDateString();
}

// 相对时间：设备状态格次要行「最后在线」。
function fmtRelativeTime(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const diff = Date.now() - date.getTime();
  if (diff <= 0) return '刚刚';
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return '刚刚';
  if (minutes < 60) return minutes + ' 分钟前';
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return hours + ' 小时前';
  const days = Math.floor(hours / 24);
  if (days < 30) return days + ' 天前';
  return fmtDate(value, false);
}

// 状态格次要行的 HH:MM（隧道「上次 12:34」）。
function fmtClock(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return String(date.getHours()).padStart(2, '0') + ':' + String(date.getMinutes()).padStart(2, '0');
}

// 断开原因中文名，服务端契约：read_timeout/write_error/heartbeat_timeout/server_shutdown/unknown。
const DISCONNECT_REASON_LABELS = {
  read_timeout: '读超时',
  write_error: '写失败',
  heartbeat_timeout: '心跳超时',
  server_shutdown: '服务重启',
  unknown: '未知原因'
};
function disconnectReasonLabel(reason) {
  if (!reason) return '';
  return DISCONNECT_REASON_LABELS[reason] || String(reason);
}

async function apiFetch(path, options) {
  const response = await fetch(path, options);
  if (response.status === 401) {
    window.location.href = '/login.html';
    throw new Error('unauthorized');
  }
  return response;
}

async function apiJSON(path, options) {
  const method = String((options && options.method) || 'GET').toUpperCase();
  const mutating = method !== 'GET' && method !== 'HEAD';
  if (mutating) {
    if (window.__goremoteMutationBusy) {
      return {
        response: { ok: false, status: 429 },
        data: { error: '操作进行中，请稍候' }
      };
    }
    window.__goremoteMutationBusy = true;
  }
  try {
    const response = await apiFetch(path, options);
    let data = null;
    try { data = await response.json(); } catch (e) { data = null; }
    return { response, data };
  } finally {
    if (mutating) window.__goremoteMutationBusy = false;
  }
}

function errorText(data, fallback) {
  return (data && data.error) || fallback;
}

async function checkAuth() {
  try {
    const r = await fetch('/api/check-auth');
    if (!(await r.json()).authenticated) window.location.href = '/login.html';
  } catch (e) {
    window.location.href = '/login.html';
  }
}

function toast(msg, type = 'success') {
  const container = document.getElementById('toast');
  const el = document.createElement('div');
  el.className = 'toast-item ' + type;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity .3s';
    setTimeout(() => el.remove(), 300);
  }, 4000);
}

async function checkHealth() {
  const target = document.getElementById('stat-health');
  try {
    const r = await fetch('/health');
    const d = await r.json();
    const ok = d.status === 'ok';
    target.textContent = ok ? '正常' : '异常';
    target.style.color = ok ? '#22c55e' : '#ef4444';
  } catch (e) {
    target.textContent = '离线';
    target.style.color = '#ef4444';
  }
}

// --- Drawer ---
function toggleDrawer() {
  if (document.getElementById('drawer').classList.contains('open')) { closeDrawer(); return; }
  openDrawer();
}
function openDrawer() {
  document.getElementById('drawer').classList.add('open');
  document.getElementById('drawer-overlay').classList.add('show');
  if (!drawerLoaded) { drawerLoaded = true; loadSettings(); loadGlobalWhitelist(); loadTOTPStatus(); }
}
function closeDrawer() {
  document.getElementById('drawer').classList.remove('open');
  document.getElementById('drawer-overlay').classList.remove('show');
}

// --- Settings ---
async function loadSettings() {
  try {
    const { response, data } = await apiJSON('/api/settings');
    if (!response.ok || !data) return;
    const fields = {
      'set-port-start': 'port_range_start',
      'set-port-end': 'port_range_end',
      'set-max-tunnels': 'max_tunnels_per_client',
      'set-local-addr': 'default_local_addr',
      'set-conn-limit': 'max_conn_per_min',
      'set-external-conn-limit': 'external_conn_per_min',
      'set-login-limit': 'login_rate_limit',
      'set-hb-interval': 'heartbeat_interval',
      'set-hb-timeout': 'heartbeat_timeout'
    };
    for (const [id, key] of Object.entries(fields)) {
      document.getElementById(id).value = data[key] ?? '';
    }
  } catch (e) { /* drawer stays on previous values */ }
}

async function saveSettings() {
  const numberValue = id => parseInt(document.getElementById(id).value, 10) || 0;
  const body = {
    port_range_start: numberValue('set-port-start'),
    port_range_end: numberValue('set-port-end'),
    max_tunnels_per_client: numberValue('set-max-tunnels'),
    default_local_addr: document.getElementById('set-local-addr').value,
    max_conn_per_min: numberValue('set-conn-limit'),
    external_conn_per_min: numberValue('set-external-conn-limit'),
    login_rate_limit: numberValue('set-login-limit'),
    heartbeat_interval: numberValue('set-hb-interval'),
    heartbeat_timeout: numberValue('set-hb-timeout')
  };
  try {
    const { response, data } = await apiJSON('/api/settings', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    if (response.ok) toast('设置已保存'); else toast(errorText(data, '保存失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function changeAdminPassword() {
  const current = document.getElementById('admin-current-password').value;
  const next = document.getElementById('admin-new-password').value;
  const totpCode = document.getElementById('admin-totp-code').value.trim();
  if (!current || !next) { toast('请输入当前密码和新密码', 'error'); return; }
  if (totpEnabled && !totpCode) { toast('请输入当前动态码', 'error'); return; }
  try {
    const { response, data } = await apiJSON('/api/admin/password', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: current, new_password: next, totp_code: totpCode })
    });
    if (response.ok) {
      toast('密码已修改，请重新登录');
      setTimeout(() => { window.location.href = '/login.html'; }, 900);
    } else {
      toast(errorText(data, '修改密码失败'), 'error');
    }
  } catch (e) { toast('网络错误', 'error'); }
}

// --- Two-factor authentication (TOTP) ---
let totpEnabled = false;

async function loadTOTPStatus() {
  try {
    const { response, data } = await apiJSON('/api/admin/totp');
    if (!response.ok || !data) return;
    totpEnabled = !!data.enabled;
    document.getElementById('totp-status-text').textContent = totpEnabled
      ? '已启用：登录需要「密码 + 动态码」。恢复码剩余 ' + (data.recovery_codes_left || 0) + ' 个。'
      : '未启用：登录只需密码。建议启用，避免密码泄露后被直接登录。';
    document.getElementById('totp-enable-btn').style.display = totpEnabled ? 'none' : 'inline-block';
    document.getElementById('totp-disable-btn').style.display = totpEnabled ? 'inline-block' : 'none';
    document.getElementById('totp-codes-left').textContent = totpEnabled
      ? '恢复码剩余 ' + (data.recovery_codes_left || 0) + ' 个' : '';
    const adminTOTPRow = document.getElementById('admin-totp-row');
    if (adminTOTPRow) adminTOTPRow.style.display = totpEnabled ? '' : 'none';
    if (!totpEnabled) {
      const codeInput = document.getElementById('admin-totp-code');
      if (codeInput) codeInput.value = '';
    }
  } catch (e) { /* keep previous state */ }
}

async function startTOTPSetup() {
  const pwdRow = document.getElementById('totp-setup-password-row');
  const pwd = document.getElementById('totp-setup-password');
  pwdRow.style.display = 'block';
  if (!pwd.value) { toast('请输入当前密码以确认身份', 'error'); pwd.focus(); return; }
  try {
    const { response, data } = await apiJSON('/api/admin/totp/setup', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pwd.value })
    });
    if (!response.ok) { toast(errorText(data, '生成二维码失败'), 'error'); return; }
    document.getElementById('totp-qr').src = data.qr_data_url;
    document.getElementById('totp-secret').textContent = data.secret;
    document.getElementById('totp-enable-code').value = '';
    document.getElementById('totp-qr-panel').style.display = 'block';
    document.getElementById('totp-enable-code').focus();
    startTOTPSetupCountdown(data.expires_in);
    pwd.value = '';
  } catch (e) { toast('网络错误', 'error'); }
}

async function confirmEnableTOTP() {
  const code = document.getElementById('totp-enable-code').value.trim();
  if (!code) { toast('请输入动态码', 'error'); return; }
  try {
    const { response, data } = await apiJSON('/api/admin/totp/enable', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: code })
    });
    if (!response.ok) { toast(errorText(data, '启用失败'), 'error'); return; }
    stopTOTPSetupCountdown();
    document.getElementById('totp-qr-panel').style.display = 'none';
    document.getElementById('totp-setup-password-row').style.display = 'none';
    const box = document.getElementById('totp-recovery-codes');
    box.textContent = '';
    for (const item of (data.recovery_codes || [])) {
      const row = document.createElement('div');
      row.textContent = item;
      box.appendChild(row);
    }
    document.getElementById('totp-recovery-panel').style.display = 'block';
    toast('两步验证已启用，请保存恢复码');
    loadTOTPStatus();
  } catch (e) { toast('网络错误', 'error'); }
}

function cancelTOTPSetup() {
  stopTOTPSetupCountdown();
  document.getElementById('totp-qr-panel').style.display = 'none';
  document.getElementById('totp-setup-password-row').style.display = 'none';
  document.getElementById('totp-setup-password').value = '';
  document.getElementById('totp-enable-code').value = '';
}

// 二维码有 10 分钟 TTL：页面停着不动时给出倒计时，过期后自动收起并允许重新生成，
// 避免用户对着早已失效的密钥反复输码。
let totpSetupTimer = null;
let totpSetupDeadline = 0;

function startTOTPSetupCountdown(expiresIn) {
  stopTOTPSetupCountdown();
  const el = document.getElementById('totp-setup-countdown');
  const ttl = Number(expiresIn) > 0 ? Number(expiresIn) : 600;
  totpSetupDeadline = Date.now() + ttl * 1000;
  el.style.display = 'block';
  const tick = () => {
    const left = Math.max(0, Math.ceil((totpSetupDeadline - Date.now()) / 1000));
    if (left <= 0) {
      stopTOTPSetupCountdown();
      document.getElementById('totp-qr-panel').style.display = 'none';
      document.getElementById('totp-secret').textContent = '';
      document.getElementById('totp-enable-code').value = '';
      document.getElementById('totp-setup-password-row').style.display = 'block';
      document.getElementById('totp-setup-password').focus();
      toast('二维码已过期，请重新输入密码生成', 'error');
      return;
    }
    const m = Math.floor(left / 60), s = left % 60;
    el.textContent = '二维码有效 ' + m + ':' + String(s).padStart(2, '0') + '，过期后需重新生成';
  };
  tick();
  totpSetupTimer = setInterval(tick, 1000);
}

function stopTOTPSetupCountdown() {
  if (totpSetupTimer) { clearInterval(totpSetupTimer); totpSetupTimer = null; }
  const el = document.getElementById('totp-setup-countdown');
  if (el) { el.style.display = 'none'; el.textContent = ''; }
}

// 重发入口：收起当前二维码，重新要一次密码再生成新密钥。
function restartTOTPSetup() {
  stopTOTPSetupCountdown();
  document.getElementById('totp-qr-panel').style.display = 'none';
  document.getElementById('totp-secret').textContent = '';
  document.getElementById('totp-enable-code').value = '';
  document.getElementById('totp-setup-password-row').style.display = 'block';
  document.getElementById('totp-setup-password').focus();
  toast('请输入当前密码生成新的二维码');
}

function showTOTPDisable() {
  document.getElementById('totp-disable-panel').style.display = 'block';
  document.getElementById('totp-disable-password').focus();
}

function cancelTOTPDisable() {
  document.getElementById('totp-disable-panel').style.display = 'none';
  document.getElementById('totp-disable-password').value = '';
  document.getElementById('totp-disable-code').value = '';
}

function showTOTPRecover() {
  document.getElementById('totp-recover-panel').style.display = 'block';
  document.getElementById('totp-recover-password').focus();
}

async function recoverTOTP() {
  const password = document.getElementById('totp-recover-password').value;
  const code = document.getElementById('totp-recover-code').value.trim();
  if (!password || !code) { toast('请输入密码和恢复码', 'error'); return; }
  try {
    const { response, data } = await apiJSON('/api/admin/totp/recover', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: password, recovery_code: code })
    });
    if (!response.ok) { toast(errorText(data, '关闭失败'), 'error'); return; }
    document.getElementById('totp-recover-panel').style.display = 'none';
    document.getElementById('totp-recover-password').value = '';
    document.getElementById('totp-recover-code').value = '';
    cancelTOTPDisable();
    toast('已用恢复码关闭两步验证');
    loadTOTPStatus();
  } catch (e) { toast('网络错误', 'error'); }
}

async function disableTOTP() {
  const password = document.getElementById('totp-disable-password').value;
  const code = document.getElementById('totp-disable-code').value.trim();
  if (!password || !code) { toast('请输入密码和当前动态码', 'error'); return; }
  try {
    const { response, data } = await apiJSON('/api/admin/totp/disable', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: password, code: code })
    });
    if (!response.ok) { toast(errorText(data, '关闭失败'), 'error'); return; }
    cancelTOTPDisable();
    toast('两步验证已关闭');
    loadTOTPStatus();
  } catch (e) { toast('网络错误', 'error'); }
}

// --- Devices ---
async function loadDevices() {
  try {
    const { response, data } = await apiJSON('/api/devices');
    if (!response.ok || !data) throw new Error('load failed');
    deviceList = data.devices || [];
    document.getElementById('stat-online').textContent = deviceList.filter(x => x.online).length;

    const select = document.getElementById('client-select');
    const oldValue = select.value;
    const options = ['<option value="">请选择...</option>'];
    deviceList.filter(x => x.status === 'authorized' && x.online).forEach(device => {
      const name = device.name || device.hostname || device.id.substring(0, 12);
      options.push('<option value="' + esc(device.id) + '">' + esc(name) + '</option>');
    });
    select.innerHTML = options.join('');
    select.value = oldValue;
    renderDevices();
  } catch (e) {
    document.getElementById('devices').innerHTML = '<div class="empty">加载失败</div>';
  }
}

// agent 版本次要行：空串=未知（灰，不标黄）；落后=amber +「落后」角标，服务端已算好 agent_outdated。
function deviceVersionHtml(d) {
  const version = typeof d.agent_version === 'string' ? d.agent_version : '';
  if (!version) {
    return '<span class="cell-sub ver-line" title="老版本 agent 或本地开发构建，拿不到版本号">未知</span>';
  }
  if (d.agent_outdated) {
    return '<span class="cell-sub ver-line ver-outdated" title="agent 版本低于服务端">' + esc(version) +
      '<span class="ver-tag">落后</span></span>';
  }
  return '<span class="cell-sub ver-line" title="agent 版本">' + esc(version) + '</span>';
}

// 设备状态格：在线/离线 + 次要行（最后在线相对时间 · 24h 断开次数），悬停看最近断开原因。
function deviceStatusCellHtml(d) {
  const badge = d.online
    ? '<span class="badge badge-online">在线</span>'
    : '<span class="badge badge-offline">离线</span>';
  const seen = fmtRelativeTime(d.last_seen);
  const count = Number(d.disconnects_24h);
  const parts = [];
  if (seen) parts.push(seen);
  if (Number.isFinite(count)) parts.push('24h ' + count + ' 次');
  if (!parts.length) return '<td>' + badge + '</td>';
  const when = d.last_disconnect_at ? fmtDate(d.last_disconnect_at) : '';
  const reason = disconnectReasonLabel(d.last_disconnect_reason);
  const detail = [when, reason].filter(Boolean).join(' · ');
  return '<td class="device-status" title="' + esc(detail ? '最近断开：' + detail : '暂无断开记录') + '">' + badge +
    '<span class="cell-sub">' + esc(parts.join(' · ')) + '</span></td>';
}

// 行级 keyed diff：按 data-row-key 复用 <tr>，只重建内容变化的行，保留未变行的
// DOM 节点（点击/悬浮/展开状态不被打断）。容器首次渲染时创建表头。
const rowHtmlCache = new WeakMap();
function diffKeyedTable(container, headerHtml, rows) {
  let table = container.querySelector('table');
  if (!table) {
    container.innerHTML = '<table><thead>' + headerHtml + '</thead><tbody></tbody></table>';
    table = container.querySelector('table');
  }
  const tbody = table.tBodies[0];
  // 展开的流量行由 syncTrafficPanel 单独管理，diff 前移除，稍后按缓存重建。
  Array.from(tbody.rows).forEach(tr => { if (tr.classList.contains('traffic-row')) tr.remove(); });
  const existing = new Map();
  Array.from(tbody.rows).forEach(tr => {
    const key = tr.dataset.rowKey;
    if (key) existing.set(key, tr);
  });
  const used = new Set();
  const desired = rows.map(row => {
    let tr = existing.get(row.key);
    if (!tr) {
      tr = document.createElement('tr');
      tr.dataset.rowKey = row.key;
      tr.innerHTML = row.html;
      rowHtmlCache.set(tr, row.html);
    } else if (rowHtmlCache.get(tr) !== row.html) {
      tr.innerHTML = row.html;
      rowHtmlCache.set(tr, row.html);
    }
    used.add(row.key);
    return tr;
  });
  Array.from(tbody.rows).forEach(tr => {
    if (!tr.dataset.rowKey || !used.has(tr.dataset.rowKey)) tr.remove();
  });
  let anchor = tbody.firstElementChild;
  for (const tr of desired) {
    if (tr === anchor) {
      anchor = anchor.nextElementSibling;
      continue;
    }
    tbody.insertBefore(tr, anchor);
  }
}

function renderDevices() {
  const authorized = deviceList.filter(d => d.status === 'authorized');
  const container = document.getElementById('devices');
  if (!authorized.length) {
    container.innerHTML = '<div class="empty">暂无已授权设备</div>';
    return;
  }
  const rows = authorized.map(d => {
    const name = d.name || d.hostname || '';
    const encBadge = d.enc_enabled
      ? '<span class="badge badge-enc-on">&#128274; 加密</span>'
      : '<span class="badge badge-enc-off">&#128275; 明文</span>';
    return {
      key: d.id,
      html: '<td><strong>' + esc(name) + '</strong>' + deviceVersionHtml(d) + '</td><td>' + esc(d.hostname) + '</td><td>' + esc(d.os) + '</td><td>' +
        encBadge + '</td>' + deviceStatusCellHtml(d) + '<td style="font-size:12px">' + esc(fmtDate(d.approved_at, false)) + '</td><td>' +
        '<button class="btn btn-ghost" data-action="openDeviceModal" data-id="' + esc(d.id) + '">配置</button> ' +
        '<button class="btn btn-danger" data-action="deleteDevice" data-id="' + esc(d.id) + '">删除</button>' +
        '</td>'
    };
  });
  diffKeyedTable(container,
    '<tr><th>别名</th><th>主机名</th><th>系统</th><th>加密</th><th>状态</th><th>审批时间</th><th>操作</th></tr>',
    rows);
}

// --- Pending Devices ---
async function loadPendingDevices() {
  try {
    const { response, data } = await apiJSON('/api/devices/pending');
    if (!response.ok || !data) throw new Error('load failed');
    const devices = data.devices || [];
    document.getElementById('stat-pending').textContent = devices.length;
    const card = document.getElementById('pending-card');
    const dot = document.getElementById('pending-dot');
    if (!devices.length) {
      card.style.display = 'none';
      return;
    }
    card.style.display = '';
    dot.className = 'dot warn';
    document.getElementById('pending-count').textContent = devices.length;
    const rows = devices.map(d => ({
      key: d.id,
      html: '<td><code>' + esc(d.id) + '</code></td><td>' + esc(d.hostname) + '</td><td>' + esc(d.os) + '</td><td><code>' +
        esc(d.remote_ip || '-') + '</code></td><td style="font-size:12px">' + esc(fmtDate(d.first_seen)) + '</td><td>' +
        '<button class="btn btn-success" data-action="approveDevice" data-id="' + esc(d.id) + '">批准</button> ' +
        '<button class="btn btn-danger" data-action="denyDevice" data-id="' + esc(d.id) + '">拒绝</button>' +
        '</td>'
    }));
    diffKeyedTable(document.getElementById('pending-devices'),
      '<tr><th>设备 ID</th><th>主机名</th><th>系统</th><th>IP</th><th>连接时间</th><th>操作</th></tr>',
      rows);
  } catch (e) {
    document.getElementById('pending-devices').innerHTML = '<div class="empty">加载失败</div>';
  }
}

async function approveDevice(id) {
  try {
    const { response, data } = await apiJSON('/api/devices/pending/' + encodeURIComponent(id) + '/approve', { method: 'POST' });
    if (response.ok) { toast('设备已批准'); loadDevices(); loadPendingDevices(); }
    else toast(errorText(data, '批准失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function denyDevice(id) {
  if (!confirm('确定拒绝此设备？')) return;
  try {
    const { response, data } = await apiJSON('/api/devices/pending/' + encodeURIComponent(id) + '/deny', { method: 'POST' });
    if (response.ok) { toast('已拒绝'); loadPendingDevices(); }
    else toast(errorText(data, '操作失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function deleteDevice(id, name) {
  if (!name) {
    const device = deviceList.find(x => x.id === id);
    name = device ? (device.name || device.hostname || '') : '';
  }
  if (!confirm('确定删除设备 "' + (name || id) + '"？设备将断开连接且需重新注册。')) return;
  try {
    const { response, data } = await apiJSON('/api/devices/' + encodeURIComponent(id), { method: 'DELETE' });
    if (response.ok) { toast('已删除'); loadDevices(); }
    else toast(errorText(data, '删除失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

// --- Device Config Modal ---
function openDeviceModal(id) {
  const device = deviceList.find(x => x.id === id);
  if (!device) return;
  document.getElementById('device-modal-id').value = id;
  document.getElementById('device-modal-name').value = device.name || '';
  document.getElementById('device-modal-enc').checked = !!device.enc_enabled;
  document.getElementById('enc-status-label').textContent = device.enc_enabled ? '已启用' : '已关闭';
  document.getElementById('device-modal-wl').value = (device.ip_whitelist || []).join('\n');
  document.getElementById('device-modal-title').textContent =
    '设备配置 - ' + (device.name || device.hostname || id.substring(0, 12));
  document.getElementById('device-modal').classList.add('show');
  document.getElementById('device-modal-enc').onchange = function () {
    document.getElementById('enc-status-label').textContent = this.checked ? '已启用' : '已关闭';
  };
}
function closeDeviceModal() { document.getElementById('device-modal').classList.remove('show'); }

async function saveDeviceConfig() {
  const id = document.getElementById('device-modal-id').value;
  const name = document.getElementById('device-modal-name').value;
  const encEnabled = document.getElementById('device-modal-enc').checked;
  const ips = document.getElementById('device-modal-wl').value.split('\n').map(s => s.trim()).filter(Boolean);
  try {
    const { response, data } = await apiJSON('/api/devices/' + encodeURIComponent(id) + '/config', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: name, enc_enabled: encEnabled, ip_whitelist: ips })
    });
    if (response.ok) { toast('配置已保存'); closeDeviceModal(); loadDevices(); }
    else toast(errorText(data, '保存失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function regenDeviceKey() {
  const id = document.getElementById('device-modal-id').value;
  if (!confirm('确定重新生成加密密钥？设备将自动接收新密钥。')) return;
  try {
    const { response, data } = await apiJSON('/api/devices/' + encodeURIComponent(id) + '/regen-key', { method: 'PUT' });
    if (response.ok) { toast('密钥已重新生成'); closeDeviceModal(); loadDevices(); }
    else toast(errorText(data, '操作失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

// --- Tunnels ---
function tunnelExposureValue(t) { return t.exposure || 'public'; }
function tunnelExposureLabel(v) { return v === 'server_local' ? '服务端本机代理' : '公网映射'; }
function tunnelListenAddr(t) {
  const port = Number(t.public_port) || 0;
  if (tunnelExposureValue(t) === 'server_local') return '127.0.0.1:' + port;
  return '公网:' + port;
}

// 隧道状态：active 表示已绑定、可转发；其余表示「定义已保存，但当前不可用」。
const TUNNEL_STATUS = {
  active: { label: '已连接', cls: 'badge-online' },
  waiting_device: { label: '等待设备', cls: 'badge-pending' },
  port_conflict: { label: '端口被占用', cls: 'badge-err' },
  out_of_range: { label: '端口超出范围', cls: 'badge-err' },
  apply_failed: { label: '建立失败', cls: 'badge-err' }
};
// 旧后端不返回 status 时按 active 处理，避免把在线隧道误显示成异常。
function tunnelStatusValue(t) {
  const status = t && t.status;
  return (typeof status === 'string' && status) ? status : 'active';
}
function tunnelStatusLabel(status) {
  return (TUNNEL_STATUS[status] || { label: status }).label;
}
// 状态列只显示实时速率（B/s → KB/s → MB/s → GB/s，B/s 取整、其余 1 位小数）。
// 先按整数四舍五入判档再格式化：1023.9 KB/s 进位成 1.0 MB/s，不会出现 1024.0 KB/s。
function fmtRate(bytesPerSec) {
  const raw = Number(bytesPerSec);
  if (!Number.isFinite(raw) || raw <= 0) return '0 B/s';
  const bytes = Math.round(raw);
  if (bytes < 1024) return bytes + ' B/s';
  const units = ['KB/s', 'MB/s', 'GB/s'];
  let value = bytes / 1024;
  let unit = 0;
  while (unit < units.length - 1 && Math.round(value) >= 1024) { value /= 1024; unit++; }
  value = Math.round(value * 10) / 10;
  // GB/s 封顶，不再进 TB/s：超过整数 1024 GB/s 用整数显示
  if (unit === units.length - 1 && value >= 1024) return Math.round(value) + ' GB/s';
  return value.toFixed(1) + ' ' + units[unit];
}

// active 显示 ↑rx ↓tx（rx=外部→目标，tx=目标→外部）；其余状态一律红色「未连接」，
// 具体原因（等待设备/端口被占用…）和 last_error 放进 title，不丢诊断信息。
function tunnelStatusHtml(t) {
  const status = tunnelStatusValue(t);
  if (status === 'active') {
    const tid = (t && t.tunnel_id) || '';
    const open = expandedTunnelId !== null && expandedTunnelId === tid;
    const label = open ? '点击收起流量曲线' : '点击查看 1 小时 / 24 小时流量曲线';
    return '<span class="tunnel-state"><span class="mono tunnel-rate tunnel-rate-btn' + (open ? ' is-open' : '') +
      '" data-tid="' + esc(tid) + '" data-action="toggleTraffic" role="button" tabindex="0" aria-expanded="' + (open ? 'true' : 'false') +
      '" title="' + esc(label) + '">' +
      '<span class="tunnel-rate-line">↑ ' + esc(fmtRate(t.rx_rate)) +
      '</span><span class="tunnel-rate-line">↓ ' + esc(fmtRate(t.tx_rate)) + '</span></span></span>';
  }
  const meta = TUNNEL_STATUS[status] || { label: status };
  const reason = meta.label + ((t && t.last_error) ? ' · ' + t.last_error : '');
  const lastClock = fmtClock(t && t.last_disconnect_at);
  const sub = lastClock
    ? '<span class="cell-sub" title="上次断开 ' + esc(fmtDate(t.last_disconnect_at)) + '">上次 ' + esc(lastClock) + '</span>'
    : '';
  return '<span class="tunnel-state"><span class="badge badge-err" title="' + esc(reason) + '">未连接</span>' + sub + '</span>';
}

// 状态格带 tunnel_id/status，供 2 秒轮询原地更新，不重建表格。
function tunnelStatusCellHtml(t) {
  const tid = t.tunnel_id || '';
  const status = tunnelStatusValue(t);
  return '<td class="tunnel-status" data-tid="' + esc(tid) + '" data-status="' + esc(status) + '">' + tunnelStatusHtml(t) + '</td>';
}

async function loadTunnels() {
  try {
    if (deviceList.length === 0) await loadDevices();
    const { response, data } = await apiJSON('/api/tunnels');
    if (!response.ok || !data) throw new Error('load failed');
    const tunnels = data.tunnels || [];
    // 列表已包含离线定义，统计卡只数真正在转发的隧道。
    document.getElementById('stat-tunnels').textContent = tunnels.filter(t => tunnelStatusValue(t) === 'active').length;
    if (!tunnels.length) {
      document.getElementById('tunnels').innerHTML = '<div class="empty">暂无隧道</div>';
      syncTrafficPanel();
      return;
    }
    const deviceById = new Map(deviceList.map(d => [d.id, d]));
    const rows = tunnels.map(t => {
      const tunnelId = t.tunnel_id || '';
      const clientId = t.client_id || '';
      const device = deviceById.get(clientId);
      const host = t.client_name || (device ? (device.name || device.hostname) : clientId.substring(0, 12) + '…');
      const exposure = tunnelExposureValue(t);
      const localAddr = t.local_addr || '';
      const localPort = Number(t.local_port) || 0;
      const publicPort = Number(t.public_port) || 0;
      const protocol = String(t.protocol || '').toUpperCase();
      const actions =
        (tunnelStatusValue(t) === 'active' ? '' : '<button class="btn btn-ghost" data-action="retryTunnel" data-id="' + esc(tunnelId) + '">重试</button> ') +
        '<button class="btn btn-ghost" data-action="openEditModal" data-tunnel-id="' + esc(tunnelId) +
        '" data-local-addr="' + esc(localAddr) + '" data-local-port="' + localPort +
        '" data-protocol="' + esc(t.protocol || '') + '" data-public-port="' + publicPort +
        '" data-exposure="' + esc(exposure) + '">编辑</button> ' +
        '<button class="btn btn-danger" data-action="deleteTunnel" data-id="' + esc(tunnelId) + '">删除</button>';
      return {
        key: tunnelId,
        html: '<td><code>' + esc(tunnelId.substring(0, 18)) + '&hellip;</code></td><td class="tunnel-device" title="' + esc(host) + '">' + esc(host) +
          '</td><td class="tunnel-exposure">' + esc(tunnelExposureLabel(exposure)) + '</td><td><span class="port-highlight">' + esc(tunnelListenAddr(t)) +
          '</span></td><td><span class="mono">' + esc(localAddr) + ':' + localPort + '</span></td><td>' + esc(protocol) +
          '</td><td>' + esc(fmtDate(t.created_at)) + '</td>' + tunnelStatusCellHtml(t) + '<td class="row-actions">' + actions + '</td>'
      };
    });
    diffKeyedTable(document.getElementById('tunnels'),
      '<tr><th>隧道 ID</th><th>设备</th><th>入口类型</th><th>监听入口</th><th>内网地址</th><th>协议</th><th>创建时间</th><th>状态</th><th>操作</th></tr>',
      rows);
    // 行级 diff 后把展开行接回去（缓存先渲染，再拉新数据）
    syncTrafficPanel();
    if (expandedTunnelId) loadTraffic();
  } catch (e) {
    document.getElementById('tunnels').innerHTML = '<div class="empty">加载失败</div>';
  }
}

// 2 秒轮询只原地刷新状态列：保留 DOM，点击/悬浮不被打断。
// 状态迁移（连接 ↔ 断开）或行数不一致时整表重绘一次，让操作列的「重试」按钮同步。
let tunnelRateBusy = false;
async function refreshTunnelRates() {
  if (document.hidden || tunnelRateBusy) return;
  tunnelRateBusy = true;
  try {
    const { response, data } = await apiJSON('/api/tunnels/rates');
    if (!response.ok || !data) return;
    const tunnels = Array.isArray(data.tunnels) ? data.tunnels : [];
    const cells = document.querySelectorAll('#tunnels td.tunnel-status');
    if (!cells.length) return; // 表格还没渲染（加载中/空/失败），交给 loadTunnels
    let rebuild = cells.length !== tunnels.length;
    const updates = [];
    if (!rebuild) {
      const byId = new Map();
      cells.forEach(cell => byId.set(cell.dataset.tid, cell));
      tunnels.forEach(t => {
        const cell = byId.get(t.tunnel_id || '');
        if (!cell) { rebuild = true; return; }
        const status = tunnelStatusValue(t);
        if (cell.dataset.status !== status) rebuild = true;
        updates.push({ cell: cell, html: tunnelStatusHtml(t), status: status });
      });
    }
    if (rebuild) { await loadTunnels(); return; }
    updates.forEach(u => {
      if (u.cell.dataset.html !== u.html) {
        u.cell.innerHTML = u.html;
        u.cell.dataset.html = u.html;
      }
      u.cell.dataset.status = u.status;
    });
  } catch (e) {
    // 速率刷新失败不打断页面，等下一轮
  } finally {
    tunnelRateBusy = false;
  }
}

async function createTunnel() {
  const clientId = document.getElementById('client-select').value;
  const localAddr = document.getElementById('local-addr').value;
  const localPort = parseInt(document.getElementById('local-port').value, 10);
  const protocol = document.getElementById('protocol').value;
  const exposure = document.getElementById('exposure').value;
  if (!clientId) { toast('请先选择设备', 'error'); return; }
  try {
    const { response, data } = await apiJSON('/api/tunnels', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: clientId, local_addr: localAddr, local_port: localPort, protocol: protocol, exposure: exposure })
    });
    if (response.ok) {
      // 定义已落盘即成功；未 active 是常态（设备没上线、端口暂不可用），不能报成错误。
      const status = tunnelStatusValue(data || {});
      if (status === 'active') {
        toast('隧道创建成功 · ' + ((data && (data.access_addr || data.public_port)) || ''));
      } else if (status === 'waiting_device') {
        toast('已保存，等待设备上线');
      } else {
        toast('已保存 · ' + tunnelStatusLabel(status));
      }
      loadTunnels(); loadPortStatus();
    } else {
      toast(errorText(data, '创建失败'), 'error');
    }
  } catch (e) { toast('网络错误', 'error'); }
}

async function deleteTunnel(id) {
  if (!confirm('确定删除此隧道？')) return;
  try {
    const { response, data } = await apiJSON('/api/tunnels/' + encodeURIComponent(id), { method: 'DELETE' });
    if (response.ok) { toast('已删除'); loadTunnels(); loadPortStatus(); }
    else toast(errorText(data, '删除失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function retryTunnel(id) {
  try {
    const { response, data } = await apiJSON('/api/tunnels/' + encodeURIComponent(id) + '/retry', { method: 'POST' });
    if (response.ok) {
      const status = tunnelStatusValue(data || {});
      if (status === 'active') toast('隧道已恢复连接');
      else toast('已重试 · ' + tunnelStatusLabel(status));
      loadTunnels(); loadPortStatus();
    } else if (response.status === 409) {
      toast('设备不在线', 'error');
    } else {
      toast(errorText(data, '重试失败'), 'error');
    }
  } catch (e) { toast('网络错误', 'error'); }
}

function openEditModal(id, addr, port, proto, pubPort, exposure) {
  document.getElementById('edit-tunnel-id').value = id;
  document.getElementById('edit-exposure').value = exposure || 'public';
  document.getElementById('edit-public-port').value = '';
  document.getElementById('edit-public-port').placeholder = '当前: ' + pubPort + '（留空不修改）';
  document.getElementById('edit-local-addr').value = addr;
  document.getElementById('edit-local-port').value = port;
  document.getElementById('edit-protocol').value = proto;
  document.getElementById('edit-modal').classList.add('show');
}
function closeEditModal() { document.getElementById('edit-modal').classList.remove('show'); }

async function saveTunnelEdit() {
  const id = document.getElementById('edit-tunnel-id').value;
  if (!id) return;
  const publicPort = document.getElementById('edit-public-port').value;
  try {
    const body = {
      local_addr: document.getElementById('edit-local-addr').value,
      local_port: parseInt(document.getElementById('edit-local-port').value, 10),
      protocol: document.getElementById('edit-protocol').value,
      exposure: document.getElementById('edit-exposure').value
    };
    if (publicPort) body.public_port = parseInt(publicPort, 10);
    const { response, data } = await apiJSON('/api/tunnels/' + encodeURIComponent(id), {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    if (response.ok) { toast('已更新'); closeEditModal(); loadTunnels(); }
    else toast(errorText(data, '更新失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

// --- Port Status ---
async function loadPortStatus() {
  try {
    const { response, data } = await apiJSON('/api/port-status');
    if (!response.ok || !data) return;
    document.getElementById('port-bar').style.display = 'flex';
    document.getElementById('ps-range').textContent = data.range_start + ' - ' + data.range_end;
    const available = Math.max(0, Number(data.available_count) || 0);
    document.getElementById('stat-ports').textContent = available;
    document.getElementById('stat-ports').style.color = available === 0 ? '#ef4444' : available < 50 ? '#f59e0b' : '#22c55e';
    document.getElementById('ps-summary').innerHTML =
      '<span style="color:#3b82f6">' + (Number(data.allocated) || 0) + '</span> / <span style="color:#22c55e">' + available + '</span>';
    const blocked = data.unavailable ? data.unavailable.length : 0;
    document.getElementById('ps-blocked').textContent = blocked;
    document.getElementById('ps-blocked').style.color = blocked > 0 ? '#ef4444' : '#22c55e';
    document.getElementById('ps-blocked-icon').style.color = blocked > 0 ? '#ef4444' : '#94a3b8';
    const unavailableEl = document.getElementById('set-unavailable-ports');
    if (unavailableEl) {
      if (data.unavailable && data.unavailable.length) {
        unavailableEl.textContent = data.unavailable.slice(0, 50).join(', ') +
          (data.unavailable.length > 50 ? ' ...等共 ' + data.unavailable.length + ' 个' : '');
      } else {
        unavailableEl.textContent = '无';
      }
    }
  } catch (e) { /* status bar is optional */ }
}

// --- Traffic history（行内展开，内联 SVG，不引第三方图表库） ---
let expandedTunnelId = null;   // 当前展开的隧道，同一时间去重只开一条
let trafficWindow = '1h';      // 1h | 24h
let trafficCache = null;       // {tid, window, data, error, at}

function trafficIsEmpty(data) {
  const all = data.rx.concat(data.tx);
  return all.length === 0 || all.every(v => !Number(v));
}

// 两条曲线同色系，靠实线/虚线区分：上行 rx 实线，下行 tx 虚线。
function trafficSvgHtml(data) {
  const W = 1000, H = 150, padL = 8, padR = 8, padT = 18, padB = 20;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;
  const n = Math.max(data.rx.length, data.tx.length);
  const peak = Math.max(1, ...data.rx, ...data.tx);
  const line = arr => arr.map((v, i) => {
    const x = padL + (n <= 1 ? chartW / 2 : (i / (n - 1)) * chartW);
    const y = padT + (1 - Math.min(Math.max(Number(v) || 0, 0), peak) / peak) * chartH;
    return x.toFixed(1) + ',' + y.toFixed(1);
  }).join(' ');
  const baseY = padT + chartH;
  const rangeLeft = data.window === '24h' ? '24 小时前' : '1 小时前';
  return '<svg class="traffic-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="上行下行流量曲线">' +
    '<line x1="' + padL + '" y1="' + baseY + '" x2="' + (W - padR) + '" y2="' + baseY + '" stroke="#e2e8f0" stroke-width="1" vector-effect="non-scaling-stroke"/>' +
    '<polyline points="' + line(data.tx) + '" fill="none" stroke="#166534" stroke-width="2" stroke-dasharray="5 4" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>' +
    '<polyline points="' + line(data.rx) + '" fill="none" stroke="#16a34a" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>' +
    '<text x="' + padL + '" y="' + (padT - 6) + '" class="traffic-axis">峰值 ' + esc(fmtRate(peak)) + '</text>' +
    '<text x="' + padL + '" y="' + (H - 4) + '" class="traffic-axis">' + rangeLeft + '</text>' +
    '<text x="' + (W - padR) + '" y="' + (H - 4) + '" text-anchor="end" class="traffic-axis">现在</text>' +
    '</svg>';
}

function trafficPanelHtml(tid) {
  const same = trafficCache && trafficCache.tid === tid && trafficCache.window === trafficWindow;
  const data = same ? trafficCache.data : null;
  const error = same && trafficCache.error;
  const stamp = same && trafficCache.at ? '更新于 ' + fmtClock(trafficCache.at) : '';
  const tabs = [['1h', '1 小时'], ['24h', '24 小时']].map(pair =>
    '<button type="button" class="traffic-tab' + (pair[0] === trafficWindow ? ' active' : '') +
    '" data-action="setTrafficWindow" data-window="' + pair[0] + '">' + pair[1] + '</button>').join('');
  let body;
  if (error) body = '<div class="traffic-empty">加载失败<small>10 秒后自动重试</small></div>';
  else if (!data) body = '<div class="traffic-empty">加载中…</div>';
  else if (trafficIsEmpty(data)) body = '<div class="traffic-empty">暂无流量<small>该时段内没有数据</small></div>';
  else body = trafficSvgHtml(data);
  return '<tr class="traffic-row" data-tid="' + esc(tid) + '"><td colspan="9"><div class="traffic-panel">' +
    '<div class="traffic-head"><span class="traffic-title">流量曲线</span><span class="traffic-tabs">' + tabs + '</span>' +
    '<span class="traffic-legend"><i class="lg"></i>上行 rx <i class="lg tx"></i>下行 tx</span>' +
    '<span class="traffic-time">' + esc(stamp) + '</span></div>' +
    '<div class="traffic-chart">' + body + '</div></div></td></tr>';
}

function updateTunnelRateAffordance() {
  document.querySelectorAll('#tunnels .tunnel-rate-btn').forEach(btn => {
    const open = btn.dataset.tid === expandedTunnelId;
    btn.classList.toggle('is-open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.title = open ? '点击收起流量曲线' : '点击查看 1 小时 / 24 小时流量曲线';
  });
}

// 让展开行始终紧跟在对应隧道行之后；隧道消失或已断开（没有速率文字）就自动收起。
function syncTrafficPanel() {
  const table = document.getElementById('tunnels');
  if (!table) return;
  const existing = table.querySelector('tr.traffic-row');
  if (!expandedTunnelId) { if (existing) existing.remove(); return; }
  let row = null;
  table.querySelectorAll('td.tunnel-status').forEach(cell => {
    if (cell.dataset.tid === expandedTunnelId) row = cell.closest('tr');
  });
  if (!row || !row.querySelector('.tunnel-rate-btn')) {
    expandedTunnelId = null;
    trafficCache = null;
    if (existing) existing.remove();
    updateTunnelRateAffordance();
    return;
  }
  const html = trafficPanelHtml(expandedTunnelId);
  if (existing) existing.outerHTML = html;
  else row.insertAdjacentHTML('afterend', html);
  updateTunnelRateAffordance();
}

async function loadTraffic() {
  if (!expandedTunnelId || document.hidden) return;
  const tid = expandedTunnelId;
  const win = trafficWindow;
  try {
    const { response, data } = await apiJSON('/api/tunnels/' + encodeURIComponent(tid) + '/traffic?window=' + win);
    if (tid !== expandedTunnelId || win !== trafficWindow) return; // 已切换或收起
    if (!response.ok || !data) {
      trafficCache = { tid: tid, window: win, data: null, error: true, at: Date.now() };
    } else {
      trafficCache = {
        tid: tid, window: win, error: false, at: Date.now(),
        data: {
          window: data.window === '24h' ? '24h' : '1h',
          rx: Array.isArray(data.rx) ? data.rx : [],
          tx: Array.isArray(data.tx) ? data.tx : []
        }
      };
    }
    syncTrafficPanel();
  } catch (e) {
    if (tid === expandedTunnelId && win === trafficWindow) {
      trafficCache = { tid: tid, window: win, data: null, error: true, at: Date.now() };
      syncTrafficPanel();
    }
  }
}

function toggleTraffic(tid) {
  if (!tid) return;
  if (expandedTunnelId === tid) { closeTraffic(); return; }
  expandedTunnelId = tid;
  trafficWindow = '1h';
  trafficCache = null;
  syncTrafficPanel();
  loadTraffic();
}

function closeTraffic() {
  expandedTunnelId = null;
  trafficCache = null;
  const row = document.querySelector('#tunnels tr.traffic-row');
  if (row) row.remove();
  updateTunnelRateAffordance();
}

function setTrafficWindow(win) {
  if (win !== '1h' && win !== '24h') return;
  if (trafficWindow === win) return;
  trafficWindow = win;
  trafficCache = null;
  syncTrafficPanel();
  loadTraffic();
}

// --- Backup status ---
const BACKUP_MODE_LABELS = {
  encrypted: '加密（需密钥）',
  encrypted_with_key: '加密 · 含密钥（等同明文机密）',
  plaintext: '明文（未加密）'
};

function fmtBytes(n) {
  const raw = Number(n);
  if (!Number.isFinite(raw) || raw <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = raw;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return (unit === 0 ? Math.round(value) : value.toFixed(1)) + ' ' + units[unit];
}

// 页脚「上次备份」：跟着 10 秒轮询刷新；接口失败就整行隐藏，不显示过期或臆测的状态。
async function loadBackupStatus() {
  const bar = document.getElementById('backup-bar');
  if (!bar) return;
  try {
    const { response, data } = await apiJSON('/api/backup/status');
    if (!response.ok || !data) { bar.style.display = 'none'; return; }
    bar.style.display = '';
    const lastAt = data.last_success_at || '';
    if (!lastAt) {
      bar.className = 'backup-bar warn';
      bar.title = '尚未生成过备份包，灾难恢复无从谈起；在服务器上运行 backup 子命令生成。' +
        (data.last_restore_at ? '\n上次恢复：' + fmtDate(data.last_restore_at) : '');
      bar.innerHTML = '<span class="backup-label">&#9888; 从未备份</span>';
      return;
    }
    const relative = fmtRelativeTime(lastAt) || fmtDate(lastAt);
    const name = data.last_archive || '';
    const mode = BACKUP_MODE_LABELS[data.last_mode] || data.last_mode || '';
    const detail = [
      '完整时间：' + fmtDate(lastAt),
      name ? '文件：' + name : '',
      Number(data.last_size) > 0 ? '大小：' + fmtBytes(data.last_size) : '',
      data.last_sha256 ? 'SHA-256：' + data.last_sha256 : '',
      mode ? '模式：' + mode : '',
      data.last_restore_at ? '上次恢复：' + fmtDate(data.last_restore_at) : ''
    ].filter(Boolean);
    bar.className = 'backup-bar';
    bar.title = detail.join('\n');
    bar.innerHTML = '<span class="backup-label">上次备份：</span>' +
      '<span class="backup-time">' + esc(relative) + '</span>' +
      (name ? '<span class="backup-sep">·</span><span class="backup-file">' + esc(name) + '</span>' : '');
  } catch (e) {
    bar.style.display = 'none';
  }
}

// --- Security: Global Whitelist ---
async function loadGlobalWhitelist() {
  try {
    const { response, data } = await apiJSON('/api/security/global-whitelist');
    gwlIPs = (response.ok && data && data.global_whitelist) || [];
  } catch (e) {
    gwlIPs = [];
  }
  renderGWLTags();
}

function renderGWLTags() {
  const container = document.getElementById('gwl-list');
  if (!gwlIPs.length) {
    container.innerHTML = '<div class="empty" style="padding:20px 0">暂无全局白名单 IP</div>';
    return;
  }
  const rows = gwlIPs.map((ip, index) =>
    '<tr><td><code>' + esc(ip) + '</code></td><td><button class="btn btn-ghost" data-action="removeGWLIP" data-index="' + index + '">移除</button></td></tr>'
  ).join('');
  container.innerHTML = '<table><thead><tr><th>IP / CIDR</th><th>操作</th></tr></thead><tbody>' + rows + '</tbody></table>';
}

async function saveGlobalWhitelist() {
  try {
    const { response, data } = await apiJSON('/api/security/global-whitelist', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ips: gwlIPs })
    });
    if (!response.ok) {
      toast(errorText(data, '保存全局白名单失败'), 'error');
      await loadGlobalWhitelist();
      return false;
    }
    return true;
  } catch (e) {
    toast('网络错误', 'error');
    await loadGlobalWhitelist();
    return false;
  }
}

async function addGlobalWLIP() {
  const input = document.getElementById('gwl-new-ip');
  const ip = input.value.trim();
  if (!ip) return;
  if (gwlIPs.includes(ip)) { toast('IP 已存在', 'error'); return; }
  gwlIPs.push(ip);
  input.value = '';
  renderGWLTags();
  await saveGlobalWhitelist();
}

async function removeGWLIP(index) {
  gwlIPs.splice(index, 1);
  renderGWLTags();
  await saveGlobalWhitelist();
}

// --- Security: Blacklist ---
function switchSecTab(tab) {
  document.querySelectorAll('.sec-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.sec-panel').forEach(p => p.classList.remove('active'));
  if (tab === 'gwl') {
    document.querySelector('.sec-tab:nth-child(1)').classList.add('active');
    document.getElementById('sec-gwl').classList.add('active');
  } else {
    document.querySelector('.sec-tab:nth-child(2)').classList.add('active');
    document.getElementById('sec-bl').classList.add('active');
    loadBlacklist();
  }
}

async function loadBlacklist() {
  try {
    const { response, data } = await apiJSON('/api/security/blacklist');
    if (!response.ok || !data) throw new Error('load failed');
    const threshold = Number(data.threshold) || 0;
    document.getElementById('bl-threshold').value = threshold;
    renderBlacklist(data.blacklist || [], data.violations || {}, threshold);
  } catch (e) {
    document.getElementById('bl-list').innerHTML = '<div class="empty">加载失败</div>';
  }
}

function renderBlacklist(entries, violations, threshold) {
  const container = document.getElementById('bl-list');
  if (!entries.length) {
    container.innerHTML = '<div class="empty">暂无黑名单 IP</div>';
    return;
  }
  const rows = entries.map(entry => {
    const expires = entry.expires_at && entry.expires_at !== '0001-01-01T00:00:00Z'
      ? fmtDate(entry.expires_at) : '永久';
    return '<tr><td><code>' + esc(entry.ip) + '</code></td><td style="font-size:12px">' + esc(entry.reason) +
      '</td><td style="font-size:12px">' + esc(fmtDate(entry.added_at)) + '</td><td style="font-size:12px">' + esc(expires) +
      '</td><td><button class="btn btn-ghost" data-action="removeBlacklistIP" data-ip="' + esc(entry.ip) + '">解除</button></td></tr>';
  }).join('');
  let html = '<table><thead><tr><th>IP</th><th>原因</th><th>添加时间</th><th>过期时间</th><th>操作</th></tr></thead><tbody>' + rows + '</tbody></table>';

  const violationKeys = Object.keys(violations || {});
  if (violationKeys.length) {
    html += '<div style="margin-top:14px"><div style="font-size:12px;color:#94a3b8;margin-bottom:8px;font-weight:600">限流违规计数（阈值: ' +
      (Number(threshold) || 0) + '）</div>';
    violationKeys.forEach(ip => {
      const count = Number(violations[ip]) || 0;
      const percent = threshold > 0 ? Math.min(100, Math.round(count / threshold * 100)) : 0;
      html += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px"><code style="font-size:12px;min-width:100px">' +
        esc(ip) + '</code><div class="violation-bar" style="flex:1"><div class="violation-fill" style="width:' + percent +
        '%"></div></div><span style="font-size:11px;color:#64748b">' + count + '/' + (Number(threshold) || 0) + '</span></div>';
    });
    html += '</div>';
  }
  container.innerHTML = html;
}

function updateBlSubmitLabel() {
  const raw = document.getElementById('bl-new-duration').value.trim();
  document.getElementById('bl-submit-btn').textContent =
    (raw === '' || Number(raw) === 0) ? '永久封禁' : '拉黑';
}

async function addBlacklistIP() {
  const ip = document.getElementById('bl-new-ip').value.trim();
  const reason = document.getElementById('bl-new-reason').value.trim();
  const rawDuration = document.getElementById('bl-new-duration').value.trim();
  const duration = rawDuration === '' ? 0 : Number(rawDuration);
  if (!ip) { toast('请输入 IP 地址', 'error'); return; }
  // 后端范围 0..525600（0 = 永久），超范围直接拦下，不发请求。
  if (!Number.isInteger(duration) || duration < 0 || duration > 525600) {
    toast('封禁时长需在 0-525600 分钟之间（0 = 永久）', 'error');
    return;
  }
  try {
    const { response, data } = await apiJSON('/api/security/blacklist', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: ip, reason: reason, duration_minutes: duration })
    });
    if (response.ok) {
      toast('已拉黑 ' + ip);
      document.getElementById('bl-new-ip').value = '';
      document.getElementById('bl-new-reason').value = '';
      document.getElementById('bl-new-duration').value = '';
      updateBlSubmitLabel();
      loadBlacklist();
    } else {
      toast(errorText(data, '拉黑失败'), 'error');
    }
  } catch (e) { toast('网络错误', 'error'); }
}

async function removeBlacklistIP(ip) {
  try {
    const { response, data } = await apiJSON('/api/security/blacklist/' + encodeURIComponent(ip), { method: 'DELETE' });
    if (response.ok) { toast('已解除拉黑'); loadBlacklist(); }
    else toast(errorText(data, '解除失败'), 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function updateBLThreshold() {
  const threshold = parseInt(document.getElementById('bl-threshold').value, 10) || 0;
  try {
    const { response } = await apiJSON('/api/security/blacklist-threshold', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ threshold: threshold })
    });
    if (response.ok) toast('阈值已更新'); else toast('更新失败', 'error');
  } catch (e) { toast('网络错误', 'error'); }
}

async function logout() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/login.html';
}

// --- Event delegation（CSP 禁止内联事件处理器） ---
const ACTIONS = {
  toggleDrawer: () => toggleDrawer(),
  logout: () => logout(),
  createTunnel: () => createTunnel(),
  closeDrawer: () => closeDrawer(),
  saveSettings: () => saveSettings(),
  changeAdminPassword: () => changeAdminPassword(),
  startTOTPSetup: () => startTOTPSetup(),
  confirmEnableTOTP: () => confirmEnableTOTP(),
  restartTOTPSetup: () => restartTOTPSetup(),
  cancelTOTPSetup: () => cancelTOTPSetup(),
  disableTOTP: () => disableTOTP(),
  cancelTOTPDisable: () => cancelTOTPDisable(),
  showTOTPRecover: () => showTOTPRecover(),
  recoverTOTP: () => recoverTOTP(),
  showTOTPDisable: () => showTOTPDisable(),
  switchSecTab: d => switchSecTab(d.tab),
  addGlobalWLIP: () => addGlobalWLIP(),
  updateBLThreshold: () => updateBLThreshold(),
  addBlacklistIP: () => addBlacklistIP(),
  closeDeviceModal: () => closeDeviceModal(),
  saveDeviceConfig: () => saveDeviceConfig(),
  regenDeviceKey: () => regenDeviceKey(),
  closeEditModal: () => closeEditModal(),
  saveTunnelEdit: () => saveTunnelEdit(),
  openDeviceModal: d => openDeviceModal(d.id),
  deleteDevice: d => deleteDevice(d.id),
  approveDevice: d => approveDevice(d.id),
  denyDevice: d => denyDevice(d.id),
  toggleTraffic: d => toggleTraffic(d.tid),
  setTrafficWindow: d => setTrafficWindow(d.window),
  openEditModal: d => openEditModal(d.tunnelId, d.localAddr, Number(d.localPort), d.protocol, Number(d.publicPort), d.exposure),
  retryTunnel: d => retryTunnel(d.id),
  deleteTunnel: d => deleteTunnel(d.id),
  removeGWLIP: d => removeGWLIP(Number(d.index)),
  removeBlacklistIP: d => removeBlacklistIP(d.ip),
};

document.addEventListener('click', event => {
  const el = event.target.closest('[data-action]');
  if (!el) return;
  const fn = ACTIONS[el.dataset.action];
  if (!fn) return;
  event.preventDefault();
  fn(el.dataset, el, event);
});

document.addEventListener('keydown', event => {
  if (event.key === 'Enter') {
    const enterEl = event.target.closest('[data-enter-action]');
    if (enterEl) {
      const fn = ACTIONS[enterEl.dataset.enterAction];
      if (fn) { event.preventDefault(); fn(enterEl.dataset, enterEl, event); return; }
    }
  }
  if (event.key === 'Enter' || event.key === ' ') {
    const el = event.target.closest('[data-action][role="button"]');
    if (el) { event.preventDefault(); el.click(); }
  }
});

document.addEventListener('input', event => {
  const el = event.target.closest('[data-input-action]');
  if (el && el.dataset.inputAction === 'updateBlSubmitLabel') updateBlSubmitLabel();
});

// --- Init ---
checkAuth();
checkHealth();
loadDevices();
loadPendingDevices();
loadTunnels();
loadPortStatus();
loadBackupStatus();
let pollBusy = false;
setInterval(async () => {
  if (document.hidden || pollBusy) return;
  pollBusy = true;
  try {
    await Promise.all([checkHealth(), loadDevices(), loadPendingDevices(), loadTunnels(), loadPortStatus(), loadBackupStatus()]);
  } finally {
    pollBusy = false;
  }
}, 10000);
// 状态列 2 秒刷新速率；页面隐藏时暂停，可见时立即补一次。
setInterval(refreshTunnelRates, 2000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    refreshTunnelRates();
    if (expandedTunnelId) loadTraffic();
    if (!pollBusy) {
      pollBusy = true;
      Promise.all([checkHealth(), loadDevices(), loadPendingDevices(), loadTunnels(), loadPortStatus(), loadBackupStatus()]).finally(() => { pollBusy = false; });
    }
  }
});
