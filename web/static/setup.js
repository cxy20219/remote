let recoveryCodes = [];
let totpEnabled = false;

const ERROR_TEXT = {
  'password must be at least 12 characters and use at least 3 character types': '密码至少 12 位，且包含大写/小写/数字/符号中的至少 3 类',
  'invalid or expired setup token': '初始化令牌无效或已过期',
  'setup requires loopback access or a valid setup token': '请从服务器本机访问，或填写一次性初始化令牌',
  'server is already initialized': '服务已经初始化，请直接登录',
  'too many setup attempts': '尝试次数过多，请稍后再试',
  'totp setup is not pending or has expired': '二维码已过期，请重新生成',
  'invalid totp code': '动态码错误',
  'state encryption is required to enable TOTP; set GOREMOTE_STATE_KEY or --state-key first': '未配置 state 加密密钥，无法启用两步验证'
};

function $(id) { return document.getElementById(id); }

function showError(message) {
  const el = $('error');
  el.textContent = message || '';
  el.classList.toggle('show', !!message);
}

function showStatus(message, warn) {
  const el = $('totp-status');
  el.textContent = message || '';
  el.classList.toggle('show', !!message);
  el.classList.toggle('warn', !!warn);
}

function errorText(data, fallback) {
  const raw = (data && data.error) || '';
  return ERROR_TEXT[raw] || raw || fallback;
}

function showStep(step) {
  for (let i = 1; i <= 3; i++) {
    $('panel-' + i).classList.toggle('active', i === step);
    $('step-ind-' + i).classList.toggle('active', i === step);
    $('step-ind-' + i).classList.toggle('done', i < step);
  }
  showError('');
}

function passwordProblem(pwd) {
  if (pwd.length < 12) { return '密码至少 12 位'; }
  let classes = 0;
  if (/[a-z]/.test(pwd)) { classes++; }
  if (/[A-Z]/.test(pwd)) { classes++; }
  if (/[0-9]/.test(pwd)) { classes++; }
  if (/[^a-zA-Z0-9\s]/.test(pwd)) { classes++; }
  if (classes < 3) { return '至少包含大写/小写/数字/符号中的 3 类'; }
  return '';
}

async function submitPassword() {
  const pwd = $('password').value;
  const confirm = $('confirm').value;
  const token = $('setup-token').value.trim();
  const problem = passwordProblem(pwd);
  if (problem) { showError(problem); return; }
  if (pwd !== confirm) { showError('两次输入的密码不一致'); return; }

  const btn = $('password-btn');
  btn.disabled = true;
  showError('');
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (token) { headers['X-Setup-Token'] = token; }
    const r = await fetch('/api/setup/password', {
      method: 'POST', headers: headers, body: JSON.stringify({ password: pwd })
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      $('password').value = '';
      $('confirm').value = '';
      $('setup-token').value = '';
      showStep(2);
      return;
    }
    if (r.status === 409) {
      showError(errorText(d, '服务已经初始化'));
      setTimeout(function () { window.location.href = '/login.html'; }, 1500);
      return;
    }
    showError(errorText(d, '初始化失败'));
  } catch (e) {
    showError('网络错误');
  } finally {
    btn.disabled = false;
  }
}

let totpStartInFlight = false;
async function startTOTP() {
  if (totpStartInFlight) return;
  totpStartInFlight = true;
  showStatus('正在生成二维码...');
  try {
    const r = await fetch('/api/setup/totp/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      if (r.status === 409 && /state encryption/.test(d.error || '')) {
        showStatus('未配置 GOREMOTE_STATE_KEY，暂时无法启用两步验证；可以先跳过，稍后在管理面板启用。', true);
      } else if (r.status === 409) {
        showStatus('初始化窗口已结束，可以先跳过，登录后在管理面板启用两步验证。', true);
      } else {
        showStatus(errorText(d, '生成二维码失败'), true);
      }
      return;
    }
    $('qr').src = d.qr_data_url;
    $('secret').textContent = d.secret;
    $('qr-panel').style.display = 'block';
    $('totp-start-btn').disabled = true;
    $('code').value = '';
    $('code').focus();
    showStatus('');
  } catch (e) {
    showStatus('网络错误', true);
  } finally {
    totpStartInFlight = false;
  }
}

async function enableTOTP() {
  const code = $('code').value.trim();
  if (!code) { showStatus('请输入动态码', true); return; }
  $('totp-enable-btn').disabled = true;
  showStatus('');
  try {
    const r = await fetch('/api/setup/totp/enable', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: code })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      showStatus(errorText(d, '验证失败'), true);
      return;
    }
    // 恢复码只在内存里渲染，不写 localStorage/sessionStorage；刷新即丢（有意为之）。
    recoveryCodes = d.recovery_codes || [];
    renderRecoveryCodes();
    $('qr-panel').querySelector('.qr-wrap').style.display = 'none';
    $('recovery-panel').style.display = 'block';
    totpEnabled = true;
    showStatus('两步验证已启用。');
  } catch (e) {
    showStatus('网络错误', true);
  } finally {
    $('totp-enable-btn').disabled = false;
  }
}

function renderRecoveryCodes() {
  const box = $('recovery-codes');
  box.textContent = '';
  for (const code of recoveryCodes) {
    const line = document.createElement('div');
    line.textContent = code;
    box.appendChild(line);
  }
}

async function copyRecoveryCodes() {
  const text = recoveryCodes.join('\n');
  try {
    await navigator.clipboard.writeText(text);
    showStatus('已复制到剪贴板，请粘贴到密码管理器后清除剪贴板。');
  } catch (e) {
    showStatus('复制失败，请手动抄写。', true);
  }
}

async function skipTOTP() {
  try {
    await fetch('/api/setup/totp/skip', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
    });
  } catch (e) { /* 窗口可能已结束，仍允许完成 */ }
  totpEnabled = false;
  finishSetup();
}

function finishSetup() {
  recoveryCodes = [];
  const box = $('recovery-codes');
  if (box) box.textContent = '';
  $('done-text').textContent = totpEnabled
    ? '初始化完成，两步验证已启用。'
    : '初始化完成。尚未启用两步验证，可以在管理面板里随时开启。';
  showStep(3);
}

// CSP 禁止内联事件处理器：事件委托处理 data-action / data-enter-action。
const ACTIONS = {
  submitPassword: () => submitPassword(),
  startTOTP: () => startTOTP(),
  enableTOTP: () => enableTOTP(),
  copyRecoveryCodes: () => copyRecoveryCodes(),
  finishSetup: () => finishSetup(),
  skipTOTP: () => skipTOTP(),
  gotoHome: () => { window.location.href = '/'; },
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
  if (event.key !== 'Enter') return;
  const el = event.target.closest('[data-enter-action]');
  if (!el) return;
  const fn = ACTIONS[el.dataset.enterAction];
  if (!fn) return;
  event.preventDefault();
  fn(el.dataset, el, event);
});

(async function initPage() {
  try {
    const r = await fetch('/api/setup/status', { cache: 'no-store' });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { throw new Error('status'); }
    if (!d.needs_setup) {
      window.location.href = '/login.html';
      return;
    }
    if (!d.loopback) { $('token-group').style.display = 'block'; }
  } catch (e) {
    showError('无法获取初始化状态，请刷新重试');
  }
})();
