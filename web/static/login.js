let challenge = '';
let challengeDeadline = 0;   // 挑战过期时刻（毫秒时间戳）
let challengeTimer = null;

const ERROR_TEXT = {
  'invalid password': '密码错误',
  'invalid totp code': '动态码错误',
  'invalid or expired challenge': '验证已过期，请重新输入密码',
  'admin login temporarily locked': '尝试次数过多，请稍后再试',
  'too many requests, try again later': '操作过于频繁，请稍后再试',
  'totp is not enabled': '两步验证未启用，请重新登录',
  'two-factor authentication is misconfigured; check server logs': '服务端动态码配置异常，请改用恢复码登录',
  'setup required': '服务尚未初始化，正在跳转初始化向导'
};

function showError(message) {
  const err = document.getElementById('error');
  err.textContent = message;
  err.classList.add('show');
}

function errorMessage(data, fallback) {
  const raw = (data && data.error) || '';
  return ERROR_TEXT[raw] || raw || fallback;
}

// 429 优先用 Retry-After 给出可执行的等待时间，而不是只丢一句英文原文。
function failureMessage(r, data, fallback) {
  if (r.status === 429) {
    const wait = Number(r.headers.get('Retry-After') || 0);
    if (wait > 0) { return '操作过于频繁，请 ' + wait + ' 秒后再试'; }
  }
  return errorMessage(data, fallback);
}

function stopCountdown() {
  if (challengeTimer) { clearInterval(challengeTimer); challengeTimer = null; }
  const el = document.getElementById('totp-countdown');
  el.classList.remove('show');
  el.classList.remove('warn');
  el.textContent = '';
}

// 挑战有 TTL：页面停着不动时也要自己退场，否则主按钮会一直拿死令牌重放。
function startCountdown() {
  stopCountdown();
  const el = document.getElementById('totp-countdown');
  el.classList.add('show');
  const tick = () => {
    const left = Math.max(0, Math.ceil((challengeDeadline - Date.now()) / 1000));
    if (left <= 0) { expireChallenge('验证已过期，请重新输入密码'); return; }
    const m = Math.floor(left / 60), s = left % 60;
    el.textContent = '本步骤有效 ' + m + ':' + String(s).padStart(2, '0');
    if (left <= 30) { el.classList.add('warn'); } else { el.classList.remove('warn'); }
  };
  tick();
  challengeTimer = setInterval(tick, 1000);
}

// 挑战失效（用尽/过期/服务端已删）时清掉本地令牌并退回密码步骤，
// 避免「点登录永远提示验证已过期」这种死循环。
function expireChallenge(message) {
  stopCountdown();
  challenge = '';
  document.getElementById('totp-code').value = '';
  document.getElementById('totp-group').style.display = 'none';
  document.getElementById('back-actions').style.display = 'none';
  document.getElementById('password-group').style.display = 'block';
  document.getElementById('subtitle').textContent = 'SSH 隧道管理面板';
  document.getElementById('password').focus();
  if (message) { showError(message); }
}

async function login() {
  if (challenge) { submitTOTP(); return; }
  const pwd = document.getElementById('password');
  if (!pwd.value) { showError('请输入密码'); return }
  await submitPassword(pwd.value);
}

// 第一步：密码换挑战（或未启用 TOTP 时直接拿会话）。
async function submitPassword(password) {
  const btn = document.getElementById('login-btn');
  const loading = document.getElementById('loading');
  document.getElementById('error').classList.remove('show');
  btn.disabled = true; loading.classList.add('show');
  try {
    const r = await fetch('/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: password })
    });
    const d = await r.json().catch(() => ({}));
    if (r.status === 409 && (d.error || '') === 'setup required') {
      window.location.href = '/setup.html';
      return;
    }
    if (r.ok && d.status === 'totp_required') {
      challenge = d.challenge;
      const ttl = Number(d.expires_in) > 0 ? Number(d.expires_in) : 300;
      challengeDeadline = Date.now() + ttl * 1000;
      document.getElementById('password').value = '';
      document.getElementById('password-group').style.display = 'none';
      document.getElementById('totp-group').style.display = 'block';
      document.getElementById('back-actions').style.display = 'flex';
      document.getElementById('subtitle').textContent = d.recovery_only ? '两步验证 · 请使用恢复码' : '两步验证';
      document.getElementById('totp-code').placeholder = d.recovery_only
        ? '服务端动态码不可用，请输入 12 位恢复码'
        : '验证器 6 位动态码，或 12 位恢复码';
      document.getElementById('totp-code').value = '';
      startCountdown();
      document.getElementById('totp-code').focus();
    } else if (r.ok) {
      stopCountdown();
      window.location.href = '/';
    } else {
      showError(failureMessage(r, d, '登录失败'));
    }
  } catch (e) {
    showError('网络错误');
  } finally {
    btn.disabled = false; loading.classList.remove('show');
  }
}

// 第二步：挑战 + 动态码/恢复码换会话。
async function submitTOTP() {
  if (!challenge) { expireChallenge('验证已过期，请重新输入密码'); return; }
  const input = document.getElementById('totp-code');
  const btn = document.getElementById('login-btn');
  const loading = document.getElementById('loading');
  document.getElementById('error').classList.remove('show');
  if (!input.value) { showError('请输入动态码或恢复码'); return }
  btn.disabled = true; loading.classList.add('show');
  try {
    const r = await fetch('/api/login/totp', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge: challenge, code: input.value })
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      stopCountdown();
      window.location.href = '/';
      return;
    }
    const raw = (d && d.error) || '';
    // 挑战已作废：必须清掉本地令牌，否则之后每次都提交同一个死令牌。
    if (raw === 'invalid or expired challenge' || raw === 'totp is not enabled') {
      expireChallenge('验证已过期，请重新输入密码');
      return;
    }
    showError(failureMessage(r, d, '验证失败'));
    input.select();
  } catch (e) {
    showError('网络错误');
  } finally {
    btn.disabled = false; loading.classList.remove('show');
  }
}

// 重新获取验证码 = 退回密码步骤重新登录。不再用内存里的明文密码换挑战：
// 那既会让密码驻留页面内存，又会消耗登录限流配额（连点会把自己卡住）。
function requestNewChallenge() {
  expireChallenge('请输入密码，重新获取验证码');
}

function backToPassword() {
  expireChallenge('');
  document.getElementById('error').classList.remove('show');
}

// CSP 禁止内联事件处理器：静态页只带 data-action/data-enter-action，事件在此委托。
const ACTIONS = {
  login: () => login(),
  requestNewChallenge: () => requestNewChallenge(),
  backToPassword: () => backToPassword(),
  submitTOTP: () => submitTOTP(),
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
