/* ================================================
   RAKSHAK AI  —  auth.js  (Login & Register)
   ================================================ */

/* ══ LOGIN ══════════════════════════════════════════ */
function initLogin() {
  const form    = document.getElementById('login-form');
  const userIn  = document.getElementById('username');
  const passIn  = document.getElementById('password');
  const btn     = document.getElementById('login-btn');
  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert('login-alert');

    const username = userIn.value.trim();
    const password = passIn.value;

    if (!username || !password) {
      showAlert('login-alert', 'Please enter username and password.'); return;
    }

    setLoading(btn, true);
    btn.innerHTML = '<span class="spinner spinner-sm" style="display:inline-block;margin:0"></span>';

    const data = await API.post('/api/login', { username, password });

    if (data.success) {
      window.location.href = '/dashboard';
    } else {
      showAlert('login-alert', data.error || 'Login failed. Please try again.');
      setLoading(btn, false);
      btn.innerHTML = 'Login to Dashboard <span>→</span>';
    }
  });

  /* toggle password */
  document.querySelectorAll('.pw-toggle').forEach(t => {
    t.addEventListener('click', () => {
      const inp = t.previousElementSibling || document.getElementById(t.dataset.for);
      if (!inp) return;
      if (inp.type === 'password') { inp.type = 'text'; t.textContent = '🙈'; }
      else                          { inp.type = 'password'; t.textContent = '👁'; }
    });
  });
}

/* ══ REGISTER ═══════════════════════════════════════ */
function initRegister() {
  const form    = document.getElementById('register-form');
  const userIn  = document.getElementById('username');
  const emailIn = document.getElementById('email');
  const passIn  = document.getElementById('password');
  const confIn  = document.getElementById('confirm-password');
  const btn     = document.getElementById('register-btn');
  if (!form) return;

  /* password strength meter */
  passIn && passIn.addEventListener('input', () => {
    updateStrength(passIn.value);
    updateRequirements(passIn.value);
    if (confIn.value) checkMatch();
  });

  confIn && confIn.addEventListener('input', checkMatch);

  function updateStrength(pw) {
    const segs = document.querySelectorAll('.pw-seg');
    const hint = document.getElementById('pw-hint');
    if (!segs.length) return;
    let score = 0;
    if (pw.length >= 6)  score++;
    if (pw.length >= 10) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
    if (/[0-9]/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;

    const level = score <= 1 ? 'weak' : score <= 3 ? 'fair' : 'strong';
    const labels = { weak: 'Weak', fair: 'Fair', strong: 'Strong' };

    segs.forEach((s, i) => {
      s.className = 'pw-seg';
      if (pw.length === 0) return;
      if (level === 'weak'   && i < 1) s.classList.add('weak');
      if (level === 'fair'   && i < 3) s.classList.add('fair');
      if (level === 'strong')          s.classList.add('strong');
    });

    if (hint) {
      hint.textContent = pw.length > 0 ? `Password strength: ${labels[level]}` : '';
      hint.style.color = level === 'weak' ? 'var(--danger)' : level === 'fair' ? 'var(--warning)' : 'var(--success)';
    }
  }

  function updateRequirements(pw) {
    const items = {
      'req-len':    pw.length >= 6,
      'req-upper':  /[A-Z]/.test(pw),
      'req-num':    /[0-9]/.test(pw),
    };
    Object.entries(items).forEach(([id, ok]) => {
      const el = document.getElementById(id);
      if (el) el.className = ok ? 'ok' : '';
    });
  }

  function checkMatch() {
    const el = document.getElementById('match-hint');
    if (!el) return;
    if (!confIn.value) { el.textContent = ''; return; }
    if (passIn.value === confIn.value) {
      el.textContent = '✓ Passwords match'; el.style.color = 'var(--success)';
    } else {
      el.textContent = '✗ Passwords do not match'; el.style.color = 'var(--danger)';
    }
  }

  /* submit */
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert('register-alert');

    const username = userIn.value.trim();
    const email    = emailIn.value.trim();
    const password = passIn.value;
    const confirm  = confIn.value;

    if (!username || !email || !password || !confirm) {
      showAlert('register-alert', 'All fields are required.'); return;
    }
    if (password !== confirm) {
      showAlert('register-alert', 'Passwords do not match.'); return;
    }
    if (password.length < 6) {
      showAlert('register-alert', 'Password must be at least 6 characters.'); return;
    }

    const terms = document.getElementById('terms-check');
    if (terms && !terms.checked) {
      showAlert('register-alert', 'Please accept the terms and conditions.'); return;
    }

    setLoading(btn, true);
    btn.innerHTML = '<span class="spinner spinner-sm" style="display:inline-block;margin:0"></span> Creating account...';

    const data = await API.post('/api/register', { username, email, password });

    if (data.success) {
      showAlert('register-alert', `Welcome, ${data.username}! Redirecting...`, 'success');
      setTimeout(() => window.location.href = '/dashboard', 1200);
    } else {
      showAlert('register-alert', data.error || 'Registration failed. Please try again.');
      setLoading(btn, false);
      btn.innerHTML = 'Create Account <span>→</span>';
    }
  });

  /* toggle passwords */
  document.querySelectorAll('.pw-toggle').forEach(t => {
    t.addEventListener('click', () => {
      const targetId = t.dataset.for;
      const inp = targetId ? document.getElementById(targetId) : t.closest('.input-icon-wrap').querySelector('input');
      if (!inp) return;
      if (inp.type === 'password') { inp.type = 'text'; t.textContent = '🙈'; }
      else                          { inp.type = 'password'; t.textContent = '👁'; }
    });
  });
}

/* ── Auto-init ──────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  initLogin();
  initRegister();
});
