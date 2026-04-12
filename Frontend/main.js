/* ================================================
   RAKSHAK AI  —  main.js  (Global Utilities)
   ================================================ */

/* ── API helper ─────────────────────────────────── */
const API = {
  post: async (url, data) => {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
      credentials: 'include',
    });
    return r.json();
  },
  get: async (url) => {
    const r = await fetch(url, { credentials: 'include' });
    return r.json();
  },
  del: async (url) => {
    const r = await fetch(url, { method: 'DELETE', credentials: 'include' });
    return r.json();
  },
};

/* ── Alert box helper ───────────────────────────── */
function showAlert(elId, message, type = 'danger') {
  const el = document.getElementById(elId);
  if (!el) return;
  el.className = `alert alert-${type} show`;
  el.textContent = message;
  if (type === 'success') {
    setTimeout(() => el.classList.remove('show'), 4000);
  }
}

function hideAlert(elId) {
  const el = document.getElementById(elId);
  if (el) el.classList.remove('show');
}

/* ── Loading state helper ───────────────────────── */
function setLoading(btn, loading, text = null) {
  if (!btn) return;
  btn.disabled = loading;
  if (text) btn.textContent = loading ? '...' : text;
}

/* ── Spinner html ───────────────────────────────── */
function spinnerHTML(size = '') {
  return `<div class="spinner ${size}" style="margin:2rem auto"></div>`;
}

/* ── Format date ────────────────────────────────── */
function fmtDate(str) {
  return str || '—';
}

/* ── Badge html ─────────────────────────────────── */
function safeBadge(isSafe) {
  return isSafe
    ? '<span class="badge badge-safe">SAFE</span>'
    : '<span class="badge badge-phish">PHISHING</span>';
}

/* ── Truncate URL ───────────────────────────────── */
function truncateUrl(url, max = 50) {
  return url.length > max ? url.slice(0, max) + '…' : url;
}

/* ── Risk colour ────────────────────────────────── */
function riskColor(score) {
  if (score < 30) return '#00e676';
  if (score < 50) return '#88cc00';
  if (score < 65) return '#ffab40';
  if (score < 80) return '#ff7700';
  return '#ff5252';
}

/* ── SVG Gauge ──────────────────────────────────── */
function renderGauge(containerId, score) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const r = 48, circ = 2 * Math.PI * r;
  const dash = (score / 100) * circ;
  const col  = riskColor(score);
  el.innerHTML = `
    <svg width="120" height="120" class="gauge-ring">
      <circle class="gauge-track" cx="60" cy="60" r="${r}" stroke-width="9"/>
      <circle class="gauge-fill" cx="60" cy="60" r="${r}" stroke="${col}"
        stroke-width="9" stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}"
        style="filter:drop-shadow(0 0 5px ${col}88)"/>
    </svg>
    <div class="gauge-text">
      <span style="color:${col};font-size:1.6rem;font-weight:900;line-height:1">${score}</span>
      <span style="color:var(--text-muted);font-size:0.65rem;font-weight:700;letter-spacing:.5px">RISK</span>
    </div>`;
}

/* ── Logout ─────────────────────────────────────── */
async function logout() {
  await API.post('/api/logout', {});
  window.location.href = '/';
}
