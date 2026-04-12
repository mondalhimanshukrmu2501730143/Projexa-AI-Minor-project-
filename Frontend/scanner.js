/* ================================================
   RAKSHAK AI  —  scanner.js
   ================================================ */

/* ══ URL SCANNER ════════════════════════════════════ */
let selectedModel = 'gb';

function initScanner() {
  /* model card selection */
  document.querySelectorAll('.model-card').forEach(card => {
    card.addEventListener('click', () => {
      document.querySelectorAll('.model-card').forEach(c => c.classList.remove('selected'));
      card.classList.add('selected');
      selectedModel = card.dataset.model;
    });
  });

  /* analyze button */
  const analyzeBtn = document.getElementById('analyze-btn');
  const urlInput   = document.getElementById('url-input');
  const resultBox  = document.getElementById('scan-result-box');

  analyzeBtn && analyzeBtn.addEventListener('click', doScan);
  urlInput   && urlInput.addEventListener('keydown', e => { if (e.key === 'Enter') doScan(); });

  /* test URL pills */
  document.querySelectorAll('.test-url-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      urlInput.value = pill.dataset.url;
      urlInput.focus();
    });
  });

  async function doScan() {
    const url = urlInput && urlInput.value.trim();
    if (!url) {
      showAlert('scanner-alert', 'Please enter a URL to scan.'); return;
    }
    hideAlert('scanner-alert');

    /* show loading */
    resultBox.innerHTML = `
      <div style="padding:2rem;text-align:center">
        <div class="spinner" style="margin:0 auto 1rem"></div>
        <div style="color:var(--accent-lite);font-weight:700">Analyzing with ${getModelName(selectedModel)}...</div>
        <div style="color:var(--text-muted);font-size:.82rem;margin-top:.3rem">Extracting URL features & scanning patterns</div>
      </div>`;

    const data = await API.post('/api/predict', { url, model: selectedModel });

    if (data.error) {
      resultBox.innerHTML = `<div class="card-body" style="color:var(--danger)">${data.error}</div>`;
      return;
    }

    const col   = data.safe ? 'var(--success)' : 'var(--danger)';
    const icon  = data.safe ? '✅' : '🚨';
    const label = data.safe ? 'URL APPEARS TO BE SAFE' : 'URL APPEARS TO BE UNSAFE';
    const flagsHtml = data.flags && data.flags.length
      ? data.flags.map(f => `<div class="scan-flag-item"><span>▸</span>${f}</div>`).join('')
      : '';

    resultBox.innerHTML = `
      <div class="scan-result-box fade-up">
        <div class="scan-result-icon">${icon}</div>
        <div class="scan-result-verdict" style="color:${col}">${label}</div>
        <div style="color:var(--text-muted);font-size:.82rem;margin-bottom:.5rem">Model: ${data.model_name} &nbsp;·&nbsp; Confidence: ${data.confidence}%</div>
        <div class="scan-result-url">${data.url}</div>
        ${flagsHtml ? `<div class="scan-flags">${flagsHtml}</div>` : ''}
        <div style="background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:8px;padding:.75rem 1rem;font-size:.84rem;color:var(--text-dim);margin:.8rem 0;text-align:left">
          <span style="color:var(--text-muted);font-size:.7rem;font-weight:700;letter-spacing:.8px;text-transform:uppercase;display:block;margin-bottom:.3rem">Analysis</span>
          ${data.reason}
        </div>
        <div class="scan-actions">
          <button class="btn btn-outline btn-sm" onclick="urlInput && (urlInput.value=''); document.getElementById('scan-result-box').innerHTML=''">Clear</button>
          ${data.safe
            ? `<button class="btn btn-success btn-sm" onclick="window.open('${data.url.startsWith('http') ? data.url : 'https://' + data.url}','_blank')">✓ Continue to Website</button>`
            : `<button class="btn btn-outline btn-sm" style="border-color:var(--danger);color:var(--danger)" onclick="window.open('${data.url.startsWith('http') ? data.url : 'https://' + data.url}','_blank')">⚠ Proceed with Caution</button>`
          }
        </div>
        <div style="color:var(--text-muted);font-size:.74rem;margin-top:.8rem">Scanned: ${data.scanned_at}</div>
      </div>`;

    /* refresh recent scans */
    loadRecentScans();
  }
}

function getModelName(id) {
  const names = { gb:'Gradient Boosting', xgb:'XGBoost', mlp:'Multi-Layer Perceptron' };
  return names[id] || id;
}

/* ══ HISTORY PAGE ═══════════════════════════════════ */
function initHistory() {
  loadFullHistory();

  document.getElementById('search-scans') &&
    document.getElementById('search-scans').addEventListener('input', filterHistory);

  document.getElementById('filter-result') &&
    document.getElementById('filter-result').addEventListener('change', filterHistory);
}

let allScans = [];

async function loadFullHistory() {
  const tableBody = document.getElementById('history-table-body');
  const statsDiv  = document.getElementById('history-stats');
  if (!tableBody) return;

  tableBody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:2rem">${spinnerHTML()}</td></tr>`;

  const data = await API.get('/api/my-scans?limit=200');

  if (statsDiv) {
    statsDiv.innerHTML = `
      <div class="stat-card"><div class="stat-label">Total Scans</div><div class="stat-value text-accent">${data.total}</div></div>
      <div class="stat-card"><div class="stat-label">Safe URLs</div><div class="stat-value text-success">${data.safe}</div></div>
      <div class="stat-card"><div class="stat-label">Phishing Detected</div><div class="stat-value text-danger">${data.phishing}</div></div>
      <div class="stat-card"><div class="stat-label">Detection Rate</div><div class="stat-value text-warning">${data.total > 0 ? ((data.phishing/data.total)*100).toFixed(1) : 0}%</div></div>`;
  }

  allScans = data.scans || [];
  renderHistoryTable(allScans);
}

function renderHistoryTable(scans) {
  const tableBody = document.getElementById('history-table-body');
  if (!tableBody) return;

  if (!scans.length) {
    tableBody.innerHTML = `<tr><td colspan="6"><div class="empty-state"><div class="empty-icon">🔍</div><div class="empty-text">No scans yet. Go to URL Scanner to start!</div></div></td></tr>`;
    return;
  }

  tableBody.innerHTML = scans.map(s => `
    <tr>
      <td class="mono text-accent" title="${s.url}" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${truncateUrl(s.url, 48)}</td>
      <td>${s.model_name}</td>
      <td>${safeBadge(s.safe)}</td>
      <td class="mono">${s.confidence != null ? s.confidence + '%' : '—'}</td>
      <td style="color:var(--text-muted);font-size:.8rem">${s.scanned_at}</td>
      <td><button class="del-btn" onclick="deleteScan(${s.id})">✕ Delete</button></td>
    </tr>`).join('');
}

function filterHistory() {
  const q      = (document.getElementById('search-scans')?.value || '').toLowerCase();
  const filter = document.getElementById('filter-result')?.value || 'all';
  let filtered = allScans.filter(s => {
    const matchQ = s.url.toLowerCase().includes(q) || s.model_name.toLowerCase().includes(q);
    const matchF = filter === 'all' || (filter === 'safe' && s.safe) || (filter === 'phishing' && !s.safe);
    return matchQ && matchF;
  });
  renderHistoryTable(filtered);
}

async function deleteScan(id) {
  if (!confirm('Delete this scan record?')) return;
  await API.del(`/api/delete-scan/${id}`);
  allScans = allScans.filter(s => s.id !== id);
  renderHistoryTable(allScans);
}

/* ══ RECENT SCANS (sidebar widget on scanner page) ══ */
async function loadRecentScans() {
  const el = document.getElementById('recent-scans-list');
  if (!el) return;
  const data = await API.get('/api/my-scans?limit=6');
  if (!data.scans || !data.scans.length) {
    el.innerHTML = '<div style="color:var(--text-muted);font-size:.82rem;padding:.5rem 0">No scans yet.</div>';
    return;
  }
  el.innerHTML = data.scans.map(s => `
    <div style="padding:.6rem 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
      <div style="flex:1;min-width:0">
        <div class="mono text-accent" style="font-size:.75rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${truncateUrl(s.url, 36)}</div>
        <div style="color:var(--text-muted);font-size:.72rem;margin-top:2px">${s.model_name} · ${s.scanned_at}</div>
      </div>
      ${safeBadge(s.safe)}
    </div>`).join('');
}

/* ── Auto-init ──────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  initScanner();
  initHistory();
  loadRecentScans();
});
