/* ================================================
   RAKSHAK AI  —  charts.js
   ================================================ */

/* ── Model data ─────────────────────────────────── */
const MODEL_DATA = [
  { id:'gb',  name:'GBoost',  acc:97.4, f1:97.7, recall:98.9, precision:96.6 },
  { id:'xgb', name:'XGBoost', acc:97.1, f1:97.4, recall:98.3, precision:96.5 },
  { id:'mlp', name:'MLP',     acc:96.9, f1:98.9, recall:98.2, precision:96.3 },
  { id:'rf',  name:'RF',      acc:96.7, f1:97.1, recall:97.4, precision:96.7 },
  { id:'svm', name:'SVM',     acc:96.4, f1:96.8, recall:98.0, precision:95.7 },
  { id:'dt',  name:'DTree',   acc:96.0, f1:96.4, recall:96.1, precision:96.7 },
  { id:'knn', name:'KNN',     acc:93.8, f1:94.4, recall:94.1, precision:94.2 },
  { id:'lr',  name:'LR',      acc:93.4, f1:94.1, recall:95.3, precision:93.0 },
  { id:'nb',  name:'NB',      acc:60.5, f1:45.4, recall:29.4, precision:99.5 },
];

const LABELS = MODEL_DATA.map(m => m.name);

/* ── Chart defaults ─────────────────────────────── */
function chartDefaults() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#a0a0c8', font: { family: 'Syne' }, boxWidth: 14, padding: 16 } },
      tooltip: {
        backgroundColor: '#12112a',
        borderColor: 'rgba(255,255,255,0.1)',
        borderWidth: 1,
        titleColor: '#e0dff8',
        bodyColor: '#a0a0c8',
        padding: 12,
        callbacks: { label: ctx => ` ${ctx.dataset.label}: ${ctx.parsed.y.toFixed(1)}%` },
      },
    },
    scales: {
      x: {
        ticks: { color: '#55557a', font: { family: 'Syne', size: 11 } },
        grid:  { color: 'rgba(255,255,255,0.04)' },
      },
      y: {
        ticks: { color: '#55557a', font: { family: 'Syne', size: 11 }, callback: v => v + '%' },
        grid:  { color: 'rgba(255,255,255,0.04)' },
      },
    },
  };
}

/* ── 1. Accuracy Comparison ─────────────────────── */
function renderAccuracyChart() {
  const canvas = document.getElementById('chart-accuracy');
  if (!canvas) return;
  new Chart(canvas, {
    type: 'bar',
    data: {
      labels: LABELS,
      datasets: [{
        label: 'Test Accuracy',
        data: MODEL_DATA.map(m => m.acc),
        backgroundColor: MODEL_DATA.map((_, i) => i < 3 ? '#6c63ff' : '#6c63ff55'),
        borderRadius: 5,
        borderSkipped: false,
      }],
    },
    options: {
      ...chartDefaults(),
      scales: { ...chartDefaults().scales, y: { ...chartDefaults().scales.y, min: 55, max: 100 } },
    },
  });
}

/* ── 2. F1 Score Comparison ─────────────────────── */
function renderF1Chart() {
  const canvas = document.getElementById('chart-f1');
  if (!canvas) return;
  new Chart(canvas, {
    type: 'bar',
    data: {
      labels: LABELS,
      datasets: [{
        label: 'F1 Score',
        data: MODEL_DATA.map(m => m.f1),
        backgroundColor: MODEL_DATA.map((_, i) => i < 3 ? '#a09aff' : '#a09aff55'),
        borderRadius: 5,
        borderSkipped: false,
      }],
    },
    options: {
      ...chartDefaults(),
      scales: { ...chartDefaults().scales, y: { ...chartDefaults().scales.y, min: 40, max: 100 } },
    },
  });
}

/* ── 3. All Metrics — Top 3 ─────────────────────── */
function renderAllMetricsChart() {
  const canvas = document.getElementById('chart-all-metrics');
  if (!canvas) return;
  const top3 = MODEL_DATA.slice(0, 3);
  new Chart(canvas, {
    type: 'bar',
    data: {
      labels: top3.map(m => m.name),
      datasets: [
        { label:'Accuracy',  data: top3.map(m=>m.acc),       backgroundColor:'#6c63ff', borderRadius:3 },
        { label:'F1 Score',  data: top3.map(m=>m.f1),        backgroundColor:'#a09aff', borderRadius:3 },
        { label:'Recall',    data: top3.map(m=>m.recall),    backgroundColor:'#00e676', borderRadius:3 },
        { label:'Precision', data: top3.map(m=>m.precision), backgroundColor:'#ffab40', borderRadius:3 },
      ],
    },
    options: {
      ...chartDefaults(),
      scales: { ...chartDefaults().scales, y: { ...chartDefaults().scales.y, min: 94, max: 100 } },
    },
  });
}

/* ── 4. Phishing Count Pie ──────────────────────── */
function renderPieChart() {
  const canvas = document.getElementById('chart-pie');
  if (!canvas) return;
  new Chart(canvas, {
    type: 'doughnut',
    data: {
      labels: ['Legitimate (55.7%)', 'Phishing (44.3%)'],
      datasets: [{
        data: [55.7, 44.3],
        backgroundColor: ['#00e676', '#ff5252'],
        borderWidth: 0,
        hoverOffset: 8,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '62%',
      plugins: {
        legend: { position: 'bottom', labels: { color: '#a0a0c8', font: { family: 'Syne' }, boxWidth: 14, padding: 16 } },
        tooltip: {
          backgroundColor: '#12112a',
          borderColor: 'rgba(255,255,255,0.1)',
          borderWidth: 1,
          titleColor: '#e0dff8',
          bodyColor: '#a0a0c8',
          callbacks: { label: ctx => ` ${ctx.label}` },
        },
      },
    },
  });
}

/* ── 5. Feature Importance (horizontal bar) ─────── */
const FEATURES = [
  { name:'URL_Length',        imp: 14.2 },
  { name:'Having_IP_Addr',    imp: 11.8 },
  { name:'Prefix_Suffix',     imp:  9.7 },
  { name:'SSLfinal_State',    imp:  8.9 },
  { name:'Web_Traffic',       imp:  8.1 },
  { name:'Domain_Age',        imp:  7.6 },
  { name:'Google_Index',      imp:  6.8 },
  { name:'Page_Rank',         imp:  6.5 },
  { name:'Subdomain_Level',   imp:  5.8 },
  { name:'Favicon',           imp:  5.2 },
];

function renderFeatureChart() {
  const canvas = document.getElementById('chart-features');
  if (!canvas) return;
  new Chart(canvas, {
    type: 'bar',
    data: {
      labels: FEATURES.map(f => f.name),
      datasets: [{
        label: 'Importance (%)',
        data: FEATURES.map(f => f.imp),
        backgroundColor: '#6c63ff88',
        borderColor: '#6c63ff',
        borderWidth: 1,
        borderRadius: 3,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: '#12112a',
          borderColor: 'rgba(255,255,255,0.1)',
          borderWidth: 1,
          titleColor: '#e0dff8',
          bodyColor: '#a0a0c8',
          padding: 10,
          callbacks: { label: ctx => ` Importance: ${ctx.parsed.x.toFixed(1)}%` },
        },
      },
      scales: {
        x: { ticks: { color:'#55557a', font:{family:'Syne',size:11}, callback: v => v+'%' }, grid: { color:'rgba(255,255,255,0.04)' } },
        y: { ticks: { color:'#a0a0c8', font:{family:'Syne',size:11} }, grid: { color:'rgba(255,255,255,0.04)' } },
      },
    },
  });
}

/* ── Auto render ────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  renderAccuracyChart();
  renderF1Chart();
  renderAllMetricsChart();
  renderPieChart();
  renderFeatureChart();
});
