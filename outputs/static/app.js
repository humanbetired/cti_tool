let allCVEs      = [];
let activeFilter = 'ALL';
let pdfPath      = '';
let docxPath     = '';
let playbookPath = '';
let chartTier, chartTrend, chartVendors;
let currentFilter = 'ALL';
let allData = [];

// ── Sections ────────────────────────────────────────────────────────────────

function showSection(name, el) {
  ['overview','cves','narrative','rss','reports'].forEach(s => {
    document.getElementById('section-' + s).style.display = s === name ? '' : 'none';
  });
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
  if (name === 'rss') loadRss();
}

// ── Pipeline ────────────────────────────────────────────────────────────────

async function triggerPipeline() {
  await fetch('/api/pipeline/run', { method: 'POST' });
  pollPipeline();
}

function setPipelineUI(state, text) {
  document.getElementById('pipeline-spinner').style.display   = state === 'running' ? '' : 'none';
  document.getElementById('pipeline-dot-done').style.display  = state === 'done'    ? '' : 'none';
  document.getElementById('pipeline-dot-error').style.display = state === 'error'   ? '' : 'none';
  document.getElementById('btn-sync').style.display           = state !== 'running' ? '' : 'none';
  document.getElementById('pipeline-text').innerHTML          = text;
  const bar = document.getElementById('pipeline-bar');
  bar.className = 'pipeline-bar' + (state === 'done' ? ' done' : state === 'error' ? ' error' : '');
}

async function pollPipeline() {
  const res  = await fetch('/api/pipeline/status');
  const data = await res.json();

  if (data.running) {
    setPipelineUI('running', `<span>${data.step}</span>`);
    setTimeout(pollPipeline, 1500);
    return;
  }

  if (data.error) {
    setPipelineUI('error', `Pipeline error: <span style="color:var(--critical)">${data.error}</span>`);
    return;
  }

  if (data.done) {
    setPipelineUI('done', `Pipeline complete — last run: <span>${data.started_at}</span>`);
    loadDashboardData();
    return;
  }

  setPipelineUI('running', '<span>Starting pipeline...</span>');
  await fetch('/api/pipeline/run', { method: 'POST' });
  setTimeout(pollPipeline, 1500);
}

// ── Dashboard data ───────────────────────────────────────────────────────────

function scoreColor(score) {
  if (score >= 70) return '#e8453c';
  if (score >= 40) return '#f59e0b';
  if (score >= 20) return '#3b82f6';
  return '#10b981';
}

async function loadDashboardData() {
  const stats = await fetch('/api/stats').then(r => r.json());
  document.getElementById('m-total').textContent    = stats.total;
  document.getElementById('m-critical').textContent = stats.critical;
  document.getElementById('m-high').textContent     = stats.high;
  document.getElementById('m-medium').textContent   = stats.medium;
  document.getElementById('m-low').textContent      = stats.low;
  document.getElementById('m-ransom').textContent   = stats.ransomware;
  document.getElementById('m-overdue').textContent  = stats.overdue;

  const clr = {
    critical: '#e8453c', high: '#f59e0b', medium: '#3b82f6',
    low: '#10b981', accent: '#6366f1', muted: '#6b7280', text: '#e2e6ef'
  };

  const chartBase = { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } };

  if (chartTier)    { chartTier.destroy();    chartTier    = null; }
  if (chartTrend)   { chartTrend.destroy();   chartTrend   = null; }
  if (chartVendors) { chartVendors.destroy(); chartVendors = null; }

  const tierData   = await fetch('/api/tier-distribution').then(r => r.json());
  const tierColors = { CRITICAL: clr.critical, HIGH: clr.high, MEDIUM: clr.medium, LOW: clr.low };
  chartTier = new Chart(document.getElementById('chart-tier'), {
    type: 'doughnut',
    data: {
      labels: tierData.map(d => d.priority_tier),
      datasets: [{ data: tierData.map(d => d.count),
        backgroundColor: tierData.map(d => tierColors[d.priority_tier] || clr.muted),
        borderWidth: 0, hoverOffset: 6 }]
    },
    options: { ...chartBase, cutout: '68%',
      plugins: { legend: { display: true, position: 'right',
        labels: { color: clr.muted, font: { size: 12 }, boxWidth: 12, padding: 12 } } } }
  });

  const trend = await fetch('/api/trend').then(r => r.json());
  chartTrend = new Chart(document.getElementById('chart-trend'), {
    type: 'line',
    data: {
      labels: trend.map(d => d.month),
      datasets: [{ data: trend.map(d => d.count),
        borderColor: clr.accent, backgroundColor: 'rgba(99,102,241,0.08)',
        pointBackgroundColor: clr.accent, pointRadius: 3,
        tension: 0.4, fill: true, borderWidth: 2 }]
    },
    options: { ...chartBase, scales: {
      x: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
      y: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } }
    }}
  });

  const vendors = await fetch('/api/top-vendors').then(r => r.json());
  chartVendors = new Chart(document.getElementById('chart-vendors'), {
    type: 'bar',
    data: {
      labels: vendors.map(d => d.vendor_project),
      datasets: [{ data: vendors.map(d => d.count),
        backgroundColor: 'rgba(99,102,241,0.75)', borderRadius: 4, borderSkipped: false }]
    },
    options: { ...chartBase, indexAxis: 'y', scales: {
      x: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
      y: { ticks: { color: clr.text, font: { size: 12 } }, grid: { display: false } }
    }}
  });

  allCVEs = await fetch('/api/cves').then(r => r.json());
  renderTable();

  document.getElementById('footer-date').textContent = new Date().toISOString().slice(0,10);
}

// ── CVE Table ────────────────────────────────────────────────────────────────

window.onload = () => {
  const btn = document.querySelector('.f-all');
  setFilter('ALL', btn);
  document.getElementById('footer-date').textContent = new Date().toISOString().slice(0,10);
  pollPipeline();
};

function setFilter(filter, btn) {
  currentFilter = filter;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  fetchData();
}

function fetchData() {
  const url = `/api/cves?urgency=${currentFilter}`;
  document.getElementById('cve-tbody').innerHTML =
    `<tr><td colspan="7" class="loading-row">Loading...</td></tr>`;
  fetch(url)
    .then(res => res.json())
    .then(data => { allData = data; renderTable(); })
    .catch(err => console.error(err));
}

function renderTable() {
  const q = document.getElementById('search-input').value.toLowerCase();
  const filtered = allData.filter(r => {
    const matchSearch = !q || [r.cve_id, r.vendor_project, r.product, r.vulnerability_name]
      .some(v => v && v.toLowerCase().includes(q));
    return matchSearch;
  });

  document.getElementById('table-footer').textContent =
    `Showing ${filtered.length} of ${allData.length} vulnerabilities`;

  const tbody = document.getElementById('cve-tbody');
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="loading-row">No results found</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(r => {
    const color = scoreColor(r.urgency_score);
    const pct   = Math.round(r.urgency_score);
    const overdue = r.days_until_due < 0
      ? `<span style="color:var(--critical)">Overdue ${Math.abs(r.days_until_due)}d</span>`
      : (r.due_date || '--');
    const ransom = r.known_ransomware === 'Known'
      ? '<span class="ransom-badge">Known</span>' : '--';
    return `<tr>
      <td class="cve-id">${r.cve_id}</td>
      <td>${r.vendor_project || '--'}</td>
      <td class="truncate" title="${r.vulnerability_name || ''}">${r.product || '--'}</td>
      <td><div class="score-bar">
        <div class="score-track"><div class="score-fill" style="width:${pct}%;background:${color}"></div></div>
        <span class="score-num" style="color:${color}">${pct}</span>
      </div></td>
      <td><span class="tier-badge tier-${r.urgency}">${r.urgency}</span></td>
      <td style="font-size:12px;white-space:nowrap">${overdue}</td>
      <td>${ransom}</td>
    </tr>`;
  }).join('');
}

// ── Generate files ───────────────────────────────────────────────────────────

async function generateFile(type) {
  const btnId    = `btn-gen-${type}`;
  const spinId   = `spin-${type}`;
  const statusId = `${type}-status`;

  document.getElementById(btnId).disabled = true;
  document.getElementById(spinId).style.display = 'block';
  document.getElementById(statusId).textContent = 'Generating...';
  document.getElementById(statusId).className   = 'status-msg';

  try {
    const res  = await fetch(`/api/generate/${type}`);
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    document.getElementById(statusId).textContent = 'Generated successfully';
    document.getElementById(statusId).className   = 'status-msg status-ok';

    if (type === 'pdf') {
      pdfPath = data.path;
      document.getElementById('btn-preview-pdf').style.display = '';
      const a = document.getElementById('btn-dl-pdf');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    } else if (type === 'docx') {
      docxPath = data.path;
      const a = document.getElementById('btn-dl-docx');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    } else if (type === 'playbook') {
      playbookPath = data.path;
      document.getElementById('btn-preview-playbook').style.display = '';
      const a = document.getElementById('btn-dl-playbook');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    }
  } catch (e) {
    document.getElementById(statusId).textContent = `Error: ${e.message}`;
    document.getElementById(statusId).className   = 'status-msg status-err';
  }

  document.getElementById(btnId).disabled = false;
  document.getElementById(spinId).style.display = 'none';
}

// ── Preview & Modal ──────────────────────────────────────────────────────────

function openModal(title, bodyHTML, footerHTML = '') {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML    = bodyHTML;
  document.getElementById('modal-footer').innerHTML  = footerHTML;
  document.getElementById('modal-overlay').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-overlay').classList.remove('open');
  document.getElementById('modal-body').innerHTML = '';
}

function closeModalOutside(e) {
  if (e.target === document.getElementById('modal-overlay')) closeModal();
}

function previewPDF() {
  openModal(
    'Intelligence Report — PDF',
    `<iframe src="/preview/pdf/${pdfPath}" title="PDF Preview"></iframe>`,
    `<a class="btn btn-primary" href="/download/${pdfPath}" download>Download PDF</a>
     <button class="btn" onclick="closeModal()">Close</button>`
  );
}

async function previewPlaybook() {
  const res  = await fetch(`/preview/playbook/${playbookPath}`);
  const data = await res.json();
  const escaped = data.content
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  openModal(
    'Response Playbook — Markdown',
    `<pre>${escaped}</pre>`,
    `<a class="btn btn-primary" href="/download/${playbookPath}" download>Download Markdown</a>
     <button class="btn" onclick="closeModal()">Close</button>`
  );
}

// ── AI Narrative ─────────────────────────────────────────────────────────────

async function loadNarrative() {
  const status  = document.getElementById('narrative-status');
  const content = document.getElementById('narrative-content');
  const date    = document.getElementById('narrative-date');

  status.textContent    = 'Generating narrative via Claude AI...';
  status.className      = 'status-msg';
  content.style.display = 'none';

  try {
    const res  = await fetch('/api/narrative');
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    status.textContent    = 'Narrative generated successfully';
    status.className      = 'status-msg status-ok';
    content.textContent   = data.narrative;
    content.style.display = '';
    date.textContent      = 'Generated: ' + data.generated_at;
  } catch (e) {
    status.textContent = 'Error: ' + e.message;
    status.className   = 'status-msg status-err';
  }
}

// ── RSS Feed ─────────────────────────────────────────────────────────────────

let currentRssFilter = 'ALL';

async function loadRss() {
  const url  = `/api/rss?source=${encodeURIComponent(currentRssFilter)}`;
  const grid = document.getElementById('rss-grid');
  grid.innerHTML = '<p style="color:var(--muted);font-size:13px">Loading...</p>';

  try {
    const data = await fetch(url).then(r => r.json());
    if (!data.length) {
      grid.innerHTML = '<p style="color:var(--muted);font-size:13px">No articles found.</p>';
      return;
    }

    grid.innerHTML = data.map(a => {
      const sourceColor = {
        'The Hacker News':   'var(--critical)',
        'CISA Alerts':       'var(--medium)',
        'Dark Reading':      'var(--high)',
        'Krebs on Security': 'var(--ransom)',
        'Bleeping Computer': 'var(--low)'
      }[a.source] || 'var(--accent)';

      const summary = a.summary
        ? a.summary.replace(/<[^>]*>/g, '').slice(0, 120) + '...'
        : 'No summary available.';

      return `
        <div class="report-card" style="gap:8px">
          <div style="font-size:10px;font-weight:600;letter-spacing:0.05em;text-transform:uppercase;color:${sourceColor}">
            ${a.source}
          </div>
          <div style="font-size:13px;font-weight:600;line-height:1.4;color:var(--text)">
            ${a.title}
          </div>
          <div style="font-size:12px;color:var(--muted);line-height:1.6;flex:1">
            ${summary}
          </div>
          <div style="margin-top:auto;padding-top:8px;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center">
            <span style="font-size:11px;color:var(--muted)">${a.published ? a.published.slice(0,16) : '--'}</span>
            <a href="${a.link}" target="_blank" class="btn btn-sm">Read →</a>
          </div>
        </div>`;
    }).join('');

  } catch(e) {
    grid.innerHTML = `<p style="color:var(--critical);font-size:13px">Error: ${e.message}</p>`;
  }
}

function setRssFilter(source, btn) {
  currentRssFilter = source;
  document.querySelectorAll('#section-rss .filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  loadRss();
}

// ── Google Sheets ─────────────────────────────────────────────────────────

async function syncSheets() {
  const status = document.getElementById('sheets-status');
  status.textContent = 'Syncing...';
  status.className   = 'status-msg';

  try {
    const res  = await fetch('/api/sync-sheets', { method: 'POST' });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    status.textContent = 'Synced to Google Sheets!';
    status.className   = 'status-msg status-ok';
  } catch(e) {
    status.textContent = 'Error: ' + e.message;
    status.className   = 'status-msg status-err';
  }
}