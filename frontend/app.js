/* ─────────────────────────────────────────────────────────────
   SENTINEL — app.js
   Handles all API calls, routing, and UI interactions.
───────────────────────────────────────────────────────────── */

const API = 'http://127.0.0.1:5000/api';

/* ── Utility helpers ────────────────────────────────────────── */

async function apiFetch(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `HTTP ${res.status}`);
  }
  return res.json();
}

function el(id) { return document.getElementById(id); }

function badge(text, cls) {
  return `<span class="badge ${cls || text}">${text}</span>`;
}

function riskScore(score, level) {
  return `<span class="risk-score ${level}">${score}</span>`;
}

function fmtDate(iso) {
  if (!iso) return '<span style="color:var(--text-muted)">—</span>';
  const d = new Date(iso);
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}

function showToast(msg, type = 'info') {
  const tc = el('toast-container');
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  const icon = type === 'success' ? '✓' : type === 'error' ? '✕' : 'ℹ';
  t.innerHTML = `<span style="font-weight:700">${icon}</span> ${msg}`;
  tc.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

/* ── API health check ───────────────────────────────────────── */

async function checkHealth() {
  const dot  = el('api-status-dot');
  const text = el('api-status-text');
  try {
    await apiFetch('/health');
    dot.className  = 'status-dot online';
    text.textContent = 'API Online';
  } catch {
    dot.className  = 'status-dot offline';
    text.textContent = 'API Offline';
  }
}

/* ── Navigation / routing ───────────────────────────────────── */

const PAGES = ['dashboard', 'assets', 'findings', 'alerts', 'scan', 'recommendations'];

const PAGE_META = {
  dashboard:       { title: 'Dashboard',         subtitle: 'Security overview and key metrics' },
  assets:          { title: 'Assets',             subtitle: 'All discovered network assets' },
  findings:        { title: 'Findings',           subtitle: 'Security vulnerabilities and misconfigurations' },
  alerts:          { title: 'Critical Alerts',    subtitle: 'High and critical severity findings requiring immediate action' },
  scan:            { title: 'Network Scan',       subtitle: 'Discover and analyse network hosts' },
  recommendations: { title: 'Recommendations',   subtitle: 'Prioritised remediation actions across all assets' },
};

function navigate(page) {
  PAGES.forEach(p => {
    const nav   = el(`nav-${p}`);
    const panel = el(`page-${p}`);
    if (!nav || !panel) return;
    nav.classList.toggle('active', p === page);
    panel.classList.toggle('hidden', p !== page);
  });
  const meta = PAGE_META[page] || {};
  el('page-title').textContent    = meta.title    || page;
  el('page-subtitle').textContent = meta.subtitle || '';

  // Load data for each page
  if (page === 'dashboard')       loadDashboard();
  if (page === 'assets')          loadAssets();
  if (page === 'findings')        loadFindings();
  if (page === 'alerts')          loadAlerts();
  if (page === 'scan')            loadScanHistory();
  if (page === 'recommendations') loadRecommendations();
}

// Sidebar nav clicks
document.querySelectorAll('.nav-item[data-page]').forEach(a => {
  a.addEventListener('click', e => {
    e.preventDefault();
    navigate(a.dataset.page);
  });
});

// Card links
document.querySelectorAll('.card-link[data-page]').forEach(a => {
  a.addEventListener('click', e => {
    e.preventDefault();
    navigate(a.dataset.page);
  });
});

// Refresh button
el('refresh-btn').addEventListener('click', () => {
  const active = document.querySelector('.nav-item.active');
  if (active) navigate(active.dataset.page);
  checkHealth();
});

/* ── DASHBOARD ──────────────────────────────────────────────── */

async function loadDashboard() {
  try {
    const data = await apiFetch('/dashboard/summary');

    el('stat-assets').textContent   = data.total_assets;
    el('stat-findings').textContent = data.total_open_findings;
    el('stat-avg-risk').textContent = data.average_risk_score?.toFixed(1) ?? '0.0';

    // Count critical alerts (from risk distribution)
    const critCount = (data.risk_distribution?.CRITICAL || 0);
    el('stat-critical').textContent = critCount;

    // Update sidebar badges
    el('assets-count').textContent  = data.total_assets;
    el('findings-count').textContent = data.total_open_findings;
    el('alerts-count').textContent   = critCount;

    renderRiskBars(data.risk_distribution || {});
    renderTopAssets(data.top_risky_assets || []);
    renderSevDonut(data.severity_distribution || {});
    renderRecentScans(data.recent_scans || []);

  } catch (err) {
    showToast('Failed to load dashboard: ' + err.message, 'error');
  }
}

function renderRiskBars(dist) {
  const total = Object.values(dist).reduce((s, v) => s + v, 0) || 1;
  const levels = [
    { key: 'CRITICAL', color: 'critical', label: 'Critical' },
    { key: 'HIGH',     color: 'high',     label: 'High' },
    { key: 'MEDIUM',   color: 'medium',   label: 'Medium' },
    { key: 'LOW',      color: 'low',      label: 'Low' },
  ];

  el('risk-bars').innerHTML = levels.map(l => {
    const count = dist[l.key] || 0;
    const pct   = Math.round((count / total) * 100);
    return `
      <div class="risk-bar-item">
        <div class="risk-bar-head">
          <span class="risk-bar-label" style="color:var(--${l.color === 'critical' ? 'red' : l.color === 'high' ? 'orange' : l.color === 'medium' ? 'yellow' : 'green'})">${l.label}</span>
          <span class="risk-bar-value">${count} assets</span>
        </div>
        <div class="risk-bar-track">
          <div class="risk-bar-fill ${l.color}" style="width:${pct}%"></div>
        </div>
      </div>`;
  }).join('');
}

function renderTopAssets(assets) {
  if (!assets.length) {
    el('top-assets-list').innerHTML = '<div class="empty-state"><p>No assets found. Run a scan to discover hosts.</p></div>';
    return;
  }
  el('top-assets-list').innerHTML = assets.slice(0, 6).map(a => `
    <div class="mini-table-row" style="cursor:pointer" onclick="openAssetDrawer(${a.id})">
      <div style="flex:1">
        <div class="mini-row-label">${a.ip}</div>
        <div class="mini-row-sub">${a.hostname || a.asset_type}</div>
      </div>
      ${riskScore(a.risk_score, a.risk_level)}
      ${badge(a.risk_level)}
    </div>`).join('');
}

function renderSevDonut(dist) {
  const canvas = document.getElementById('sev-donut');
  const ctx    = canvas.getContext('2d');
  const SEV = [
    { key: 'critical', color: '#ef4444', label: 'Critical' },
    { key: 'high',     color: '#f97316', label: 'High' },
    { key: 'medium',   color: '#eab308', label: 'Medium' },
    { key: 'low',      color: '#22c55e', label: 'Low' },
    { key: 'info',     color: '#3b82f6', label: 'Info' },
  ];

  const data  = SEV.map(s => ({ ...s, value: dist[s.key] || 0 }));
  const total = data.reduce((s, d) => s + d.value, 0);

  ctx.clearRect(0, 0, 180, 180);

  if (total === 0) {
    ctx.fillStyle = '#1c2231';
    ctx.beginPath();
    ctx.arc(90, 90, 70, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#4b5a72';
    ctx.font = '12px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('No data', 90, 90);
  } else {
    let start = -Math.PI / 2;
    data.forEach(d => {
      if (!d.value) return;
      const slice = (d.value / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.moveTo(90, 90);
      ctx.arc(90, 90, 74, start, start + slice);
      ctx.closePath();
      ctx.fillStyle = d.color;
      ctx.fill();
      start += slice;
    });
    // Inner hole
    ctx.beginPath();
    ctx.arc(90, 90, 48, 0, Math.PI * 2);
    ctx.fillStyle = '#0f1117';
    ctx.fill();
    // Total text
    ctx.fillStyle = '#e2e8f0';
    ctx.font = 'bold 20px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(total, 90, 86);
    ctx.fillStyle = '#4b5a72';
    ctx.font = '11px Inter, sans-serif';
    ctx.fillText('findings', 90, 104);
  }

  // Legend
  el('donut-legend').innerHTML = data.filter(d => d.value > 0).map(d => `
    <div class="legend-item">
      <span class="legend-dot" style="background:${d.color}"></span>
      <span class="legend-label">${d.label}</span>
      <span class="legend-count">${d.value}</span>
    </div>`).join('');
}

function renderRecentScans(scans) {
  if (!scans.length) {
    el('recent-scans-list').innerHTML = '<div class="empty-state"><p>No scans yet.</p></div>';
    return;
  }
  el('recent-scans-list').innerHTML = scans.map(s => `
    <div class="scan-history-item">
      <div style="flex:1;overflow:hidden">
        <div class="scan-target-text">${s.target}</div>
        <div class="scan-meta">${fmtTime(s.started_at)} · ${s.assets_found} assets · ${s.findings_count} findings</div>
      </div>
      <span class="scan-status ${s.status}">${s.status}</span>
    </div>`).join('');
}

/* ── ASSETS ─────────────────────────────────────────────────── */

let allAssets = [];

async function loadAssets() {
  try {
    allAssets = await apiFetch('/assets');
    renderAssetsTable(allAssets);
  } catch (err) {
    el('assets-tbody').innerHTML = `<tr><td colspan="9" class="loading-row" style="color:var(--red)">Error: ${err.message}</td></tr>`;
  }
}

function renderAssetsTable(assets) {
  if (!assets.length) {
    el('assets-tbody').innerHTML = `<tr><td colspan="9" class="loading-row">No assets found. Run a scan first.</td></tr>`;
    return;
  }
  el('assets-tbody').innerHTML = assets.map(a => `
    <tr>
      <td><span class="mono-ip">${a.ip}</span></td>
      <td style="color:var(--text-secondary)">${a.hostname || '—'}</td>
      <td>${badge(a.asset_type)}</td>
      <td><span style="font-size:12px;color:var(--text-secondary)">${a.environment}</span></td>
      <td><span style="font-size:12px;color:var(--text-secondary)">${a.owner || '—'}</span></td>
      <td>${riskScore(a.risk_score, a.risk_level)}</td>
      <td>${badge(a.risk_level)}</td>
      <td><span style="font-size:12px;color:var(--text-muted)">${fmtDate(a.last_scanned)}</span></td>
      <td><button class="action-btn" onclick="openAssetDrawer(${a.id})">Details</button></td>
    </tr>`).join('');
}

// Filter
['assets-filter', 'assets-type-filter', 'assets-risk-filter'].forEach(id => {
  el(id)?.addEventListener('input', filterAssets);
});

function filterAssets() {
  const text = el('assets-filter').value.toLowerCase();
  const type = el('assets-type-filter').value;
  const risk = el('assets-risk-filter').value;

  const filtered = allAssets.filter(a => {
    const matchText = !text || a.ip.includes(text) || (a.hostname || '').toLowerCase().includes(text);
    const matchType = !type || a.asset_type === type;
    const matchRisk = !risk || a.risk_level === risk;
    return matchText && matchType && matchRisk;
  });
  renderAssetsTable(filtered);
}

/* ── ASSET DRAWER ───────────────────────────────────────────── */

async function openAssetDrawer(assetId) {
  el('drawer-overlay').classList.remove('hidden');
  el('asset-drawer').classList.remove('hidden');
  el('drawer-body').innerHTML = '<div class="skeleton-line"></div><div class="skeleton-line"></div><div class="skeleton-line"></div>';

  try {
    const a = await apiFetch(`/assets/${assetId}`);
    el('drawer-asset-ip').textContent   = a.ip;
    el('drawer-asset-type').textContent = `${a.asset_type} · ${a.environment} · Risk: ${a.risk_level}`;

    const ports = (a.open_ports || []).map(p =>
      `<span class="port-chip">${p.port_number}/${p.protocol} <span style="color:var(--text-muted)">${p.service}</span></span>`
    ).join('') || '<span style="color:var(--text-muted);font-size:12px">No open ports recorded</span>';

    const findings = (a.findings || []).map(f => `
      <div style="padding:10px 0;border-bottom:1px solid var(--border)">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
          ${badge(f.severity)}
          <span style="font-size:13px;font-weight:500">${f.title}</span>
        </div>
        <div style="font-size:12px;color:var(--text-muted)">${f.description || f.evidence || ''}</div>
      </div>`).join('') || '<p style="color:var(--text-muted);font-size:12px">No findings for this asset.</p>';

    const recs = (a.recommendations || []).slice(0, 5).map(r => `
      <div style="padding:8px 0;border-bottom:1px solid var(--border)">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:3px">
          ${badge(r.priority)}
          <span style="font-size:12.5px;font-weight:500">${r.action}</span>
        </div>
        <span style="font-size:11px;color:var(--text-muted)">${r.category}</span>
      </div>`).join('') || '<p style="color:var(--text-muted);font-size:12px">No recommendations.</p>';

    el('drawer-body').innerHTML = `
      <div class="drawer-section">
        <div class="drawer-section-title">Asset Details</div>
        <div class="drawer-kv">
          <span class="drawer-key">IP</span>       <span class="drawer-val mono-ip">${a.ip}</span>
          <span class="drawer-key">Hostname</span>  <span class="drawer-val">${a.hostname || '—'}</span>
          <span class="drawer-key">OS</span>        <span class="drawer-val">${a.os_info || '—'}</span>
          <span class="drawer-key">Owner</span>     <span class="drawer-val">${a.owner || '—'}</span>
          <span class="drawer-key">Criticality</span><span class="drawer-val">${badge(a.criticality)}</span>
          <span class="drawer-key">Risk Score</span> <span class="drawer-val">${riskScore(a.risk_score, a.risk_level)} ${badge(a.risk_level)}</span>
          <span class="drawer-key">Last Scanned</span><span class="drawer-val">${fmtDate(a.last_scanned)}</span>
        </div>
      </div>

      <div class="drawer-section">
        <div class="drawer-section-title">Open Ports (${(a.open_ports || []).length})</div>
        <div style="flex-wrap:wrap;display:flex">${ports}</div>
      </div>

      <div class="drawer-section">
        <div class="drawer-section-title">Findings (${(a.findings || []).length})</div>
        ${findings}
      </div>

      <div class="drawer-section">
        <div class="drawer-section-title">Top Recommendations</div>
        ${recs}
      </div>`;
  } catch (err) {
    el('drawer-body').innerHTML = `<p style="color:var(--red);font-size:13px">Failed to load asset: ${err.message}</p>`;
  }
}

el('close-drawer').addEventListener('click', closeDrawer);
el('drawer-overlay').addEventListener('click', closeDrawer);

function closeDrawer() {
  el('drawer-overlay').classList.add('hidden');
  el('asset-drawer').classList.add('hidden');
}

/* ── ADD ASSET MODAL ────────────────────────────────────────── */

el('add-asset-btn')?.addEventListener('click', () => {
  el('modal-overlay').classList.remove('hidden');
});

el('close-modal').addEventListener('click', closeModal);
el('cancel-modal').addEventListener('click', closeModal);
el('modal-overlay').addEventListener('click', e => { if (e.target === el('modal-overlay')) closeModal(); });

function closeModal() {
  el('modal-overlay').classList.add('hidden');
  ['new-ip','new-hostname','new-owner'].forEach(id => el(id).value = '');
  el('new-type').value = 'unknown';
  el('new-criticality').value = 'medium';
  el('new-environment').value = 'production';
}

el('save-asset-btn').addEventListener('click', async () => {
  const ip = el('new-ip').value.trim();
  if (!ip) { showToast('IP address is required', 'error'); return; }

  try {
    await apiFetch('/assets', {
      method: 'POST',
      body: JSON.stringify({
        ip,
        hostname:    el('new-hostname').value.trim(),
        asset_type:  el('new-type').value,
        criticality: el('new-criticality').value,
        environment: el('new-environment').value,
        owner:       el('new-owner').value.trim(),
      }),
    });
    closeModal();
    showToast('Asset added successfully', 'success');
    loadAssets();
    loadDashboard();
  } catch (err) {
    showToast('Failed to add asset: ' + err.message, 'error');
  }
});

/* ── FINDINGS ───────────────────────────────────────────────── */

async function loadFindings() {
  const sev    = el('findings-severity-filter').value;
  const status = el('findings-status-filter').value;

  let url = '/findings?limit=200';
  if (sev)    url += `&severity=${sev}`;
  if (status) url += `&status=${status}`;

  try {
    const data = await apiFetch(url);
    renderFindingsTable(data);
  } catch (err) {
    el('findings-tbody').innerHTML = `<tr><td colspan="8" class="loading-row" style="color:var(--red)">Error: ${err.message}</td></tr>`;
  }
}

function renderFindingsTable(findings) {
  if (!findings.length) {
    el('findings-tbody').innerHTML = `<tr><td colspan="8" class="loading-row">No findings match the selected filters.</td></tr>`;
    return;
  }
  el('findings-tbody').innerHTML = findings.map(f => `
    <tr>
      <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${f.title}</td>
      <td>${badge(f.severity)}</td>
      <td><span class="risk-score ${f.severity}" style="font-size:12px">${f.cvss_score?.toFixed(1) ?? '—'}</span></td>
      <td><span style="font-size:12px;color:var(--text-secondary)">${f.category}</span></td>
      <td><span class="mono-ip" style="font-size:12px">${getAssetIp(f.asset_id)}</span></td>
      <td>${badge(f.status)}</td>
      <td><span style="font-size:12px;color:var(--text-muted)">${fmtDate(f.created_at)}</span></td>
      <td>
        ${f.status === 'open' ? `<button class="action-btn" onclick="resolveFinding(${f.id}, 'resolved')">Resolve</button>` : ''}
      </td>
    </tr>`).join('');
}

// Quick IP lookup cache
const ipCache = {};
function getAssetIp(assetId) {
  if (ipCache[assetId]) return ipCache[assetId];
  const asset = allAssets.find(a => a.id === assetId);
  if (asset) { ipCache[assetId] = asset.ip; return asset.ip; }
  return `#${assetId}`;
}

async function resolveFinding(id, status) {
  try {
    await apiFetch(`/findings/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status }) });
    showToast('Finding marked as resolved', 'success');
    loadFindings();
    loadDashboard();
  } catch (err) {
    showToast('Failed to update: ' + err.message, 'error');
  }
}

['findings-severity-filter','findings-status-filter'].forEach(id => {
  el(id)?.addEventListener('change', loadFindings);
});

/* ── ALERTS ─────────────────────────────────────────────────── */

async function loadAlerts() {
  try {
    const data = await apiFetch('/dashboard/critical-alerts');
    const alerts = data.alerts || [];

    if (!alerts.length) {
      el('alerts-list').innerHTML = `
        <div class="empty-state">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
          <p>No critical or high alerts. Your network looks clean.</p>
        </div>`;
      return;
    }

    el('alerts-list').innerHTML = alerts.map(a => `
      <div class="alert-card ${a.severity}">
        <div class="alert-icon ${a.severity}">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
        </div>
        <div class="alert-content">
          <div class="alert-title">${a.title}</div>
          <div class="alert-meta">
            <span>🖥 <span class="mono-ip" style="font-size:11px">${a.asset_ip}</span></span>
            <span>Type: ${a.asset_type}</span>
            <span>Criticality: ${a.asset_criticality}</span>
            <span>${badge(a.severity)}</span>
          </div>
          ${a.description ? `<div style="font-size:12px;color:var(--text-muted);margin-top:6px">${a.description}</div>` : ''}
        </div>
        <div class="alert-score">
          <span class="risk-score ${a.severity.toUpperCase()}" style="font-size:18px">${a.cvss_score?.toFixed(1)}</span>
          <span style="font-size:10px;color:var(--text-muted)">CVSS</span>
        </div>
      </div>`).join('');
  } catch (err) {
    el('alerts-list').innerHTML = `<p style="color:var(--red);padding:20px">Error: ${err.message}</p>`;
  }
}

/* ── SCAN ───────────────────────────────────────────────────── */

el('start-scan-btn').addEventListener('click', async () => {
  const target = el('scan-target').value.trim();
  if (!target) { showToast('Enter a target IP or range', 'error'); return; }

  const scanType = document.querySelector('input[name="scan-type"]:checked')?.value || 'basic';
  const btn      = el('start-scan-btn');
  const result   = el('scan-result');

  btn.disabled = true;
  btn.innerHTML = `<svg class="spin" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Scanning…`;
  result.className = 'scan-result loading';
  result.textContent = 'Running scan — this may take a few moments…';

  try {
    const data = await apiFetch('/scan', {
      method: 'POST',
      body: JSON.stringify({ target, scan_type: scanType }),
    });
    const s = data.summary;
    result.className = 'scan-result success';
    result.innerHTML = `
      ✓ Scan completed<br>
      Hosts discovered: <strong>${s.hosts_discovered}</strong><br>
      Assets updated: <strong>${s.assets_created_or_updated}</strong><br>
      Findings generated: <strong>${s.findings_generated}</strong>
      ${s.scan_info?.simulation ? '<br><em style="opacity:.7">⚠ Simulation mode (Nmap not installed)</em>' : ''}`;
    showToast(`Scan complete — ${s.findings_generated} findings found`, 'success');
    loadScanHistory();
    loadDashboard();
  } catch (err) {
    result.className = 'scan-result error';
    result.textContent = '✕ ' + err.message;
    showToast('Scan failed: ' + err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg> Start Scan`;
  }
});

async function loadScanHistory() {
  try {
    const jobs = await apiFetch('/scan/jobs');
    const container = el('scan-history-list');
    if (!jobs.length) {
      container.innerHTML = '<p style="color:var(--text-muted);font-size:13px;padding:10px 0">No scans have been run yet.</p>';
      return;
    }
    container.innerHTML = jobs.slice(0, 12).map(j => `
      <div class="scan-history-item">
        <div style="flex:1;overflow:hidden">
          <div class="scan-target-text">${j.target}</div>
          <div class="scan-meta">${fmtTime(j.started_at)} · ${j.assets_found} assets · ${j.findings_count} findings</div>
        </div>
        <span class="scan-status ${j.status}">${j.status}</span>
      </div>`).join('');
  } catch { /* silent */ }
}

/* ── RECOMMENDATIONS ────────────────────────────────────────── */

async function loadRecommendations() {
  try {
    const data = await apiFetch('/recommendations/bulk');
    const recs = data.recommendations || [];

    if (!recs.length) {
      el('recs-tbody').innerHTML = `<tr><td colspan="5" class="loading-row">No recommendations. Add assets and run a scan first.</td></tr>`;
      return;
    }

    el('recs-tbody').innerHTML = recs.map(r => `
      <tr>
        <td><span class="mono-ip">${r.asset_ip || '—'}</span></td>
        <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${r.action}</td>
        <td>${badge(r.priority)}</td>
        <td><span style="font-size:12px;color:var(--text-secondary)">${r.category}</span></td>
        <td>${riskScore(r.risk_score?.toFixed(1) ?? '—', r.risk_level || 'LOW')}</td>
      </tr>`).join('');
  } catch (err) {
    el('recs-tbody').innerHTML = `<tr><td colspan="5" class="loading-row" style="color:var(--red)">Error: ${err.message}</td></tr>`;
  }
}

/* ── Global search ──────────────────────────────────────────── */

el('global-search').addEventListener('input', function () {
  const val = this.value.trim();
  if (!val) return;

  // If on assets page, filter inline
  const activeNav = document.querySelector('.nav-item.active')?.dataset?.page;
  if (activeNav === 'assets') {
    el('assets-filter').value = val;
    filterAssets();
  }
});

/* ── Bootstrap ──────────────────────────────────────────────── */

checkHealth();
navigate('dashboard');
setInterval(checkHealth, 30000);
