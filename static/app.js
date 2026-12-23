const STORAGE_KEY = 'dast_shield_python_history_v1';
let currentScan = null;
let activeFixTab = 'python';

const tabButtons = document.querySelectorAll('.tab-btn[data-tab]');
const tabPanels = document.querySelectorAll('.tab-panel');
const scanForm = document.getElementById('scanForm');
const targetUrlInput = document.getElementById('targetUrl');
const crawlModeSelect = document.getElementById('crawlMode');
const authCheck = document.getElementById('authCheck');
const scanBtn = document.getElementById('scanBtn');
const fillDemoBtn = document.getElementById('fillDemoBtn');
const scanStatus = document.getElementById('scanStatus');
const scanError = document.getElementById('scanError');
const resultsSection = document.getElementById('resultsSection');
const severityFilter = document.getElementById('severityFilter');
const historySearch = document.getElementById('historySearch');
const historyList = document.getElementById('historyList');
const historyCount = document.getElementById('historyCount');
const fixTabButtons = document.querySelectorAll('.fix-tab');
const autofixCodeEl = document.querySelector('#autofixCode code');
const autofixBadgesEl = document.getElementById('autofixBadges');
const autofixSubtitleEl = document.getElementById('autofixSubtitle');
const copyFixBtn = document.getElementById('copyFixBtn');
const downloadFixBtn = document.getElementById('downloadFixBtn');
const compareBeforeSelect = document.getElementById('compareBeforeSelect');
const compareAfterSelect = document.getElementById('compareAfterSelect');
const runCompareBtn = document.getElementById('runCompareBtn');
const compareError = document.getElementById('compareError');
const compareResults = document.getElementById('compareResults');

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getLocalHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveLocalScan(scan) {
  const list = getLocalHistory().filter((item) => item.id !== scan.id);
  list.unshift(scan);
  if (list.length > 50) list.length = 50;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
  } catch {
    // Ignore quota errors
  }
}

function deleteLocalScan(id) {
  const list = getLocalHistory().filter((item) => item.id !== id);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
  } catch {
    // Ignore
  }
}

function switchTab(tabName) {
  tabButtons.forEach((btn) => btn.classList.toggle('active', btn.dataset.tab === tabName));
  tabPanels.forEach((panel) => panel.classList.toggle('active', panel.id === `tab-${tabName}`));
  if (tabName === 'history') renderHistoryList();
  if (tabName === 'compare') populateCompareSelectors();
}

tabButtons.forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));

fillDemoBtn.addEventListener('click', () => {
  targetUrlInput.value = `${window.location.origin}/demo-target`;
  authCheck.checked = true;
});

function showError(msg) {
  scanError.textContent = msg;
  scanError.classList.remove('hidden');
}

function clearBanners() {
  scanStatus.classList.add('hidden');
  scanError.classList.add('hidden');
}

function renderFindings(findings, filterValue = 'ALL') {
  const list = document.getElementById('findingsList');
  const filtered = filterValue === 'ALL' ? findings : findings.filter((f) => f.severity === filterValue);
  if (!filtered.length) {
    list.innerHTML = '<div class="passed-item">No findings match this filter.</div>';
    return;
  }
  list.innerHTML = filtered.map((f) => `
    <div class="finding-card">
      <div class="finding-top">
        <span class="sev-pill ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <strong>${escapeHtml(f.title)}</strong>
        <span class="owasp-tag">${escapeHtml(f.owasp || f.category)}</span>
      </div>
      ${f.pageUrl ? `<div class="loc-badge">📍 Page: ${escapeHtml(f.pageUrl)}</div>` : ''}
      <p class="finding-desc">${escapeHtml(f.description)}</p>
      <div class="detail-box"><strong>Evidence:</strong> <code>${escapeHtml(f.evidence)}</code></div>
      <div class="detail-box fix"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
    </div>`).join('');
}

function renderCrawledPages(pages) {
  const totalEl = document.getElementById('pagesScannedTotal');
  const listEl = document.getElementById('crawledPagesList');
  totalEl.textContent = pages.length || 1;
  if (!pages.length) {
    listEl.innerHTML = '<div class="detail-box">Single page scan completed.</div>';
    return;
  }
  listEl.innerHTML = pages.map((p) => `
    <div class="page-row">
      <div>
        <strong>${escapeHtml(p.url)}</strong>
        <div class="meta-line">${escapeHtml(p.title || '')}</div>
      </div>
      <div class="page-badges">
        <span class="page-pill">HTTP ${escapeHtml(p.statusCode)}</span>
        <span class="page-pill ${p.issuesCount > 0 ? 'warn' : 'ok'}">${p.issuesCount || 0} issue(s)</span>
        ${p.outdatedLibs > 0 ? `<span class="page-pill warn">${p.outdatedLibs} outdated lib(s)</span>` : ''}
      </div>
    </div>`).join('');
}

function renderAutoFix(autofix) {
  const pack = autofix || { hasFixes: false, coveredCount: 0, coveredItems: [], snippets: {} };
  autofixSubtitleEl.textContent = pack.hasFixes
    ? `Automatically generated remediation covering ${pack.coveredCount} detected configuration issue(s).`
    : 'All audited server headers and transport controls are already hardened!';
  autofixBadgesEl.innerHTML = (pack.coveredItems || [])
    .map((item) => `<span class="fix-chip">✓ ${escapeHtml(item)}</span>`).join('');
  autofixCodeEl.textContent = (pack.snippets && pack.snippets[activeFixTab]) || '';
}

function renderScanResult(scan) {
  currentScan = scan;
  resultsSection.classList.remove('hidden');
  document.getElementById('resTargetUrl').textContent = scan.target.finalUrl;
  document.getElementById('resMeta').textContent = `Scanned: ${new Date(scan.scannedAt).toLocaleString()} | Pages: ${scan.pagesScanned || 1} | HTTP ${scan.target.httpStatus} | IP: ${scan.target.resolvedIp} | Duration: ${scan.durationMs} ms`;
  document.getElementById('resGrade').textContent = scan.stats.grade;
  document.getElementById('resScore').textContent = `${scan.stats.score}/100`;
  document.getElementById('resRisk').textContent = `${scan.stats.riskLevel} Risk`;

  const c = scan.stats.counts || {};
  document.getElementById('cntCritical').textContent = c.Critical || 0;
  document.getElementById('cntHigh').textContent = c.High || 0;
  document.getElementById('cntMedium').textContent = c.Medium || 0;
  document.getElementById('cntLow').textContent = c.Low || 0;
  document.getElementById('cntInfo').textContent = c.Info || 0;
  document.getElementById('cntPassed').textContent = c.Passed || 0;

  const tls = scan.tls || {};
  document.getElementById('tlsDetails').innerHTML = `
    <div class="kv-row"><span>HTTPS Enabled</span><strong>${tls.httpsEnabled ? 'Yes' : 'No'}</strong></div>
    <div class="kv-row"><span>Protocol</span><strong>${escapeHtml(tls.protocol || 'N/A')}</strong></div>
    <div class="kv-row"><span>Certificate Trusted</span><strong>${tls.authorized === null ? 'N/A' : tls.authorized ? 'Valid' : 'Untrusted'}</strong></div>
    <div class="kv-row"><span>Issuer</span><strong>${escapeHtml(tls.issuer || 'N/A')}</strong></div>
    <div class="kv-row"><span>Days Remaining</span><strong>${tls.daysRemaining !== null && tls.daysRemaining !== undefined ? `${tls.daysRemaining} days` : 'N/A'}</strong></div>
  `;

  const owaspEl = document.getElementById('owaspDetails');
  owaspEl.innerHTML = (!scan.owaspBreakdown || !scan.owaspBreakdown.length)
    ? '<div class="passed-item">No OWASP Top 10 misconfigurations flagged.</div>'
    : scan.owaspBreakdown.map((item) => `<div class="kv-row"><span>${escapeHtml(item.category)}</span><strong>${item.count} issue(s)</strong></div>`).join('');

  document.getElementById('findingsTotal').textContent = (scan.findings || []).length;
  severityFilter.value = 'ALL';
  renderFindings(scan.findings || [], 'ALL');
  renderAutoFix(scan.autofix);
  renderCrawledPages(scan.crawledPages || []);

  const passed = scan.passed || [];
  document.getElementById('passedTotal').textContent = passed.length;
  document.getElementById('passedList').innerHTML = !passed.length
    ? '<div class="detail-box">No passed checks recorded.</div>'
    : passed.map((p) => `<div class="passed-item"><strong>✓ ${escapeHtml(p.title)}</strong><div><code>${escapeHtml(p.evidence)}</code></div></div>`).join('');

  const hdrs = scan.responseHeaders || {};
  document.getElementById('headersTable').innerHTML = Object.entries(hdrs)
    .map(([k, v]) => `<div><strong>${escapeHtml(k)}:</strong> <code>${escapeHtml(v)}</code></div>`).join('');
}

fixTabButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    activeFixTab = btn.dataset.fix;
    fixTabButtons.forEach((b) => b.classList.toggle('active', b.dataset.fix === activeFixTab));
    if (currentScan) renderAutoFix(currentScan.autofix);
  });
});

copyFixBtn.addEventListener('click', async () => {
  const text = autofixCodeEl.textContent || '';
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copyFixBtn.textContent = '✓ Copied!';
    setTimeout(() => { copyFixBtn.textContent = 'Copy Code'; }, 1600);
  } catch {
    copyFixBtn.textContent = 'Copy Failed';
    setTimeout(() => { copyFixBtn.textContent = 'Copy Code'; }, 1600);
  }
});

downloadFixBtn.addEventListener('click', () => {
  const text = autofixCodeEl.textContent || '';
  if (!text) return;
  const names = {
    python: 'dast-shield-flask-headers.py',
    htaccess: 'dast-shield-htaccess.txt',
    nginx: 'dast-shield-nginx.conf',
    libraries: 'dast-shield-library-upgrades.html'
  };
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = names[activeFixTab] || 'dast-shield-fix.txt';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

severityFilter.addEventListener('change', () => {
  if (currentScan) renderFindings(currentScan.findings || [], severityFilter.value);
});

scanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearBanners();
  const url = targetUrlInput.value.trim();
  const authorized = authCheck.checked;
  const crawlSite = !crawlModeSelect || crawlModeSelect.value === 'crawl';

  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  scanStatus.textContent = crawlSite
    ? `Crawling website pages & running Python security + outdated library checks on ${url}...`
    : `Running non-destructive Python security checks on ${url}...`;
  scanStatus.classList.remove('hidden');

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, authorized, crawlSite })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Scan failed.');
    scanStatus.classList.add('hidden');
    saveLocalScan(data);
    renderScanResult(data);
    renderHistoryList();
  } catch (err) {
    scanStatus.classList.add('hidden');
    showError(err.message || 'Unable to complete security scan.');
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Start Security Scan';
  }
});

document.getElementById('exportHtmlBtn').addEventListener('click', async () => {
  if (!currentScan) return;
  const res = await fetch('/api/export?format=html', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(currentScan)
  });
  if (!res.ok) return;
  const htmlText = await res.text();
  const blob = new Blob([htmlText], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `dast-report-${currentScan.target.hostname || 'site'}-${currentScan.id}.html`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

document.getElementById('exportJsonBtn').addEventListener('click', () => {
  if (!currentScan) return;
  const blob = new Blob([JSON.stringify(currentScan, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `dast-report-${currentScan.target.hostname || 'site'}-${currentScan.id}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

document.getElementById('printPdfBtn').addEventListener('click', () => window.print());

function renderHistoryList() {
  const all = getLocalHistory();
  historyCount.textContent = all.length;
  const q = (historySearch.value || '').trim().toLowerCase();
  const items = q
    ? all.filter((s) => (s.target?.finalUrl || '').toLowerCase().includes(q) || (s.target?.hostname || '').toLowerCase().includes(q))
    : all;

  if (!items.length) {
    historyList.innerHTML = '<div class="detail-box">No scans saved yet. Run your first security assessment from the New Scan tab.</div>';
    return;
  }

  historyList.innerHTML = items.map((s) => `
    <div class="history-item">
      <div>
        <strong>${escapeHtml(s.target?.finalUrl || '')}</strong>
        <div class="meta-line">
          ${new Date(s.scannedAt).toLocaleString()} &bull; Score: <strong>${s.stats?.score ?? 0}/100 (${escapeHtml(s.stats?.grade || 'F')})</strong> &bull;
          Pages: ${s.pagesScanned || 1} &bull; Critical: ${s.stats?.counts?.Critical || 0}, High: ${s.stats?.counts?.High || 0}
        </div>
      </div>
      <div class="history-actions">
        <button type="button" class="btn-secondary" data-action="view" data-id="${escapeHtml(s.id)}">View Report</button>
        <button type="button" class="btn-danger" data-action="delete" data-id="${escapeHtml(s.id)}">Delete</button>
      </div>
    </div>`).join('');
}

historySearch.addEventListener('input', renderHistoryList);

historyList.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const { action, id } = btn.dataset;
  if (action === 'view') {
    const found = getLocalHistory().find((s) => s.id === id);
    if (found) {
      renderScanResult(found);
      switchTab('scanner');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  } else if (action === 'delete') {
    deleteLocalScan(id);
    fetch(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch(() => {});
    renderHistoryList();
  }
});

function populateCompareSelectors() {
  const scans = getLocalHistory();
  compareError.classList.add('hidden');
  if (scans.length < 2) {
    compareBeforeSelect.innerHTML = '<option value="">Run at least 2 scans to compare</option>';
    compareAfterSelect.innerHTML = '<option value="">Run at least 2 scans to compare</option>';
    runCompareBtn.disabled = true;
    compareResults.classList.add('hidden');
    return;
  }
  runCompareBtn.disabled = false;
  const opts = scans.map((s) => {
    const label = `${s.target?.finalUrl || 'Unknown'} — ${s.stats?.score ?? 0}/100 (${s.stats?.grade || 'F'}) [${new Date(s.scannedAt).toLocaleTimeString()}]`;
    return `<option value="${escapeHtml(s.id)}">${escapeHtml(label)}</option>`;
  }).join('');
  compareBeforeSelect.innerHTML = opts;
  compareAfterSelect.innerHTML = opts;
  compareBeforeSelect.selectedIndex = Math.min(1, scans.length - 1);
  compareAfterSelect.selectedIndex = 0;
}

function renderDiffList(containerId, items, cardClass, emptyMsg) {
  const el = document.getElementById(containerId);
  if (!items || !items.length) {
    el.innerHTML = `<div class="passed-item">${escapeHtml(emptyMsg)}</div>`;
    return;
  }
  el.innerHTML = items.map((f) => `
    <div class="finding-card ${cardClass}">
      <div class="finding-top">
        <span class="sev-pill ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <strong>${escapeHtml(f.title)}</strong>
        <span class="owasp-tag">${escapeHtml(f.owasp || f.category || '')}</span>
      </div>
      ${f.pageUrl ? `<div class="loc-badge">📍 Page: ${escapeHtml(f.pageUrl)}</div>` : ''}
      <p class="finding-desc">${escapeHtml(f.description || '')}</p>
    </div>`).join('');
}

if (runCompareBtn) {
  runCompareBtn.addEventListener('click', async () => {
    compareError.classList.add('hidden');
    const scans = getLocalHistory();
    const beforeScan = scans.find((s) => s.id === compareBeforeSelect.value);
    const afterScan = scans.find((s) => s.id === compareAfterSelect.value);
    if (!beforeScan || !afterScan) {
      compareError.textContent = 'Please select two valid scans to compare.';
      compareError.classList.remove('hidden');
      return;
    }
    try {
      const res = await fetch('/api/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ before: beforeScan, after: afterScan })
      });
      const diff = await res.json();
      if (!res.ok) throw new Error(diff.error || 'Comparison failed.');

      compareResults.classList.remove('hidden');
      const banner = document.getElementById('compareBanner');
      banner.className = `compare-banner ${diff.scoreDelta > 0 ? 'improved' : diff.scoreDelta < 0 ? 'regressed' : ''}`;
      const sign = diff.scoreDelta > 0 ? '+' : '';
      const deltaClass = diff.scoreDelta > 0 ? 'up' : diff.scoreDelta < 0 ? 'down' : '';

      banner.innerHTML = `
        <div>
          <div class="target-label">BEFORE vs. AFTER SECURITY DIFF</div>
          <div style="margin-top:4px;"><strong>Before:</strong> ${escapeHtml(diff.before.url)} (${diff.before.score}/100 &bull; Grade ${escapeHtml(diff.before.grade)})</div>
          <div><strong>After:</strong> ${escapeHtml(diff.after.url)} (${diff.after.score}/100 &bull; Grade ${escapeHtml(diff.after.grade)})</div>
        </div>
        <div class="delta-pill ${deltaClass}">${sign}${diff.scoreDelta} pts (${escapeHtml(diff.verdict)})</div>
      `;

      const sevOrder = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Passed'];
      document.getElementById('compareSeverityGrid').innerHTML = sevOrder.map((sev) => {
        const d = diff.severityDeltas[sev] || { before: 0, after: 0 };
        return `<div class="sev-box sev-${sev.toLowerCase()}"><strong>${d.before} &rarr; ${d.after}</strong><span>${sev}</span></div>`;
      }).join('');

      document.getElementById('fixedCount').textContent = (diff.fixedIssues || []).length;
      document.getElementById('newIssuesCount').textContent = (diff.newIssues || []).length;
      document.getElementById('remainingCount').textContent = (diff.remainingIssues || []).length;

      renderDiffList('fixedList', diff.fixedIssues, 'diff-card-fixed', 'No issues were resolved between these two scans.');
      renderDiffList('newIssuesList', diff.newIssues, 'diff-card-new', 'No new vulnerabilities were introduced!');
      renderDiffList('remainingList', diff.remainingIssues, 'diff-card-rem', 'Zero remaining shared issues!');
    } catch (err) {
      compareError.textContent = err.message || 'Comparison failed.';
      compareError.classList.remove('hidden');
    }
  });
}

renderHistoryList();
