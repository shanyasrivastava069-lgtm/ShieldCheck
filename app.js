(function () {
  'use strict';

  const STORAGE_KEYS = {
    theme: 'shieldcheck_theme',
    history: 'shieldcheck_history_v1'
  };
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 76;
  const LEVEL_COLORS = {
    low: 'var(--safe)',
    medium: 'var(--warn)',
    high: 'var(--high)',
    critical: 'var(--crit)'
  };
  const CAT_LABELS = {
    phishing: 'Phishing',
    url: 'URL Risk',
    arrest: 'Digital Arrest',
    malware: 'Malicious App',
    internship: 'Internship',
    scholarship: 'Scholarship',
    notice: 'College Notice',
    qr: 'QR Safety',
    other: 'Other'
  };

  // Tracks uploaded image { id, url, dataUrl, originalName, sizeBytes } per form slot
  const uploadedSlots = {
    scan: null,
    internship: null,
    scholarship: null,
    qr: null,
    notice: null,
    report: null
  };

  function openLightbox(src) {
    if (!src) return;
    $('#lightbox-img').src = src;
    $('#image-lightbox').hidden = false;
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(new Error('Could not read file.'));
      reader.readAsDataURL(file);
    });
  }

  async function tryDecodeQrFromFile(file) {
    if (!('BarcodeDetector' in window)) return null;
    try {
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      const bitmap = await createImageBitmap(file);
      const codes = await detector.detect(bitmap);
      if (bitmap.close) bitmap.close();
      return codes.length ? codes[0].rawValue : null;
    } catch {
      return null;
    }
  }

  function renderEvidenceThumb(url, label = 'View attached screenshot') {
    if (!url) return '';
    return `<button type="button" class="evidence-thumb-btn" data-lightbox="${escapeHtml(url)}"><img src="${escapeHtml(url)}" alt="Attached evidence" /><span>${escapeHtml(label)}</span></button>`;
  }

  function renderUploadPreview(slotName, previewEl) {
    const info = uploadedSlots[slotName];
    if (!info) {
      previewEl.hidden = true;
      previewEl.innerHTML = '';
      return;
    }
    const thumbSrc = info.url || info.dataUrl;
    const statusLabel = info.uploading
      ? 'Uploading to server...'
      : info.id
        ? `Uploaded · ${formatBytes(info.sizeBytes)} · #${info.id}`
        : `Ready locally · ${formatBytes(info.sizeBytes)}`;
    previewEl.innerHTML = `
      <img src="${escapeHtml(thumbSrc)}" class="upload-thumb" data-lightbox="${escapeHtml(thumbSrc)}" alt="Uploaded preview" />
      <div class="upload-meta">
        <div class="upload-name">${escapeHtml(info.originalName)}</div>
        <div class="upload-sub ${info.uploading ? 'is-loading' : ''}">${escapeHtml(statusLabel)}</div>
      </div>
      <button type="button" class="chip-btn" data-clear-slot="${escapeHtml(slotName)}">Remove</button>
    `;
    previewEl.hidden = false;
    $('[data-clear-slot]', previewEl)?.addEventListener('click', () => clearUploadSlot(slotName, previewEl));
  }

  function clearUploadSlot(slotName, previewEl = null) {
    uploadedSlots[slotName] = null;
    const el = previewEl || (slotName === 'qr' ? $('#qr-upload-preview') : $(`[data-upload-slot="${slotName}"] .upload-preview`));
    if (el) { el.hidden = true; el.innerHTML = ''; }
  }

  async function handleSlotFileUpload(slotName, file, previewEl, onAfter) {
    if (!file) return;
    if (!/^image\/(png|jpeg|webp|gif)$/i.test(file.type)) {
      showToast('Please select a PNG, JPG, WebP, or GIF image.', 'error');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      showToast('Image must be 5 MB or smaller.', 'error');
      return;
    }

    try {
      const dataUrl = await readFileAsDataUrl(file);
      uploadedSlots[slotName] = { id: null, url: null, dataUrl, originalName: file.name, sizeBytes: file.size, uploading: apiOnline };
      renderUploadPreview(slotName, previewEl);

      // Upload to SQLite/disk backend when connected
      if (apiOnline) {
        const uploaded = await api('/api/uploads', {
          method: 'POST',
          body: { filename: file.name, dataUrl, purpose: slotName }
        });
        uploadedSlots[slotName] = { ...uploaded, dataUrl, uploading: false };
        renderUploadPreview(slotName, previewEl);
        showToast(`Image uploaded (#${uploaded.id})`, 'success');
      } else {
        uploadedSlots[slotName].uploading = false;
        renderUploadPreview(slotName, previewEl);
      }

      if (onAfter) await onAfter(file);
    } catch (err) {
      uploadedSlots[slotName] = null;
      renderUploadPreview(slotName, previewEl);
      showToast(err.message || 'Upload failed.', 'error');
    }
  }

  function initUploadsAndLightbox() {
    $('#lightbox-close-btn').addEventListener('click', () => { $('#image-lightbox').hidden = true; });
    $('#image-lightbox').addEventListener('click', e => {
      if (e.target.id === 'image-lightbox') $('#image-lightbox').hidden = true;
    });
    document.addEventListener('click', e => {
      const btn = e.target.closest('[data-lightbox]');
      if (btn) {
        e.preventDefault();
        openLightbox(btn.dataset.lightbox);
      }
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && !$('#image-lightbox').hidden) $('#image-lightbox').hidden = true;
    });

    $$('[data-upload-slot]').forEach(bar => {
      const slot = bar.dataset.uploadSlot;
      const input = $('.upload-file-input', bar);
      const browse = $('.upload-browse-btn', bar);
      const preview = $('.upload-preview', bar);

      browse.addEventListener('click', () => input.click());
      const process = async file => {
        await handleSlotFileUpload(slot, file, preview, async f => {
          // Bonus: if user uploads a QR screenshot into the main Scanner, auto-extract payload!
          if (slot === 'scan') {
            const qrVal = await tryDecodeQrFromFile(f);
            if (qrVal) {
              $('#scan-input').value = qrVal;
              showToast('QR code detected in image & loaded into scanner!', 'success');
            }
          }
        });
      };

      input.addEventListener('change', () => { process(input.files[0]); input.value = ''; });
      bar.addEventListener('dragover', e => { e.preventDefault(); bar.classList.add('is-drag'); });
      bar.addEventListener('dragleave', () => bar.classList.remove('is-drag'));
      bar.addEventListener('drop', e => {
        e.preventDefault();
        bar.classList.remove('is-drag');
        process(e.dataTransfer.files[0]);
      });
    });
  }

  let challengeState = {
    scenarios: [],
    index: 0,
    answers: [],
    usedHint: false,
    startedAt: 0,
    timerId: null,
    playerName: '',
    department: 'CSE'
  };

  let apiOnline = false;
  let currentUser = null;
  let currentResult = null;
  let activeFilter = 'all';
  let authMode = 'login';
  let quizQuestions = [];
  let quizState = { index: 0, answers: [], score: 0, answered: false };

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function defangDisplay(url) {
    return String(url || '')
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }

  function formatRelative(iso) {
    const diffSec = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 60) return 'just now';
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return new Date(iso).toLocaleDateString();
  }

  let toastTimer = null;
  function showToast(message, kind = 'info') {
    const el = $('#toast');
    el.textContent = message;
    el.className = `toast ${kind === 'error' ? 'is-error' : kind === 'success' ? 'is-success' : ''}`;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 3200);
  }

  // -------------------- API CLIENT --------------------
  async function api(path, options = {}) {
    const opts = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers: { ...(options.headers || {}) }
    };
    if (options.body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function setDbStatus(online, label) {
    apiOnline = online;
    const pill = $('#db-status-pill');
    const text = $('#db-status-text');
    pill.className = `db-pill ${online ? 'is-online' : 'is-offline'}`;
    text.textContent = label || (online ? 'SQLite Online' : 'Offline Mode');
    $('#scanner-mode-text').textContent = online
      ? 'Connected to SQLite Threat Intel & Dynamic Rules Engine'
      : 'Local Offline Mode — Start server with npm start for DB features';
    $('#dashboard-offline').hidden = online;
    $('#dashboard-body').hidden = !online;
  }

  async function checkBackend() {
    try {
      const health = await api('/api/health');
      setDbStatus(true, `SQLite · ${health.counts.scans} scans`);
      const me = await api('/api/auth/me');
      currentUser = me.user;
      updateAuthUI(me.stats || null);
      return true;
    } catch {
      setDbStatus(false, 'Local Offline');
      currentUser = null;
      updateAuthUI(null);
      return false;
    }
  }

  // -------------------- THEME --------------------
  function initTheme() {
    const saved = localStorage.getItem(STORAGE_KEYS.theme);
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    document.documentElement.setAttribute('data-theme', saved || (prefersDark ? 'dark' : 'light'));

    $('#theme-toggle').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem(STORAGE_KEYS.theme, next);
    });
  }

  // -------------------- TABS --------------------
  function switchTab(tabId) {
    $$('.nav-tab').forEach(btn => {
      const active = btn.dataset.tab === tabId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $$('.mobile-nav-btn').forEach(btn => {
      const active = btn.dataset.tab === tabId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-current', active ? 'page' : 'false');
    });
    $$('.tab-panel').forEach(panel => {
      const active = panel.id === `panel-${tabId}`;
      panel.classList.toggle('is-active', active);
      panel.hidden = !active;
    });
    if (tabId === 'dashboard' && apiOnline) loadDashboard();
    if (tabId === 'help' && apiOnline) loadCommunityFeed();
    if (tabId === 'quiz' && apiOnline) loadQuizAttempts();
    if (tabId === 'campus' && apiOnline) loadLeaderboard();
    if (tabId === 'admin') renderAdminState();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function initTabs() {
    $$('.nav-tab, .mobile-nav-btn').forEach(btn => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
    $$('[data-tab-target]').forEach(el => {
      el.addEventListener('click', e => {
        e.preventDefault();
        switchTab(el.dataset.tabTarget);
      });
    });
  }

  // -------------------- AUTH MODAL --------------------
  function updateAuthUI(stats) {
    const btn = $('#auth-btn');
    if (currentUser) {
      btn.textContent = currentUser.role === 'admin' ? `${currentUser.name} (Admin)` : currentUser.name;
      $('#auth-forms-view').hidden = true;
      $('#auth-profile-view').hidden = false;
      $('#profile-name').textContent = currentUser.name;
      $('#profile-email').textContent = currentUser.email;
      $('#profile-role').textContent = currentUser.role.toUpperCase();
      if (stats) {
        $('#profile-stats').innerHTML = `
          <div class="profile-stat"><strong>${stats.scans}</strong><span>Scans</span></div>
          <div class="profile-stat"><strong>${stats.reports}</strong><span>Reports</span></div>
          <div class="profile-stat"><strong>${stats.quizAttempts}</strong><span>Quizzes</span></div>
        `;
      } else {
        $('#profile-stats').innerHTML = '';
      }
    } else {
      btn.textContent = 'Sign In';
      $('#auth-forms-view').hidden = false;
      $('#auth-profile-view').hidden = true;
    }
    renderAdminState();
  }

  function openAuthModal(defaultMode = 'login') {
    if (!apiOnline) {
      showToast('Start the server with "npm start" to sign in.', 'error');
      return;
    }
    setAuthMode(defaultMode);
    $('#auth-error').hidden = true;
    $('#auth-modal').hidden = false;
    if (!currentUser) $('#auth-email').focus();
  }

  function closeAuthModal() {
    $('#auth-modal').hidden = true;
  }

  function setAuthMode(mode) {
    authMode = mode;
    $$('.auth-mode-tab').forEach(t => t.classList.toggle('is-active', t.dataset.mode === mode));
    const isReg = mode === 'register';
    $('#auth-name-wrap').hidden = !isReg;
    $('#auth-name').required = isReg;
    $('#auth-submit-btn').textContent = isReg ? 'Create Account' : 'Sign In';
  }

  function initAuth() {
    $('#auth-btn').addEventListener('click', () => openAuthModal('login'));
    $('#auth-close-btn').addEventListener('click', closeAuthModal);
    $('#auth-modal').addEventListener('click', e => {
      if (e.target.id === 'auth-modal') closeAuthModal();
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && !$('#auth-modal').hidden) closeAuthModal();
    });
    $$('.auth-mode-tab').forEach(t => t.addEventListener('click', () => setAuthMode(t.dataset.mode)));

    $('#fill-demo-admin-btn').addEventListener('click', () => {
      setAuthMode('login');
      $('#auth-email').value = 'admin@shieldcheck.local';
      $('#auth-password').value = 'Admin@12345';
    });

    $('#auth-form').addEventListener('submit', async e => {
      e.preventDefault();
      const errEl = $('#auth-error');
      errEl.hidden = true;
      const email = $('#auth-email').value.trim();
      const password = $('#auth-password').value;
      const name = $('#auth-name').value.trim();

      try {
        const endpoint = authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
        const payload = authMode === 'register' ? { name, email, password } : { email, password };
        const res = await api(endpoint, { method: 'POST', body: payload });
        currentUser = res.user;
        const me = await api('/api/auth/me');
        updateAuthUI(me.stats || null);
        closeAuthModal();
        showToast(`Signed in as ${currentUser.name}`, 'success');
        loadHistory();
        if (!$('#panel-dashboard').hidden) loadDashboard();
        if (!$('#panel-help').hidden) loadCommunityFeed();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
      }
    });

    $('#logout-btn').addEventListener('click', async () => {
      try { await api('/api/auth/logout', { method: 'POST' }); } catch { /* ignore */ }
      currentUser = null;
      updateAuthUI(null);
      closeAuthModal();
      showToast('Signed out', 'info');
      loadHistory();
    });
  }

  // -------------------- HIGHLIGHTER & RENDER RESULTS --------------------
  function resolveNonOverlapping(spans) {
    const sorted = [...spans].sort((a, b) =>
      b.weight - a.weight || (b.end - b.start) - (a.end - a.start) || a.start - b.start
    );
    const chosen = [];
    for (const s of sorted) {
      if (s.start < 0 || s.end <= s.start) continue;
      if (chosen.some(c => s.start < c.end && s.end > c.start)) continue;
      chosen.push(s);
    }
    return chosen.sort((a, b) => a.start - b.start);
  }

  function renderHighlightedText(text, highlights) {
    const merged = resolveNonOverlapping(highlights || []);
    if (merged.length === 0) return escapeHtml(text);
    let out = '';
    let cursor = 0;
    for (const span of merged) {
      if (span.start > cursor) out += escapeHtml(text.slice(cursor, span.start));
      out += `<mark class="hl hl-${escapeHtml(span.category)}" title="${escapeHtml(span.title)}">${escapeHtml(text.slice(span.start, span.end))}</mark>`;
      cursor = span.end;
    }
    if (cursor < text.length) out += escapeHtml(text.slice(cursor));
    return out;
  }

  function animateScore(targetScore, level) {
    const numEl = $('#score-number');
    const prog = $('#gauge-progress');
    prog.style.stroke = LEVEL_COLORS[level];
    requestAnimationFrame(() => {
      prog.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE * (1 - targetScore / 100));
    });
    const startTime = performance.now();
    const fromVal = Number(numEl.textContent) || 0;
    function tick(now) {
      const t = Math.min(1, (now - startTime) / 500);
      numEl.textContent = String(Math.round(fromVal + (targetScore - fromVal) * (1 - Math.pow(1 - t, 3))));
      if (t < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  function renderCategoryBars(result) {
    const container = $('#category-bars');
    const meta = result.categoryMeta || window.ThreatAnalyzer.CATEGORY_META;
    const order = ['arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr', 'url', 'phishing'];
    container.innerHTML = order.filter(k => meta[k]).map(key => {
      const m = meta[key];
      const val = result.categoryScores[key] || 0;
      const pct = Math.min(100, Math.round((val / m.cap) * 100));
      if (val === 0 && !['arrest', 'malware', 'url', 'phishing'].includes(key)) return '';
      return `
        <div class="cat-row">
          <div class="cat-meta">
            <span>${escapeHtml(m.label)}</span>
            <span class="cat-score">${val} / ${m.cap}</span>
          </div>
          <div class="cat-track"><div class="cat-fill cat-${key}" data-width="${pct}%"></div></div>
        </div>
      `;
    }).join('');
    requestAnimationFrame(() => $$('.cat-fill', container).forEach(b => { b.style.width = b.dataset.width; }));
  }

  function renderUrls(urls) {
    const card = $('#url-card');
    if (!urls || !urls.length) { card.hidden = true; return; }
    card.hidden = false;
    $('#url-count').textContent = `${urls.length} URL${urls.length > 1 ? 's' : ''}`;
    const risky = (u, part) => (u.riskyParts || []).includes(part);

    $('#url-list').innerHTML = urls.map(u => {
      const badgeClass = u.score >= 30 ? 'sev-critical' : u.score >= 14 ? 'sev-medium' : 'sev-safe';
      const statusText = u.allowlisted ? 'Allowlisted Safe Domain' : (u.flags.length === 0 ? 'No structural red flags' : `URL Risk: +${u.score}`);
      const flagsHtml = u.flags.length
        ? u.flags.map(f => `<span class="flag-tag sev-${escapeHtml(f.severity)}" title="${escapeHtml(f.detail)}">${escapeHtml(f.title)}</span>`).join('')
        : '<span class="flag-tag sev-safe">No obvious spoofing patterns detected</span>';

      return `
        <div class="url-item">
          <div class="url-item-top">
            <span class="url-raw">${escapeHtml(defangDisplay(u.normalized))}</span>
            <span class="flag-tag ${badgeClass}">${escapeHtml(statusText)}</span>
          </div>
          <div class="url-parts">
            <div class="url-part ${risky(u, 'protocol') ? 'is-risky' : ''}"><span>Protocol</span>${escapeHtml(u.parts.protocol)}</div>
            ${u.parts.subdomain ? `<div class="url-part ${risky(u, 'subdomain') ? 'is-risky' : ''}"><span>Subdomain / User</span>${escapeHtml(u.parts.subdomain)}</div>` : ''}
            <div class="url-part ${risky(u, 'root') ? 'is-risky' : ''}"><span>Real Domain</span>${escapeHtml(u.parts.root)}</div>
            ${u.parts.path ? `<div class="url-part ${risky(u, 'path') ? 'is-risky' : ''}"><span>Path / Query</span>${escapeHtml(u.parts.path)}</div>` : ''}
          </div>
          <div class="url-flags">${flagsHtml}</div>
        </div>
      `;
    }).join('');
  }

  function renderFindings(findings, filter = 'all') {
    const container = $('#findings-list');
    const visible = filter === 'all' ? findings : findings.filter(f => f.category === filter);
    if (!visible.length) {
      container.innerHTML = filter === 'all'
        ? '<div class="no-findings">No suspicious phishing, deceptive URL, digital arrest, or malicious app patterns were detected.</div>'
        : '<div class="no-findings">No signals triggered in this category.</div>';
      return;
    }
    container.innerHTML = visible.map(f => `
      <article class="finding-item cat-${escapeHtml(f.category)}">
        <div>
          <div class="finding-head">
            <span class="finding-title">${escapeHtml(f.title)}</span>
            <span class="cat-badge cat-${escapeHtml(f.category)}">${escapeHtml(CAT_LABELS[f.category] || f.category)}</span>
          </div>
          <p class="finding-desc">${escapeHtml(f.explanation)}</p>
          ${f.match ? `<div class="finding-match">Matched: "${escapeHtml(f.match)}"</div>` : ''}
        </div>
        <span class="weight-pill">+${f.weight} pts</span>
      </article>
    `).join('');
  }

  function displayResult(result, { scroll = true } = {}) {
    currentResult = result;
    activeFilter = 'all';
    $$('.filter-chip').forEach(c => c.classList.toggle('is-active', c.dataset.filter === 'all'));

    $('#empty-state').hidden = true;
    $('#results-section').hidden = false;

    const badge = $('#risk-badge');
    badge.className = `risk-badge level-${result.level}`;
    badge.textContent = result.label;
    $('#risk-verdict').textContent = result.verdict;
    $('#risk-summary').textContent = result.summary;
    $('#finding-count').textContent = `${result.findings.length} indicator${result.findings.length === 1 ? '' : 's'}`;

    const metaEl = $('#saved-meta');
    if (result.id) {
      metaEl.textContent = `Saved to SQLite · Scan #${result.id}`;
      metaEl.hidden = false;
    } else {
      metaEl.textContent = 'Analyzed locally (offline mode)';
      metaEl.hidden = false;
    }

    animateScore(result.score, result.level);
    renderCategoryBars(result);
    $('#action-list').innerHTML = (result.actions || []).map(a => `<li>${a}</li>`).join('');
    const imgWrap = $('#result-image-wrap');
    if (result.imageUrl) {
      imgWrap.innerHTML = renderEvidenceThumb(result.imageUrl, 'View attached screenshot');
      imgWrap.hidden = false;
    } else {
      imgWrap.innerHTML = '';
      imgWrap.hidden = true;
    }
    $('#highlighted-text').innerHTML = renderHighlightedText(result.text, result.highlights);
    renderUrls(result.urls);
    renderFindings(result.findings, 'all');

    if (scroll) $('#results-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // -------------------- SCANNER & HISTORY --------------------
  async function runScan() {
    let raw = $('#scan-input').value.trim();
    const imgSlot = uploadedSlots.scan;
    const errEl = $('#input-error');
    if (!raw && imgSlot) {
      raw = `[Attached screenshot evidence: ${imgSlot.originalName}]`;
    }
    if (!raw) {
      errEl.textContent = 'Please paste a message/URL or upload a screenshot image.';
      errEl.hidden = false;
      $('#scan-input').focus();
      return;
    }
    errEl.hidden = true;
    const btn = $('#analyze-btn');
    btn.disabled = true;

    try {
      if (apiOnline) {
        const result = await api('/api/analyze', {
          method: 'POST',
          body: { text: raw, imageId: imgSlot ? imgSlot.id : null }
        });
        displayResult(result, { scroll: true });
        loadHistory();
        const health = await api('/api/health');
        setDbStatus(true, `SQLite · ${health.counts.scans} scans`);
      } else {
        const result = window.ThreatAnalyzer.analyze(raw);
        if (result) {
          if (imgSlot) result.imageUrl = imgSlot.dataUrl;
          displayResult(result, { scroll: true });
          pushLocalHistory(result);
        }
      }
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  }

  function pushLocalHistory(result) {
    try {
      const list = JSON.parse(localStorage.getItem(STORAGE_KEYS.history) || '[]')
        .filter(item => item.text !== result.text);
      list.unshift({ text: result.text.slice(0, 2000), score: result.score, level: result.level, timestamp: result.timestamp });
      localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(list.slice(0, 8)));
    } catch { /* ignore */ }
    renderLocalHistory();
  }

  function renderLocalHistory() {
    let list = [];
    try { list = JSON.parse(localStorage.getItem(STORAGE_KEYS.history) || '[]'); } catch { list = []; }
    const card = $('#history-card');
    if (!list.length) { card.hidden = true; return; }
    card.hidden = false;
    $('#history-subtitle').textContent = 'Stored locally in browser storage (start server for SQLite persistence).';
    $('#export-csv-link').hidden = true;
    $('#export-json-link').hidden = true;
    $('#history-list').innerHTML = list.map((item, idx) => `
      <div class="history-row">
        <button type="button" class="history-item" data-local-idx="${idx}">
          <span class="history-snippet">${escapeHtml(item.text.replace(/\s+/g, ' ').slice(0, 95))}</span>
          <span class="history-time">${escapeHtml(formatRelative(item.timestamp))}</span>
          <span class="history-score level-${escapeHtml(item.level)}">${item.score}/100</span>
        </button>
      </div>
    `).join('');
    $$('[data-local-idx]').forEach(b => {
      b.addEventListener('click', () => {
        const entry = list[Number(b.dataset.localIdx)];
        if (!entry) return;
        $('#scan-input').value = entry.text;
        const res = window.ThreatAnalyzer.analyze(entry.text);
        if (res) displayResult(res, { scroll: true });
      });
    });
  }

  async function loadHistory() {
    if (!apiOnline) return renderLocalHistory();
    try {
      const data = await api('/api/scans?limit=8');
      const card = $('#history-card');
      $('#export-csv-link').hidden = false;
      $('#export-json-link').hidden = false;
      $('#history-subtitle').innerHTML = 'Persisted in SQLite database (<code>scans</code> table).';
      if (!data.items.length) { card.hidden = true; return; }
      card.hidden = false;
      $('#history-list').innerHTML = data.items.map(item => `
        <div class="history-row">
          <button type="button" class="history-item" data-scan-id="${item.id}">
            <span class="history-snippet">#${item.id} · ${escapeHtml(item.content_text.replace(/\s+/g, ' ').slice(0, 90))}</span>
            <span class="history-time">${escapeHtml(formatRelative(item.created_at))}</span>
            <span class="history-score level-${escapeHtml(item.level)}">${item.score}/100</span>
          </button>
          <button type="button" class="history-del" data-del-scan="${item.id}" title="Delete scan #${item.id}" aria-label="Delete scan ${item.id}">✕</button>
        </div>
      `).join('');

      $$('[data-scan-id]').forEach(b => b.addEventListener('click', async () => {
        try {
          const full = await api(`/api/scans/${b.dataset.scanId}`);
          $('#scan-input').value = full.text;
          displayResult(full, { scroll: true });
        } catch (err) {
          showToast(err.message, 'error');
        }
      }));
      $$('[data-del-scan]').forEach(b => b.addEventListener('click', async () => {
        try {
          await api(`/api/scans/${b.dataset.delScan}`, { method: 'DELETE' });
          showToast(`Deleted scan #${b.dataset.delScan}`, 'success');
          loadHistory();
        } catch (err) {
          showToast(err.message, 'error');
        }
      }));
    } catch {
      renderLocalHistory();
    }
  }

  function copyReport() {
    if (!currentResult) return;
    const r = currentResult;
    const topFindings = r.findings.slice(0, 6).map(f => `- [${f.severity.toUpperCase()}] ${f.title} (+${f.weight})`).join('\n');
    const urlLines = r.urls && r.urls.length ? '\nDefanged URLs:\n' + r.urls.map(u => `- ${defangDisplay(u.normalized)}`).join('\n') : '';
    const report = `ShieldCheck Risk Report${r.id ? ` (Scan #${r.id})` : ''}\nRisk Score: ${r.score}/100 (${r.label})\nVerdict: ${r.verdict}${urlLines}\n\n${topFindings || 'No major threat indicators detected.'}`;
    const labelEl = $('#copy-report-label');
    navigator.clipboard?.writeText(report).then(() => {
      labelEl.textContent = 'Copied!';
      setTimeout(() => { labelEl.textContent = 'Copy Report'; }, 1800);
    }).catch(() => showToast('Copy failed — select text manually.', 'error'));
  }

  function initScanner() {
    $('#analyze-btn').addEventListener('click', runScan);
    $('#scan-input').addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runScan(); }
    });
    $('#clear-btn').addEventListener('click', () => {
      $('#scan-input').value = '';
      $('#input-error').hidden = true;
      $('#results-section').hidden = true;
      $('#empty-state').hidden = false;
      clearUploadSlot('scan');
      currentResult = null;
      $('#scan-input').focus();
    });
    $$('[data-sample]').forEach(btn => btn.addEventListener('click', () => {
      const sample = window.ShieldData.samples[btn.dataset.sample];
      if (!sample) return;
      $('#scan-input').value = sample;
      $('#input-error').hidden = true;
      runScan();
    }));
    $$('.filter-chip').forEach(chip => chip.addEventListener('click', () => {
      activeFilter = chip.dataset.filter;
      $$('.filter-chip').forEach(c => c.classList.toggle('is-active', c === chip));
      if (currentResult) renderFindings(currentResult.findings, activeFilter);
    }));
    $('#copy-report-btn').addEventListener('click', copyReport);
    $('#prefill-report-btn').addEventListener('click', () => {
      if (!currentResult) return;
      const topCat = Object.entries(currentResult.categoryScores).sort((a, b) => b[1] - a[1])[0]?.[0] || 'phishing';
      $('#rep-scan-id').value = currentResult.id || '';
      $('#rep-category').value = topCat;
      $('#rep-url').value = currentResult.urls?.[0]?.normalized || '';
      $('#rep-description').value = currentResult.text.slice(0, 1500);
      switchTab('help');
      showToast('Report form pre-filled from scan results', 'info');
    });
    $('#clear-history-btn').addEventListener('click', async () => {
      if (apiOnline) {
        if (!confirm('Clear your saved scan history from the database?')) return;
        try {
          await api('/api/scans', { method: 'DELETE' });
          showToast('Scan history cleared', 'success');
          loadHistory();
        } catch (err) { showToast(err.message, 'error'); }
      } else {
        localStorage.removeItem(STORAGE_KEYS.history);
        renderLocalHistory();
      }
    });
  }

  // -------------------- DASHBOARD --------------------
  async function loadDashboard() {
    if (!apiOnline) return;
    try {
      const stats = await api('/api/stats');
      $('#kpi-grid').innerHTML = `
        <div class="kpi-card"><div class="kpi-label">Total Scans</div><div class="kpi-value">${stats.totalScans}</div><div class="kpi-sub">Stored in SQLite</div></div>
        <div class="kpi-card"><div class="kpi-label">Avg Risk Score</div><div class="kpi-value">${stats.avgScore}</div><div class="kpi-sub">Out of 100</div></div>
        <div class="kpi-card"><div class="kpi-label">High / Critical</div><div class="kpi-value" style="color:var(--crit)">${stats.highRiskScans}</div><div class="kpi-sub">${stats.criticalScans} critical</div></div>
        <div class="kpi-card"><div class="kpi-label">Verified Reports</div><div class="kpi-value" style="color:var(--safe)">${stats.reports.verified}</div><div class="kpi-sub">${stats.reports.pending} pending review</div></div>
        <div class="kpi-card"><div class="kpi-label">Active Rules</div><div class="kpi-value">${stats.activeRulesCount}</div><div class="kpi-sub">${stats.totalRulesCount} total rules</div></div>
        <div class="kpi-card"><div class="kpi-label">Threat Intel</div><div class="kpi-value">${stats.indicatorsCount}</div><div class="kpi-sub">Tracked indicators</div></div>
      `;

      // 7-day bar chart
      const maxCount = Math.max(1, ...stats.dailyActivity.map(d => d.count));
      $('#activity-chart').innerHTML = stats.dailyActivity.map(d => {
        const pct = Math.round((d.count / maxCount) * 100);
        const dayLabel = d.day.slice(5);
        return `
          <div class="bar-col" title="${d.day}: ${d.count} scan(s), avg ${d.avgScore}">
            <span class="bar-count">${d.count}</span>
            <div class="bar-track-v"><div class="bar-fill-v" style="height:${d.count ? Math.max(8, pct) : 0}%"></div></div>
            <span class="bar-day">${escapeHtml(dayLabel)}</span>
          </div>
        `;
      }).join('');

      // Severity distribution
      const sevTotal = Math.max(1, stats.totalScans);
      const sevRows = [
        ['Critical (75–100)', stats.criticalScans, 'var(--crit)'],
        ['High (50–74)', stats.highScans, 'var(--high)'],
        ['Suspicious (25–49)', stats.mediumScans, 'var(--warn)'],
        ['Low (0–24)', stats.lowScans, 'var(--safe)']
      ];
      $('#severity-bars').innerHTML = sevRows.map(([lbl, n, color]) => `
        <div class="cat-row">
          <div class="cat-meta"><span>${lbl}</span><span class="cat-score">${n} (${Math.round((n / sevTotal) * 100)}%)</span></div>
          <div class="cat-track"><div class="cat-fill" style="width:${Math.round((n / sevTotal) * 100)}%;background:${color}"></div></div>
        </div>
      `).join('');

      // Category hits
      const catMax = Math.max(1, ...stats.categoryTotals.map(c => c.hits));
      $('#dash-category-bars').innerHTML = stats.categoryTotals.length
        ? stats.categoryTotals.map(c => `
            <div class="cat-row">
              <div class="cat-meta"><span>${escapeHtml(CAT_LABELS[c.category] || c.category)}</span><span class="cat-score">${c.hits} hits</span></div>
              <div class="cat-track"><div class="cat-fill cat-${escapeHtml(c.category)}" style="width:${Math.round((c.hits / catMax) * 100)}%"></div></div>
            </div>
          `).join('')
        : '<p class="section-sub">No findings recorded yet.</p>';

      // Top rules table
      $('#top-rules-tbody').innerHTML = stats.topRules.length
        ? stats.topRules.map(r => `
            <tr>
              <td>${escapeHtml(r.title)}</td>
              <td><span class="cat-badge cat-${escapeHtml(r.category)}">${escapeHtml(CAT_LABELS[r.category] || r.category)}</span></td>
              <td class="td-mono">${r.count}</td>
              <td class="td-mono">+${r.avgWeight}</td>
            </tr>
          `).join('')
        : '<tr><td colspan="4" style="color:var(--text-soft)">No findings yet.</td></tr>';

      await loadDashboardScans();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function loadDashboardScans() {
    const q = $('#scan-search').value.trim();
    const level = $('#scan-level-filter').value;
    const params = new URLSearchParams({ limit: '25' });
    if (q) params.set('q', q);
    if (level) params.set('level', level);
    const data = await api(`/api/scans?${params.toString()}`);

    $('#scans-table-tbody').innerHTML = data.items.length
      ? data.items.map(s => `
          <tr>
            <td class="td-mono">#${s.id}</td>
            <td class="td-snippet" title="${escapeHtml(s.content_text)}">${escapeHtml(s.content_text.replace(/\s+/g, ' ').slice(0, 70))}</td>
            <td class="td-mono"><strong>${s.score}</strong></td>
            <td><span class="history-score level-${escapeHtml(s.level)}">${escapeHtml(s.level)}</span></td>
            <td>${escapeHtml(s.source)}</td>
            <td style="white-space:nowrap;font-size:0.78rem;color:var(--text-soft)">${escapeHtml(formatRelative(s.created_at))}</td>
            <td style="white-space:nowrap;">
              <button type="button" class="chip-btn" data-open-scan="${s.id}">Open</button>
              <button type="button" class="chip-btn" data-rm-scan="${s.id}">Del</button>
            </td>
          </tr>
        `).join('')
      : '<tr><td colspan="7" style="color:var(--text-soft)">No matching scans found.</td></tr>';

    $$('[data-open-scan]').forEach(b => b.addEventListener('click', async () => {
      const full = await api(`/api/scans/${b.dataset.openScan}`);
      $('#scan-input').value = full.text;
      switchTab('scanner');
      displayResult(full, { scroll: true });
    }));
    $$('[data-rm-scan]').forEach(b => b.addEventListener('click', async () => {
      await api(`/api/scans/${b.dataset.rmScan}`, { method: 'DELETE' });
      showToast(`Deleted scan #${b.dataset.rmScan}`, 'success');
      loadDashboard();
      loadHistory();
    }));
  }

  function initDashboard() {
    $('#refresh-dashboard-btn').addEventListener('click', loadDashboard);
    $('#scan-level-filter').addEventListener('change', loadDashboardScans);
    let deb;
    $('#scan-search').addEventListener('input', () => {
      clearTimeout(deb);
      deb = setTimeout(loadDashboardScans, 260);
    });
  }

  // -------------------- AWARENESS GUIDES --------------------
  function renderGuide(key) {
    const g = window.ShieldData.guides[key];
    if (!g) return;
    $('#guide-content').innerHTML = `
      <div class="card guide-hero"><h3>${escapeHtml(g.title)}</h3><p>${escapeHtml(g.intro)}</p></div>
      <div class="guide-grid">
        <div class="card guide-card"><h4>Common Red Flags</h4><ul class="clean-list">${g.redFlags.map(i => `<li>${i}</li>`).join('')}</ul></div>
        <div class="card guide-card"><h4>How to Protect Yourself</h4><ul class="clean-list">${g.defenses.map(i => `<li>${i}</li>`).join('')}</ul></div>
      </div>
      <div class="card guide-card"><h4>${escapeHtml(g.extraTitle)}</h4>${g.extraHtml}</div>
    `;
  }

  function initGuides() {
    $$('[data-guide]').forEach(tab => tab.addEventListener('click', () => {
      $$('[data-guide]').forEach(t => {
        t.classList.toggle('is-active', t === tab);
        t.setAttribute('aria-selected', String(t === tab));
      });
      renderGuide(tab.dataset.guide);
    }));
    renderGuide('phishing');
  }

  // -------------------- QUIZ (DB-BACKED) --------------------
  async function loadQuizQuestions() {
    if (apiOnline) {
      try {
        const data = await api('/api/quiz/questions');
        quizQuestions = data.items;
        return;
      } catch { /* fallback below */ }
    }
    quizQuestions = window.ShieldData.quiz.map((q, idx) => ({ id: idx + 1, ...q }));
  }

  async function loadQuizAttempts() {
    if (!apiOnline) { $('#quiz-history-card').hidden = true; return; }
    try {
      const data = await api('/api/quiz/attempts');
      if (!data.items.length) { $('#quiz-history-card').hidden = true; return; }
      $('#quiz-history-card').hidden = false;
      $('#quiz-history-list').innerHTML = data.items.map(a => `
        <div class="history-item" style="cursor:default">
          <span class="history-snippet">Attempt #${a.id} — ${a.score} / ${a.total_questions} correct</span>
          <span class="history-time">${escapeHtml(formatRelative(a.created_at))}</span>
          <span class="history-score ${a.percentage >= 80 ? 'level-low' : a.percentage >= 50 ? 'level-medium' : 'level-high'}">${a.percentage}%</span>
        </div>
      `).join('');
    } catch { /* ignore */ }
  }

  function renderQuiz() {
    const container = $('#quiz-container');
    if (!quizQuestions.length) { container.innerHTML = '<p class="section-sub">Loading quiz questions...</p>'; return; }

    if (quizState.index >= quizQuestions.length) {
      container.innerHTML = `<div class="quiz-done"><p class="section-sub">Grading &amp; saving attempt...</p></div>`;
      finishQuiz();
      return;
    }

    const q = quizQuestions[quizState.index];
    const progressPct = Math.round((quizState.index / quizQuestions.length) * 100);

    container.innerHTML = `
      <div class="quiz-meta">
        <span>Scenario ${quizState.index + 1} of ${quizQuestions.length}</span>
        <span>${apiOnline ? 'Scored &amp; saved on server' : 'Local quiz mode'}</span>
      </div>
      <div class="quiz-progress-track"><div class="quiz-progress-bar" style="width:${progressPct}%"></div></div>
      <span class="quiz-channel">${escapeHtml(q.channel)}</span>
      <div class="quiz-sample">${escapeHtml(q.sample)}</div>
      <div class="quiz-options">
        ${q.options.map((opt, idx) => `<button type="button" class="quiz-opt" data-opt="${idx}">${escapeHtml(opt)}</button>`).join('')}
      </div>
      <div id="quiz-feedback" hidden></div>
      <div class="quiz-nav" id="quiz-nav" hidden>
        <button type="button" class="btn btn-primary" id="quiz-next-btn">${quizState.index === quizQuestions.length - 1 ? 'Submit &amp; See Score' : 'Next Scenario'}</button>
      </div>
    `;

    $$('.quiz-opt', container).forEach(btn => btn.addEventListener('click', () => {
      if (quizState.answered) return;
      quizState.answered = true;
      const chosen = Number(btn.dataset.opt);
      quizState.answers.push({ questionId: q.id, selectedIndex: chosen });

      $$('.quiz-opt', container).forEach(b => {
        b.disabled = true;
        if (Number(b.dataset.opt) === chosen) b.style.borderColor = 'var(--primary)';
      });

      // If offline fallback has inline answers, show instant feedback
      if (!apiOnline && typeof q.correct === 'number') {
        const ok = chosen === q.correct;
        if (ok) quizState.score += 1;
        $$('.quiz-opt', container).forEach(b => {
          const i = Number(b.dataset.opt);
          if (i === q.correct) b.classList.add('is-correct');
          else if (i === chosen && !ok) b.classList.add('is-wrong');
        });
        const fb = $('#quiz-feedback');
        fb.className = `quiz-feedback ${ok ? 'is-correct' : 'is-wrong'}`;
        fb.innerHTML = `<strong>${ok ? 'Correct!' : 'Not quite:'}</strong> ${escapeHtml(q.explanation)}`;
        fb.hidden = false;
      } else {
        const fb = $('#quiz-feedback');
        fb.className = 'quiz-feedback';
        fb.innerHTML = `Answer recorded! Click <strong>${quizState.index === quizQuestions.length - 1 ? 'Submit & See Score' : 'Next Scenario'}</strong> to continue.`;
        fb.hidden = false;
      }
      $('#quiz-nav').hidden = false;
      $('#quiz-next-btn').focus();
    }));

    $('#quiz-next-btn').addEventListener('click', () => {
      quizState.index += 1;
      quizState.answered = false;
      renderQuiz();
    });
  }

  async function finishQuiz() {
    const container = $('#quiz-container');
    let score = quizState.score;
    let total = quizQuestions.length;
    let pct = Math.round((score / Math.max(1, total)) * 100);
    let breakdown = [];

    if (apiOnline) {
      try {
        const res = await api('/api/quiz/attempts', { method: 'POST', body: { answers: quizState.answers } });
        score = res.score; total = res.totalQuestions; pct = res.percentage; breakdown = res.results;
        showToast(`Quiz saved to SQLite (${score}/${total})`, 'success');
        loadQuizAttempts();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }

    const msg = pct >= 83 ? 'Excellent awareness! You spotted almost every trap.'
      : pct >= 50 ? 'Solid start — review the explanations below.'
        : 'Read the Awareness Guides and try again to sharpen your instincts.';

    const reviewHtml = breakdown.length ? `
      <div class="findings-list" style="text-align:left;margin:18px 0;">
        ${breakdown.map((r, i) => `
          <div class="finding-item ${r.isCorrect ? 'cat-phishing' : 'cat-arrest'}" style="grid-template-columns:1fr;">
            <div>
              <div class="finding-head">
                <span class="finding-title">Q${i + 1}: ${r.isCorrect ? 'Correct ✓' : 'Missed ✕'}</span>
                <span class="status-pill ${r.isCorrect ? 'status-verified' : 'status-rejected'}">${r.isCorrect ? 'Passed' : 'Review'}</span>
              </div>
              <p class="finding-desc">${escapeHtml(r.explanation)}</p>
            </div>
          </div>
        `).join('')}
      </div>
    ` : '';

    container.innerHTML = `
      <div class="quiz-done">
        <div class="quiz-channel">Challenge Complete</div>
        <div class="quiz-final-score">${score} / ${total} (${pct}%)</div>
        <p style="color:var(--text-muted);max-width:520px;margin:0 auto 16px;">${escapeHtml(msg)}</p>
        ${reviewHtml}
        <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap;">
          <button type="button" class="btn btn-primary" id="quiz-retry-btn">Play Again</button>
          <button type="button" class="btn btn-secondary" id="quiz-guides-btn">Review Guides</button>
        </div>
      </div>
    `;
    $('#quiz-retry-btn').addEventListener('click', () => {
      quizState = { index: 0, answers: [], score: 0, answered: false };
      renderQuiz();
    });
    $('#quiz-guides-btn').addEventListener('click', () => switchTab('guides'));
  }

  // -------------------- REPORTS & COMMUNITY FEED --------------------
  async function loadCommunityFeed() {
    if (!apiOnline) {
      $('#community-feed').innerHTML = '<div class="no-findings" style="color:var(--text-soft);background:var(--surface-alt);border-color:var(--border);">Start the server with <code>npm start</code> to view community scam reports.</div>';
      return;
    }
    const cat = $('#feed-cat-filter').value;
    const params = new URLSearchParams();
    if (cat) params.set('category', cat);
    const data = await api(`/api/reports?${params.toString()}`);

    $('#community-feed').innerHTML = data.items.length
      ? data.items.map(r => `
          <article class="finding-item cat-${escapeHtml(r.category === 'other' ? 'phishing' : r.category)}">
            <div>
              <div class="finding-head">
                <span class="cat-badge cat-${escapeHtml(r.category === 'other' ? 'phishing' : r.category)}">${escapeHtml(CAT_LABELS[r.category] || r.category)}</span>
                <span class="status-pill status-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>
                <span class="finding-title">${escapeHtml(r.channel)}</span>
                <span class="history-time">${escapeHtml(formatRelative(r.created_at))}</span>
              </div>
              <p class="finding-desc">${escapeHtml(r.description)}</p>
              ${r.suspected_sender ? `<div class="finding-match">Sender: ${escapeHtml(r.suspected_sender)}</div>` : ''}
              ${r.suspected_url ? `<div class="finding-match">URL: ${escapeHtml(defangDisplay(r.suspected_url))}</div>` : ''}
              ${r.reviewer_notes ? `<div class="finding-match">Moderator: ${escapeHtml(r.reviewer_notes)}</div>` : ''}
              ${r.image_url ? renderEvidenceThumb(r.image_url, 'View evidence') : ''}
            </div>
            <span class="weight-pill">${r.risk_score}/100</span>
          </article>
        `).join('')
      : '<div class="no-findings" style="color:var(--text-soft);background:var(--surface-alt);border-color:var(--border);">No reports in this category yet.</div>';
  }

  function initReports() {
    $('#feed-cat-filter').addEventListener('change', loadCommunityFeed);
    $('#report-form').addEventListener('submit', async e => {
      e.preventDefault();
      const msg = $('#rep-status-msg');
      msg.className = 'form-msg';
      if (!apiOnline) {
        msg.className = 'form-msg is-error';
        msg.textContent = 'Start the backend server to submit reports.';
        return;
      }
      try {
        const imgSlot = uploadedSlots.report;
        const res = await api('/api/reports', {
          method: 'POST',
          body: {
            scanId: Number($('#rep-scan-id').value) || null,
            imageId: imgSlot ? imgSlot.id : null,
            category: $('#rep-category').value,
            channel: $('#rep-channel').value,
            suspectedSender: $('#rep-sender').value.trim(),
            suspectedUrl: $('#rep-url').value.trim(),
            description: $('#rep-description').value.trim()
          }
        });
        msg.textContent = `Report #${res.item.id} submitted (auto-score: ${res.item.risk_score}/100).`;
        $('#report-form').reset();
        $('#rep-scan-id').value = '';
        clearUploadSlot('report');
        showToast('Scam report saved to SQLite', 'success');
        loadCommunityFeed();
      } catch (err) {
        msg.className = 'form-msg is-error';
        msg.textContent = err.message;
      }
    });
  }

  // -------------------- ADMIN CONSOLE --------------------
  function renderAdminState() {
    const isAdmin = apiOnline && currentUser && currentUser.role === 'admin';
    $('#admin-gate').hidden = isAdmin;
    $('#admin-body').hidden = !isAdmin;
    if (isAdmin && !$('#panel-admin').hidden) {
      loadAdminReports();
      loadAdminIndicators();
      loadAdminRules();
    }
  }

  async function loadAdminReports() {
    const status = $('#admin-rep-status').value;
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    const data = await api(`/api/reports${qs}`);
    $('#admin-reports-list').innerHTML = data.items.length
      ? data.items.map(r => `
          <article class="finding-item cat-${escapeHtml(r.category === 'other' ? 'phishing' : r.category)}" style="grid-template-columns:1fr;">
            <div>
              <div class="finding-head">
                <strong>#${r.id}</strong>
                <span class="cat-badge cat-${escapeHtml(r.category === 'other' ? 'phishing' : r.category)}">${escapeHtml(CAT_LABELS[r.category] || r.category)}</span>
                <span class="status-pill status-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>
                <span class="weight-pill">${r.risk_score}/100</span>
                <span class="history-time">${escapeHtml(r.channel)} · ${escapeHtml(formatRelative(r.created_at))}</span>
              </div>
              <p class="finding-desc">${escapeHtml(r.description)}</p>
              ${r.suspected_url ? `<div class="finding-match">URL: ${escapeHtml(defangDisplay(r.suspected_url))}</div>` : ''}
              ${r.image_url ? renderEvidenceThumb(r.image_url, 'View evidence screenshot') : ''}
              <div class="action-group" style="margin-top:10px;flex-wrap:wrap;">
                <button type="button" class="btn btn-secondary btn-sm" data-mod-rep="${r.id}" data-mod-status="verified">Verify &amp; Promote</button>
                <button type="button" class="btn btn-ghost btn-sm" data-mod-rep="${r.id}" data-mod-status="rejected">Reject</button>
                <button type="button" class="btn btn-danger-soft btn-sm" data-del-rep="${r.id}">Delete</button>
              </div>
            </div>
          </article>
        `).join('')
      : '<div class="no-findings" style="color:var(--text-soft);background:var(--surface-alt);border-color:var(--border);">No reports match this filter.</div>';

    $$('[data-mod-rep]').forEach(b => b.addEventListener('click', async () => {
      try {
        const res = await api(`/api/reports/${b.dataset.modRep}`, {
          method: 'PATCH',
          body: { status: b.dataset.modStatus, promoteToIntel: b.dataset.modStatus === 'verified' }
        });
        showToast(res.promotedDomain ? `Verified & added ${res.promotedDomain} to Threat Intel!` : `Report marked ${b.dataset.modStatus}`, 'success');
        loadAdminReports();
        loadAdminIndicators();
      } catch (err) { showToast(err.message, 'error'); }
    }));
    $$('[data-del-rep]').forEach(b => b.addEventListener('click', async () => {
      await api(`/api/reports/${b.dataset.delRep}`, { method: 'DELETE' });
      showToast('Report deleted', 'success');
      loadAdminReports();
    }));
  }

  async function loadAdminIndicators() {
    const data = await api('/api/indicators');
    $('#indicators-tbody').innerHTML = data.items.map(i => `
      <tr>
        <td><code>${escapeHtml(i.indicator_type)}</code></td>
        <td class="td-mono">${escapeHtml(i.value)}</td>
        <td><span class="status-pill rep-${escapeHtml(i.reputation)}">${escapeHtml(i.reputation)}</span></td>
        <td><span class="cat-badge cat-${escapeHtml(i.category)}">${escapeHtml(CAT_LABELS[i.category] || i.category)}</span></td>
        <td style="font-size:0.78rem;color:var(--text-soft)">${escapeHtml(i.source)}</td>
        <td style="font-size:0.8rem;color:var(--text-muted)">${escapeHtml(i.notes)}</td>
        <td><button type="button" class="chip-btn" data-del-ind="${i.id}">Del</button></td>
      </tr>
    `).join('');

    $$('[data-del-ind]').forEach(b => b.addEventListener('click', async () => {
      await api(`/api/indicators/${b.dataset.delInd}`, { method: 'DELETE' });
      showToast('Indicator deleted', 'success');
      loadAdminIndicators();
    }));
  }

  async function loadAdminRules() {
    const data = await api('/api/rules');
    $('#rules-tbody').innerHTML = data.items.map(r => `
      <tr>
        <td><button type="button" class="toggle-btn ${r.is_active ? 'is-on' : ''}" data-toggle-rule="${r.id}" data-active="${r.is_active}">${r.is_active ? 'ON' : 'OFF'}</button></td>
        <td><strong>${escapeHtml(r.title)}</strong><div style="font-size:0.75rem;color:var(--text-soft)">${escapeHtml(r.rule_key)}</div></td>
        <td><span class="cat-badge cat-${escapeHtml(r.category)}">${escapeHtml(CAT_LABELS[r.category] || r.category)}</span></td>
        <td style="text-transform:uppercase;font-size:0.72rem;font-weight:700">${escapeHtml(r.severity)}</td>
        <td class="td-mono">+${r.weight}</td>
        <td class="td-mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(r.pattern)}">${escapeHtml(r.pattern)}</td>
        <td>${r.is_system ? '<span style="font-size:0.72rem;color:var(--text-soft)">sys</span>' : `<button type="button" class="chip-btn" data-del-rule="${r.id}">Del</button>`}</td>
      </tr>
    `).join('');

    $$('[data-toggle-rule]').forEach(b => b.addEventListener('click', async () => {
      const next = b.dataset.active !== '1';
      await api(`/api/rules/${b.dataset.toggleRule}`, { method: 'PATCH', body: { isActive: next } });
      showToast(`Rule turned ${next ? 'ON' : 'OFF'}`, 'success');
      loadAdminRules();
    }));
    $$('[data-del-rule]').forEach(b => b.addEventListener('click', async () => {
      await api(`/api/rules/${b.dataset.delRule}`, { method: 'DELETE' });
      showToast('Custom rule deleted', 'success');
      loadAdminRules();
    }));
  }

  function initAdmin() {
    $('#admin-login-trigger').addEventListener('click', () => openAuthModal('login'));
    $$('.admin-tab').forEach(t => t.addEventListener('click', () => {
      $$('.admin-tab').forEach(x => x.classList.toggle('is-active', x === t));
      const target = t.dataset.adminTab;
      ['reports', 'indicators', 'rules'].forEach(p => {
        $(`#admin-panel-${p}`).hidden = p !== target;
      });
    }));
    $('#admin-rep-status').addEventListener('change', loadAdminReports);

    $('#indicator-form').addEventListener('submit', async e => {
      e.preventDefault();
      try {
        await api('/api/indicators', {
          method: 'POST',
          body: {
            indicatorType: $('#ind-type').value,
            value: $('#ind-value').value.trim(),
            reputation: $('#ind-rep').value,
            category: $('#ind-cat').value,
            notes: $('#ind-notes').value.trim()
          }
        });
        $('#indicator-form').reset();
        showToast('Threat indicator added to SQLite', 'success');
        loadAdminIndicators();
      } catch (err) { showToast(err.message, 'error'); }
    });

    $('#rule-form').addEventListener('submit', async e => {
      e.preventDefault();
      const msg = $('#rule-msg');
      msg.className = 'form-msg';
      try {
        await api('/api/rules', {
          method: 'POST',
          body: {
            title: $('#rule-title').value.trim(),
            category: $('#rule-cat').value,
            severity: $('#rule-sev').value,
            weight: Number($('#rule-weight').value),
            pattern: $('#rule-pattern').value.trim(),
            explanation: $('#rule-expl').value.trim()
          }
        });
        $('#rule-form').reset();
        msg.textContent = 'Custom detection rule saved & active immediately!';
        showToast('Detection rule created', 'success');
        loadAdminRules();
      } catch (err) {
        msg.className = 'form-msg is-error';
        msg.textContent = err.message;
      }
    });
  }

  // -------------------- CAMPUS HUB (5 STUDENT FEATURES) --------------------
  function switchCampusSubtab(key) {
    $$('.campus-tab').forEach(t => {
      const active = t.dataset.campusTab === key;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', String(active));
    });
    $$('.campus-panel').forEach(p => {
      p.hidden = p.id !== `campus-panel-${key}`;
    });
    if (key === 'challenge' && apiOnline) loadLeaderboard();
  }

  function renderCampusResult(containerId, result) {
    const el = $(`#${containerId}`);
    const qrAnatomy = result.qrDetails && result.qrDetails.fields && result.qrDetails.fields.length
      ? `
        <div style="margin:12px 0;">
          <div style="font-size:0.8rem;font-weight:750;text-transform:uppercase;color:var(--text-soft);margin-bottom:4px;">
            Decoded QR Type: ${escapeHtml(result.qrDetails.type.toUpperCase())}
          </div>
          <div class="qr-fields-grid">
            ${result.qrDetails.fields.map(f => `<div class="qr-field-box"><span>${escapeHtml(f.label)}</span><strong>${escapeHtml(f.value)}</strong></div>`).join('')}
          </div>
        </div>
      `
      : '';

    const findingsHtml = result.findings && result.findings.length
      ? result.findings.map(f => `
          <article class="finding-item cat-${escapeHtml(f.category)}">
            <div>
              <div class="finding-head">
                <span class="finding-title">${escapeHtml(f.title)}</span>
                <span class="cat-badge cat-${escapeHtml(f.category)}">${escapeHtml(CAT_LABELS[f.category] || f.category)}</span>
              </div>
              <p class="finding-desc">${escapeHtml(f.explanation)}</p>
              ${f.match ? `<div class="finding-match">Matched: "${escapeHtml(f.match)}"</div>` : ''}
            </div>
            <span class="weight-pill">+${f.weight} pts</span>
          </article>
        `).join('')
      : '<div class="no-findings">No major fraud or safety red flags triggered. Still verify through an official portal before paying or sharing personal info.</div>';

    const savedTag = result.id ? `<span class="saved-meta" style="margin:0;">Saved · Scan #${result.id}</span>` : '';

    el.innerHTML = `
      <div class="card">
        <div class="campus-result-head">
          <div class="mini-score level-${escapeHtml(result.level)}">${result.score}</div>
          <div style="flex:1;min-width:200px;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
              <span class="risk-badge level-${escapeHtml(result.level)}" style="margin:0;">${escapeHtml(result.label)}</span>
              ${savedTag}
            </div>
            <h3 style="margin:0 0 4px;">${escapeHtml(result.verdict)}</h3>
            <p class="section-sub" style="margin:0;">${escapeHtml(result.summary)}</p>
          </div>
        </div>

        ${qrAnatomy}

        ${result.imageUrl ? `<div class="result-image-wrap">${renderEvidenceThumb(result.imageUrl, 'View uploaded screenshot')}</div>` : ''}

        <div class="highlighted-text" style="margin:12px 0;">${renderHighlightedText(result.text, result.highlights)}</div>

        <h4 style="margin:14px 0 8px;">Detected Red Flags (${result.findings.length})</h4>
        <div class="findings-list">${findingsHtml}</div>

        <div class="divider"></div>
        <h4 style="margin:0 0 8px;">Verification Checklist</h4>
        <ul class="action-list">${(result.actions || []).map(a => `<li>${a}</li>`).join('')}</ul>
      </div>
    `;
    el.hidden = false;
    el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function runCampusCheck({ mode, text, meta, resultId }) {
    const imgSlot = uploadedSlots[mode];
    const cleanText = text.trim() || (imgSlot ? `[Attached ${mode} screenshot: ${imgSlot.originalName}]` : '');
    if (!cleanText) {
      showToast('Please paste content or upload a screenshot image.', 'error');
      return;
    }
    try {
      if (apiOnline) {
        const res = await api('/api/analyze', {
          method: 'POST',
          body: { text: cleanText, mode, meta, imageId: imgSlot ? imgSlot.id : null }
        });
        renderCampusResult(resultId, res);
        loadHistory();
        const health = await api('/api/health');
        setDbStatus(true, `SQLite · ${health.counts.scans} scans`);
      } else {
        const res = window.ThreatAnalyzer.analyze(cleanText);
        if (res) {
          if (imgSlot) res.imageUrl = imgSlot.dataUrl;
          renderCampusResult(resultId, res);
        }
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function decodeQrImageFile(file) {
    const status = $('#qr-decode-status');
    const preview = $('#qr-upload-preview');
    if (!file) return;

    await handleSlotFileUpload('qr', file, preview, async f => {
      if (!('BarcodeDetector' in window)) {
        status.textContent = 'Image uploaded! Browser lacks BarcodeDetector — paste decoded QR text below.';
        return;
      }
      status.textContent = 'Decoding QR code locally...';
      const val = await tryDecodeQrFromFile(f);
      if (!val) {
        status.textContent = 'Image uploaded, but no QR code was found. Try a clearer crop or paste payload below.';
        return;
      }
      $('#qr-payload').value = val;
      status.textContent = `Decoded & uploaded ${f.name}! Inspecting safety...`;
      showToast('QR code decoded & uploaded!', 'success');
      runQrCheck();
    });
  }

  async function runQrCheck() {
    const payload = $('#qr-payload').value.trim();
    const claimedPurpose = $('#qr-purpose').value.trim();
    const imgSlot = uploadedSlots.qr;
    if (!payload) {
      showToast('Paste a QR payload or upload a QR image.', 'error');
      return;
    }
    try {
      if (apiOnline) {
        const res = await api('/api/qr/analyze', {
          method: 'POST',
          body: { payload, claimedPurpose, imageId: imgSlot ? imgSlot.id : null }
        });
        renderCampusResult('qr-result', res);
        loadHistory();
        const health = await api('/api/health');
        setDbStatus(true, `SQLite · ${health.counts.scans} scans`);
      } else {
        const res = window.ThreatAnalyzer.analyze(payload);
        if (res) {
          if (imgSlot) res.imageUrl = imgSlot.dataUrl;
          renderCampusResult('qr-result', res);
        }
      }
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  // College Cybersecurity Challenge
  async function loadLeaderboard() {
    if (!apiOnline) {
      $('#leaderboard-tbody').innerHTML = '<tr><td colspan="6" style="color:var(--text-soft)">Start server with npm start to view SQLite leaderboard.</td></tr>';
      return;
    }
    const dept = $('#lb-dept-filter').value;
    const qs = dept ? `?department=${encodeURIComponent(dept)}` : '';
    const data = await api(`/api/challenge/leaderboard${qs}`);
    $('#leaderboard-tbody').innerHTML = data.items.length
      ? data.items.map((r, i) => `
          <tr>
            <td class="td-mono"><strong>${i + 1}</strong></td>
            <td><strong>${escapeHtml(r.player_name)}</strong></td>
            <td>${escapeHtml(r.department)}</td>
            <td class="td-mono"><strong>${r.total_xp}</strong></td>
            <td class="td-mono">${r.percentage}%</td>
            <td><span class="badge-trophy">${escapeHtml(r.badge)}</span></td>
          </tr>
        `).join('')
      : '<tr><td colspan="6" style="color:var(--text-soft)">No attempts yet for this branch.</td></tr>';
  }

  function renderChallengeMission() {
    const view = $('#challenge-play-view');
    const items = challengeState.scenarios;
    if (challengeState.index >= items.length) {
      clearInterval(challengeState.timerId);
      finishChallenge();
      return;
    }
    const m = items[challengeState.index];
    const pct = Math.round((challengeState.index / items.length) * 100);
    const diffClass = m.difficulty === 'Hard' ? 'diff-hard' : m.difficulty === 'Medium' ? 'diff-medium' : 'diff-easy';
    const elapsed = Math.max(0, Math.round((Date.now() - challengeState.startedAt) / 1000));

    view.innerHTML = `
      <div class="challenge-meta-row">
        <span class="count-pill">Mission ${challengeState.index + 1} / ${items.length}</span>
        <span class="diff-badge ${diffClass}">${escapeHtml(m.difficulty)} · ${m.xp} XP</span>
        <span class="td-mono" id="chal-timer">⏱ ${elapsed}s</span>
      </div>
      <div class="quiz-progress-track"><div class="quiz-progress-bar" style="width:${pct}%"></div></div>
      <span class="quiz-channel">${escapeHtml(m.category)} · ${escapeHtml(m.channel)}</span>
      <h3 style="margin:6px 0 8px;">${escapeHtml(m.title)}</h3>
      <div class="quiz-sample">${escapeHtml(m.text)}</div>
      <div id="chal-hint-box" class="hint-box" hidden><strong>Hint (-20 XP):</strong> ${escapeHtml(m.hint)}</div>
      <div class="quiz-options">
        ${m.options.map((opt, idx) => `<button type="button" class="quiz-opt" data-chal-opt="${idx}">${escapeHtml(opt)}</button>`).join('')}
      </div>
      <div class="form-actions" style="margin-top:14px;justify-content:space-between;">
        <button type="button" class="btn btn-ghost btn-sm" id="chal-hint-btn">Show Hint (-20 XP)</button>
        <button type="button" class="btn btn-primary btn-sm" id="chal-quit-btn" style="background:var(--surface-inset);color:var(--text-muted);box-shadow:none;">Quit</button>
      </div>
    `;

    $('#chal-hint-btn').addEventListener('click', () => {
      challengeState.usedHint = true;
      $('#chal-hint-box').hidden = false;
      $('#chal-hint-btn').disabled = true;
    });
    $('#chal-quit-btn').addEventListener('click', () => {
      clearInterval(challengeState.timerId);
      $('#challenge-play-view').hidden = true;
      $('#challenge-start-view').hidden = false;
    });
    $$('[data-chal-opt]', view).forEach(b => b.addEventListener('click', () => {
      challengeState.answers.push({
        scenarioId: m.id,
        selectedIndex: Number(b.dataset.chalOpt),
        usedHint: challengeState.usedHint
      });
      challengeState.index += 1;
      challengeState.usedHint = false;
      renderChallengeMission();
    }));
  }

  async function finishChallenge() {
    const view = $('#challenge-play-view');
    const elapsedSec = Math.max(1, Math.round((Date.now() - challengeState.startedAt) / 1000));
    view.innerHTML = '<p class="section-sub">Scoring your missions &amp; updating the campus leaderboard...</p>';

    try {
      const res = await api('/api/challenge/submit', {
        method: 'POST',
        body: {
          playerName: challengeState.playerName,
          department: challengeState.department,
          elapsedSec,
          answers: challengeState.answers
        }
      });

      const debrief = res.results.map((r, i) => `
        <div class="finding-item ${r.isCorrect ? 'cat-scholarship' : 'cat-notice'}" style="grid-template-columns:1fr auto;">
          <div>
            <div class="finding-head">
              <span class="finding-title">M${i + 1}: ${escapeHtml(r.title)}</span>
              <span class="status-pill ${r.isCorrect ? 'status-verified' : 'status-rejected'}">${r.isCorrect ? 'Cleared' : 'Missed'}</span>
            </div>
            <p class="finding-desc">${escapeHtml(r.explanation)}</p>
          </div>
          <span class="weight-pill">+${r.earnedXp} XP</span>
        </div>
      `).join('');

      view.innerHTML = `
        <div class="quiz-done">
          <div class="quiz-channel">Rank #${res.rank} on Campus Leaderboard</div>
          <div class="quiz-final-score">${res.totalXp} XP</div>
          <div style="margin-bottom:10px;"><span class="badge-trophy">${escapeHtml(res.badge)}</span></div>
          <p class="section-sub">${res.score}/${res.totalMissions} cleared (${res.percentage}%) · Best Streak: ${res.bestStreak} · Time: ${res.elapsedSec}s</p>
          <div class="findings-list" style="text-align:left;margin:16px 0;max-height:360px;overflow-y:auto;">${debrief}</div>
          <button type="button" class="btn btn-primary" id="chal-replay-btn">Play Again</button>
        </div>
      `;
      $('#chal-replay-btn').addEventListener('click', () => {
        $('#challenge-play-view').hidden = true;
        $('#challenge-start-view').hidden = false;
      });
      showToast(`Challenge saved! Rank #${res.rank} (${res.totalXp} XP)`, 'success');
      loadLeaderboard();
    } catch (err) {
      view.innerHTML = `<p class="input-error">${escapeHtml(err.message)}</p>`;
    }
  }

  function initCampusHub() {
    $$('.campus-tab').forEach(t => t.addEventListener('click', () => switchCampusSubtab(t.dataset.campusTab)));
    $$('[data-campus-jump]').forEach(btn => btn.addEventListener('click', () => {
      switchTab('campus');
      switchCampusSubtab(btn.dataset.campusJump);
    }));

    // 1. Internship
    $('#sample-internship-btn').addEventListener('click', () => {
      $('#int-hr-email').value = 'hr.placement2026@gmail.com';
      $('#int-fee').value = '1999';
      $('#int-text').value = window.ShieldData.samples.internshipScam;
      runCampusCheck({ mode: 'internship', text: $('#int-text').value, meta: { hrEmail: $('#int-hr-email').value, feeAmount: $('#int-fee').value }, resultId: 'int-result' });
    });
    $('#internship-form').addEventListener('submit', e => {
      e.preventDefault();
      runCampusCheck({ mode: 'internship', text: $('#int-text').value, meta: { hrEmail: $('#int-hr-email').value, feeAmount: $('#int-fee').value }, resultId: 'int-result' });
    });
    $('#int-clear-btn').addEventListener('click', () => { $('#internship-form').reset(); clearUploadSlot('internship'); $('#int-result').hidden = true; });

    // 2. Scholarship
    $('#sample-scholarship-btn').addEventListener('click', () => {
      $('#sch-email').value = 'scholarship.award@yahoo.com';
      $('#sch-fee').value = '499';
      $('#sch-text').value = window.ShieldData.samples.scholarshipScam;
      runCampusCheck({ mode: 'scholarship', text: $('#sch-text').value, meta: { hrEmail: $('#sch-email').value, feeAmount: $('#sch-fee').value }, resultId: 'sch-result' });
    });
    $('#scholarship-form').addEventListener('submit', e => {
      e.preventDefault();
      runCampusCheck({ mode: 'scholarship', text: $('#sch-text').value, meta: { hrEmail: $('#sch-email').value, feeAmount: $('#sch-fee').value }, resultId: 'sch-result' });
    });
    $('#sch-clear-btn').addEventListener('click', () => { $('#scholarship-form').reset(); clearUploadSlot('scholarship'); $('#sch-result').hidden = true; });

    // 3. QR Checker
    const dropzone = $('#qr-dropzone');
    const fileInput = $('#qr-file-input');
    $('#qr-browse-btn').addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', () => decodeQrImageFile(fileInput.files[0]));
    dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('is-drag'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-drag'));
    dropzone.addEventListener('drop', e => {
      e.preventDefault();
      dropzone.classList.remove('is-drag');
      decodeQrImageFile(e.dataTransfer.files[0]);
    });
    $$('[data-qr-sample]').forEach(btn => btn.addEventListener('click', () => {
      const key = btn.dataset.qrSample;
      $('#qr-payload').value = window.ShieldData.samples[key] || '';
      $('#qr-purpose').value = key === 'qrUpiTrap' ? 'Hostel mess refund' : key === 'qrWifiTrap' ? 'Free exam hall WiFi' : key === 'qrFakePortal' ? 'College attendance portal' : 'Official scholarship portal';
      runQrCheck();
    }));
    $('#qr-form').addEventListener('submit', e => { e.preventDefault(); runQrCheck(); });
    $('#qr-clear-btn').addEventListener('click', () => { $('#qr-form').reset(); clearUploadSlot('qr'); $('#qr-result').hidden = true; });

    // 4. College Notice
    $('#sample-notice-btn').addEventListener('click', () => {
      $('#not-domain').value = 'mycollege.ac.in';
      $('#not-email').value = 'examcell.notice@gmail.com';
      $('#not-text').value = window.ShieldData.samples.collegeNoticeScam;
      runCampusCheck({ mode: 'notice', text: $('#not-text').value, meta: { collegeDomain: $('#not-domain').value, hrEmail: $('#not-email').value }, resultId: 'not-result' });
    });
    $('#notice-form').addEventListener('submit', e => {
      e.preventDefault();
      runCampusCheck({ mode: 'notice', text: $('#not-text').value, meta: { collegeDomain: $('#not-domain').value, hrEmail: $('#not-email').value }, resultId: 'not-result' });
    });
    $('#not-clear-btn').addEventListener('click', () => { $('#notice-form').reset(); clearUploadSlot('notice'); $('#not-result').hidden = true; });

    // 5. Challenge
    $('#lb-dept-filter').addEventListener('change', loadLeaderboard);
    $('#challenge-start-form').addEventListener('submit', async e => {
      e.preventDefault();
      if (!apiOnline) {
        showToast('Start the server with "npm start" to play the ranked Challenge!', 'error');
        return;
      }
      try {
        const data = await api('/api/challenge/scenarios');
        challengeState = {
          scenarios: data.items,
          index: 0,
          answers: [],
          usedHint: false,
          startedAt: Date.now(),
          timerId: null,
          playerName: $('#chal-name').value.trim() || 'Student',
          department: $('#chal-dept').value
        };
        $('#challenge-start-view').hidden = true;
        $('#challenge-play-view').hidden = false;
        renderChallengeMission();
        challengeState.timerId = setInterval(() => {
          const el = $('#chal-timer');
          if (el) el.textContent = `⏱ ${Math.round((Date.now() - challengeState.startedAt) / 1000)}s`;
        }, 1000);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  // -------------------- BOOT --------------------
  document.addEventListener('DOMContentLoaded', async () => {
    initTheme();
    initTabs();
    initAuth();
    initScanner();
    initUploadsAndLightbox();
    initCampusHub();
    initDashboard();
    initGuides();
    initReports();
    initAdmin();

    await checkBackend();
    await loadHistory();
    await loadQuizQuestions();
    renderQuiz();
    if (apiOnline) loadLeaderboard();
  });
})();
