/**
 * ShieldCheck Full-Stack REST API & Static File Server
 * Uses only Node.js built-ins + node:sqlite (zero npm dependencies).
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createDatabase, hashPassword, verifyPassword, hashToken, generateToken } = require('./database');
const { analyzeText, analyzeQrPayload, extractUrls, refang, CATEGORY_META } = require('./analyzer');

const ROOT_DIR = __dirname;
const SESSION_COOKIE = 'sc_session';
const CLIENT_COOKIE = 'sc_client';
const SESSION_DAYS = 7;

const PUBLIC_FILES = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/styles.css', { file: 'styles.css', type: 'text/css; charset=utf-8' }],
  ['/analyzer.js', { file: 'analyzer.js', type: 'application/javascript; charset=utf-8' }],
  ['/data.js', { file: 'data.js', type: 'application/javascript; charset=utf-8' }],
  ['/app.js', { file: 'app.js', type: 'application/javascript; charset=utf-8' }],
  ['/manifest.json', { file: 'manifest.json', type: 'application/manifest+json; charset=utf-8' }],
  ['/icon.svg', { file: 'icon.svg', type: 'image/svg+xml' }]
]);

const ALLOWED_CATEGORIES = new Set(['phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr']);
const ALLOWED_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const ALLOWED_REPORT_CATS = new Set(['phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr', 'other']);
const ALLOWED_MODES = new Set(['general', 'internship', 'scholarship', 'notice', 'qr']);
const ALLOWED_REPORT_STATUS = new Set(['pending', 'verified', 'rejected']);
const ALLOWED_IND_TYPES = new Set(['domain', 'url', 'keyword', 'phone']);
const ALLOWED_IND_REP = new Set(['malicious', 'suspicious', 'safe']);

// ---------- Helpers ----------
function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
  );
}

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB

// Validate actual image format by magic bytes (never trust client MIME type or extension alone)
function detectImageType(buf) {
  if (!buf || buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
      buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a) {
    return { mime: 'image/png', ext: '.png' };
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mime: 'image/jpeg', ext: '.jpg' };
  }
  // GIF: GIF87a or GIF89a
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38 &&
      (buf[4] === 0x37 || buf[4] === 0x39) && buf[5] === 0x61) {
    return { mime: 'image/gif', ext: '.gif' };
  }
  // WebP: RIFF....WEBP
  if (buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
      buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50) {
    return { mime: 'image/webp', ext: '.webp' };
  }
  return null;
}

function sanitizeFilename(name) {
  return String(name || 'image')
    .replace(/[/\\:*?"<>|\x00-\x1f]/g, '_')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 100) || 'image';
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(payload);
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function isHttpsRequest(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https' || Boolean(req.socket && req.socket.encrypted);
}

function makeCookie(name, value, { maxAge, httpOnly = true, secure = false } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'SameSite=Lax'];
  if (httpOnly) parts.push('HttpOnly');
  if (secure) parts.push('Secure');
  if (typeof maxAge === 'number') parts.push(`Max-Age=${maxAge}`);
  return parts.join('; ');
}

function appendSetCookie(res, cookieStr) {
  const prev = res.getHeader('Set-Cookie');
  if (!prev) res.setHeader('Set-Cookie', [cookieStr]);
  else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr]);
  else res.setHeader('Set-Cookie', [String(prev), cookieStr]);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Request body too large (max 1 MB).'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function csvCell(val) {
  let s = String(val ?? '');
  // Neutralize spreadsheet formula injection
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}

function hydrateScanRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    userId: row.user_id,
    text: row.content_text,
    score: row.score,
    level: row.level,
    label: row.level === 'critical' ? 'Critical Risk' : row.level === 'high' ? 'High Risk' : row.level === 'medium' ? 'Suspicious' : 'Low Risk',
    verdict: row.verdict,
    summary: row.summary,
    categoryScores: {
      phishing: row.phishing_score || 0,
      url: row.url_score || 0,
      arrest: row.arrest_score || 0,
      malware: row.malware_score || 0,
      internship: row.internship_score || 0,
      scholarship: row.scholarship_score || 0,
      notice: row.notice_score || 0,
      qr: row.qr_score || 0
    },
    categoryMeta: CATEGORY_META,
    findings: JSON.parse(row.findings_json || '[]'),
    highlights: JSON.parse(row.highlights_json || '[]'),
    urls: JSON.parse(row.urls_json || '[]'),
    actions: JSON.parse(row.actions_json || '[]'),
    source: row.source,
    imageId: row.image_id || null,
    imageUrl: row.image_id ? `/api/uploads/${row.image_id}` : null,
    timestamp: row.created_at
  };
}

function extractDomainFromUrl(rawUrl) {
  if (!rawUrl) return null;
  const norm = refang(String(rawUrl).trim());
  const target = /^https?:\/\//i.test(norm) ? norm : 'http://' + norm;
  try {
    const u = new URL(target);
    const host = u.hostname.toLowerCase();
    return host.includes('.') ? host : null;
  } catch {
    return null;
  }
}

function validateSafeRegex(pattern) {
  if (typeof pattern !== 'string' || pattern.trim().length < 2 || pattern.length > 350) {
    return 'Pattern must be between 2 and 350 characters.';
  }
  try {
    new RegExp(pattern, 'gi');
    return null;
  } catch (err) {
    return `Invalid regular expression: ${err.message}`;
  }
}

// ---------- Server Factory ----------
function createServer({ dbPath, uploadsDir } = {}) {
  const { db, dbPath: resolvedDbPath, adminEmail } = createDatabase(dbPath);
  const resolvedUploadsDir = uploadsDir || process.env.UPLOADS_DIR || (
    resolvedDbPath === ':memory:'
      ? path.join(require('node:os').tmpdir(), 'shieldcheck-test-uploads')
      : path.join(path.dirname(resolvedDbPath), 'uploads')
  );
  if (!fs.existsSync(resolvedUploadsDir)) {
    fs.mkdirSync(resolvedUploadsDir, { recursive: true });
  }
  const startedAt = Date.now();

  function verifyUploadId(idVal, user, clientId) {
    const num = Number(idVal);
    if (!Number.isInteger(num) || num <= 0) return null;
    const row = db.prepare('SELECT id, user_id, client_id FROM uploads WHERE id = ?').get(num);
    if (!row) return null;
    if ((user && user.role === 'admin') || (user && row.user_id === user.id) || row.client_id === clientId) {
      return row.id;
    }
    return null;
  }

  function getAuthUser(req) {
    const cookies = parseCookies(req);
    let token = cookies[SESSION_COOKIE] || '';
    const authHeader = req.headers.authorization || '';
    if (!token && authHeader.startsWith('Bearer ')) {
      token = authHeader.slice(7).trim();
    }
    if (!token) return null;

    const hash = hashToken(token);
    const row = db.prepare(`
      SELECT u.id, u.name, u.email, u.role, u.created_at, s.expires_at
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `).get(hash);

    if (!row) return null;
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash);
      return null;
    }
    return { id: row.id, name: row.name, email: row.email, role: row.role, created_at: row.created_at, tokenHash: hash };
  }

  function getOrSetClientId(req, res) {
    const cookies = parseCookies(req);
    let cid = cookies[CLIENT_COOKIE];
    if (!cid || !/^[a-f0-9-]{16,64}$/i.test(cid)) {
      cid = crypto.randomUUID();
      appendSetCookie(res, makeCookie(CLIENT_COOKIE, cid, { maxAge: 365 * 86400, secure: isHttpsRequest(req) }));
    }
    return cid;
  }

  function issueSession(req, res, userId) {
    const token = generateToken();
    const tokenHash = hashToken(token);
    const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400_000).toISOString();
    db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(tokenHash, userId, expiresAt);
    appendSetCookie(res, makeCookie(SESSION_COOKIE, token, { maxAge: SESSION_DAYS * 86400, secure: isHttpsRequest(req) }));
    return { expiresAt };
  }

  function getActiveRulesAndIndicators() {
    const rules = db.prepare('SELECT * FROM threat_rules WHERE is_active = 1 ORDER BY id ASC').all();
    const indicators = db.prepare('SELECT * FROM known_indicators ORDER BY id ASC').all();
    return { rules, indicators };
  }

  function persistScan(result, { userId = null, clientId = null, source = 'web', imageId = null }) {
    const cs = result.categoryScores || {};
    const info = db.prepare(`
      INSERT INTO scans (user_id, client_id, content_text, score, level, verdict, summary,
        phishing_score, url_score, arrest_score, malware_score,
        internship_score, scholarship_score, notice_score, qr_score,
        findings_json, highlights_json, urls_json, actions_json, source, image_id)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      userId, clientId, result.text, result.score, result.level, result.verdict, result.summary,
      cs.phishing || 0, cs.url || 0, cs.arrest || 0, cs.malware || 0,
      cs.internship || 0, cs.scholarship || 0, cs.notice || 0, cs.qr || 0,
      JSON.stringify(result.findings), JSON.stringify(result.highlights), JSON.stringify(result.urls), JSON.stringify(result.actions), source, imageId
    );
    const scanId = Number(info.lastInsertRowid);
    const insF = db.prepare(`
      INSERT INTO scan_findings (scan_id, category, severity, weight, title, matched_text)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const f of result.findings) {
      insF.run(scanId, f.category, f.severity, f.weight, f.title, f.match || '');
    }
    return scanId;
  }

  function buildScanScope(user, clientId) {
    if (user && user.role === 'admin') {
      return { where: '1=1', params: [] };
    }
    if (user) {
      return { where: '(user_id = ? OR client_id = ?)', params: [user.id, clientId] };
    }
    return { where: '(client_id = ? OR source = \'seed\')', params: [clientId] };
  }

  // ---------- Route Handler ----------
  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // Static assets (support HEAD for uptime/health probes)
    if ((method === 'GET' || method === 'HEAD') && PUBLIC_FILES.has(pathname)) {
      const entry = PUBLIC_FILES.get(pathname);
      const fullPath = path.join(ROOT_DIR, entry.file);
      try {
        const content = fs.readFileSync(fullPath);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': entry.type,
          'Content-Length': content.length,
          'Cache-Control': 'no-cache'
        });
        res.end(method === 'HEAD' ? undefined : content);
      } catch {
        sendJson(res, 404, { error: 'Asset not found.' });
      }
      return;
    }

    if (!pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'Route not found.' });
    }

    // Purge expired sessions occasionally
    db.prepare("DELETE FROM sessions WHERE expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')").run();

    const user = getAuthUser(req);
    const clientId = getOrSetClientId(req, res);

    // ==================== HEALTH ====================
    if ((method === 'GET' || method === 'HEAD') && pathname === '/api/health') {
      if (method === 'HEAD') {
        setSecurityHeaders(res);
        res.writeHead(200, { 'Cache-Control': 'no-store' });
        return res.end();
      }
      const counts = {
        scans: db.prepare('SELECT COUNT(*) AS c FROM scans').get().c,
        findings: db.prepare('SELECT COUNT(*) AS c FROM scan_findings').get().c,
        reports: db.prepare('SELECT COUNT(*) AS c FROM scam_reports').get().c,
        uploads: db.prepare('SELECT COUNT(*) AS c FROM uploads').get().c,
        rules: db.prepare('SELECT COUNT(*) AS c FROM threat_rules WHERE is_active = 1').get().c,
        indicators: db.prepare('SELECT COUNT(*) AS c FROM known_indicators').get().c,
        users: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
        quizAttempts: db.prepare('SELECT COUNT(*) AS c FROM quiz_attempts').get().c
      };
      return sendJson(res, 200, {
        status: 'ok',
        engine: 'node:sqlite',
        dbFile: path.basename(resolvedDbPath),
        uptimeSec: Math.round((Date.now() - startedAt) / 1000),
        counts
      });
    }

    // ==================== IMAGE UPLOADS (EVIDENCE / SCREENSHOTS / QR) ====================
    if (method === 'POST' && pathname === '/api/uploads') {
      const body = await readJsonBody(req, 8 * 1024 * 1024);
      const dataUrl = String(body.dataUrl || '');
      const match = dataUrl.match(/^data:(image\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/i);
      if (!match) {
        return sendJson(res, 400, { error: 'Invalid image upload. Please select a PNG, JPG, WebP, or GIF image.' });
      }
      const buf = Buffer.from(match[2].replace(/\s+/g, ''), 'base64');
      if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
        return sendJson(res, 400, { error: 'Image must be smaller than 5 MB.' });
      }
      const detected = detectImageType(buf);
      if (!detected) {
        return sendJson(res, 400, { error: 'Unsupported or invalid image file. Only genuine PNG, JPG, WebP, or GIF files are accepted.' });
      }

      const storedName = `${crypto.randomUUID()}${detected.ext}`;
      const originalName = sanitizeFilename(body.filename || `upload${detected.ext}`);
      const purpose = ['scan', 'internship', 'scholarship', 'notice', 'qr', 'report'].includes(body.purpose) ? body.purpose : 'scan';

      fs.writeFileSync(path.join(resolvedUploadsDir, storedName), buf);
      const info = db.prepare(`
        INSERT INTO uploads (stored_name, original_name, mime_type, size_bytes, purpose, user_id, client_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(storedName, originalName, detected.mime, buf.length, purpose, user ? user.id : null, clientId);

      const id = Number(info.lastInsertRowid);
      return sendJson(res, 201, {
        id,
        url: `/api/uploads/${id}`,
        originalName,
        mimeType: detected.mime,
        sizeBytes: buf.length,
        purpose
      });
    }

    const uploadMatch = pathname.match(/^\/api\/uploads\/(\d+)$/);
    if (uploadMatch) {
      const uploadId = Number(uploadMatch[1]);
      const row = db.prepare('SELECT * FROM uploads WHERE id = ?').get(uploadId);
      if (!row) return sendJson(res, 404, { error: 'Image not found.' });

      if (method === 'GET') {
        const filePath = path.join(resolvedUploadsDir, path.basename(row.stored_name));
        if (!fs.existsSync(filePath)) return sendJson(res, 404, { error: 'Image file missing on disk.' });
        const bytes = fs.readFileSync(filePath);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': row.mime_type,
          'Content-Length': bytes.length,
          'Content-Disposition': `inline; filename="${row.original_name.replace(/"/g, '')}"`,
          'Cache-Control': 'private, max-age=86400'
        });
        return res.end(bytes);
      }

      if (method === 'DELETE') {
        const canDel = (user && user.role === 'admin') || (user && row.user_id === user.id) || row.client_id === clientId;
        if (!canDel) return sendJson(res, 403, { error: 'Forbidden.' });
        const filePath = path.join(resolvedUploadsDir, path.basename(row.stored_name));
        try { if (fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch { /* ignore */ }
        db.prepare('DELETE FROM uploads WHERE id = ?').run(uploadId);
        return sendJson(res, 200, { deleted: true, id: uploadId });
      }
    }

    // ==================== AUTH ====================
    if (method === 'POST' && pathname === '/api/auth/register') {
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim().slice(0, 80);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');

      if (name.length < 2) return sendJson(res, 400, { error: 'Name must be at least 2 characters.' });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { error: 'Please enter a valid email address.' });
      if (password.length < 8) return sendJson(res, 400, { error: 'Password must be at least 8 characters.' });

      const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
      if (existing) return sendJson(res, 409, { error: 'An account with this email already exists.' });

      const info = db.prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)')
        .run(name, email, hashPassword(password), 'user');
      const userId = Number(info.lastInsertRowid);
      issueSession(req, res, userId);

      return sendJson(res, 201, {
        user: { id: userId, name, email, role: 'user' }
      });
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !password) return sendJson(res, 400, { error: 'Email and password are required.' });

      const row = db.prepare('SELECT id, name, email, password_hash, role FROM users WHERE email = ?').get(email);
      if (!row || !verifyPassword(password, row.password_hash)) {
        return sendJson(res, 401, { error: 'Invalid email or password.' });
      }
      issueSession(req, res, row.id);
      return sendJson(res, 200, {
        user: { id: row.id, name: row.name, email: row.email, role: row.role }
      });
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      if (user) {
        db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(user.tokenHash);
      }
      appendSetCookie(res, makeCookie(SESSION_COOKIE, '', { maxAge: 0, secure: isHttpsRequest(req) }));
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'GET' && pathname === '/api/auth/me') {
      if (!user) return sendJson(res, 200, { user: null });
      const stats = {
        scans: db.prepare('SELECT COUNT(*) AS c FROM scans WHERE user_id = ?').get(user.id).c,
        reports: db.prepare('SELECT COUNT(*) AS c FROM scam_reports WHERE user_id = ?').get(user.id).c,
        quizAttempts: db.prepare('SELECT COUNT(*) AS c FROM quiz_attempts WHERE user_id = ?').get(user.id).c
      };
      return sendJson(res, 200, {
        user: { id: user.id, name: user.name, email: user.email, role: user.role, created_at: user.created_at },
        stats
      });
    }

    // ==================== ANALYZE ====================
    if (method === 'POST' && pathname === '/api/analyze') {
      const body = await readJsonBody(req);
      const text = String(body.text || '').trim();
      if (!text) return sendJson(res, 400, { error: 'Please provide text or a URL to analyze.' });
      if (text.length > 20_000) return sendJson(res, 400, { error: 'Input is too long (max 20,000 characters).' });

      const mode = ALLOWED_MODES.has(body.mode) ? body.mode : 'general';
      const meta = (body.meta && typeof body.meta === 'object') ? body.meta : {};
      const imageId = verifyUploadId(body.imageId, user, clientId);
      const { rules, indicators } = getActiveRulesAndIndicators();
      const result = analyzeText(text, { rules, indicators, mode, meta });
      const scanId = persistScan(result, {
        userId: user ? user.id : null,
        clientId,
        source: mode !== 'general' ? mode : (body.source === 'api' ? 'api' : 'web'),
        imageId
      });

      return sendJson(res, 200, {
        id: scanId,
        saved: true,
        imageId,
        imageUrl: imageId ? `/api/uploads/${imageId}` : null,
        ...result
      });
    }

    // ==================== QR CODE SAFETY CHECKER ====================
    if (method === 'POST' && pathname === '/api/qr/analyze') {
      const body = await readJsonBody(req);
      const payload = String(body.payload || '').trim();
      const claimedPurpose = String(body.claimedPurpose || '').trim().slice(0, 300);
      if (!payload) return sendJson(res, 400, { error: 'Please paste or decode a QR code payload.' });
      if (payload.length > 4000) return sendJson(res, 400, { error: 'QR payload is too long.' });

      const imageId = verifyUploadId(body.imageId, user, clientId);
      const { rules, indicators } = getActiveRulesAndIndicators();
      const result = analyzeQrPayload(payload, { rules, indicators, claimedPurpose });
      const scanId = persistScan(result, {
        userId: user ? user.id : null,
        clientId,
        source: 'qr_checker',
        imageId
      });

      return sendJson(res, 200, {
        id: scanId,
        saved: true,
        imageId,
        imageUrl: imageId ? `/api/uploads/${imageId}` : null,
        ...result
      });
    }

    // ==================== SCANS CRUD & EXPORT ====================
    if (method === 'GET' && pathname === '/api/scans/export') {
      const format = (parsedUrl.searchParams.get('format') || 'csv').toLowerCase();
      const scope = buildScanScope(user, clientId);
      const rows = db.prepare(`
        SELECT id, content_text, score, level, verdict, phishing_score, url_score, arrest_score, malware_score, source, created_at
        FROM scans
        WHERE ${scope.where}
        ORDER BY created_at DESC
        LIMIT 500
      `).all(...scope.params);

      if (format === 'json') {
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="shieldcheck-scans.json"',
          'Cache-Control': 'no-store'
        });
        return res.end(JSON.stringify(rows, null, 2));
      }

      const header = ['ID', 'Timestamp', 'Risk Score', 'Level', 'Verdict', 'Phishing', 'URL Risk', 'Digital Arrest', 'Malicious App', 'Source', 'Text Snippet'];
      const lines = [header.map(csvCell).join(',')];
      for (const r of rows) {
        lines.push([
          r.id, r.created_at, r.score, r.level, r.verdict,
          r.phishing_score, r.url_score, r.arrest_score, r.malware_score,
          r.source, r.content_text.replace(/\s+/g, ' ').slice(0, 300)
        ].map(csvCell).join(','));
      }
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="shieldcheck-scans.csv"',
        'Cache-Control': 'no-store'
      });
      return res.end(lines.join('\n'));
    }

    if (method === 'GET' && pathname === '/api/scans') {
      const limit = Math.min(100, Math.max(1, Number(parsedUrl.searchParams.get('limit')) || 20));
      const offset = Math.max(0, Number(parsedUrl.searchParams.get('offset')) || 0);
      const level = (parsedUrl.searchParams.get('level') || '').toLowerCase();
      const q = (parsedUrl.searchParams.get('q') || '').trim();

      const scope = buildScanScope(user, clientId);
      const clauses = [scope.where];
      const params = [...scope.params];

      if (ALLOWED_SEVERITIES.has(level)) {
        clauses.push('level = ?');
        params.push(level);
      }
      if (q) {
        clauses.push('(content_text LIKE ? OR verdict LIKE ?)');
        params.push(`%${q}%`, `%${q}%`);
      }

      const whereSql = clauses.join(' AND ');
      const total = db.prepare(`SELECT COUNT(*) AS c FROM scans WHERE ${whereSql}`).get(...params).c;
      const rows = db.prepare(`
        SELECT id, content_text, score, level, verdict, phishing_score, url_score, arrest_score, malware_score, source, image_id, created_at
        FROM scans
        WHERE ${whereSql}
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
      `).all(...params, limit, offset).map(r => ({ ...r, image_url: r.image_id ? `/api/uploads/${r.image_id}` : null }));

      return sendJson(res, 200, { total, limit, offset, items: rows });
    }

    const scanMatch = pathname.match(/^\/api\/scans\/(\d+)$/);
    if (scanMatch) {
      const scanId = Number(scanMatch[1]);
      const row = db.prepare('SELECT * FROM scans WHERE id = ?').get(scanId);
      if (!row) return sendJson(res, 404, { error: 'Scan not found.' });

      const canAccess = (user && user.role === 'admin') ||
        (user && row.user_id === user.id) ||
        row.client_id === clientId ||
        (method === 'GET' && row.source === 'seed');

      if (!canAccess) return sendJson(res, 403, { error: 'You do not have access to this scan.' });

      if (method === 'GET') {
        return sendJson(res, 200, hydrateScanRow(row));
      }
      if (method === 'DELETE') {
        db.prepare('DELETE FROM scans WHERE id = ?').run(scanId);
        return sendJson(res, 200, { deleted: true, id: scanId });
      }
    }

    if (method === 'DELETE' && pathname === '/api/scans') {
      if (user && user.role === 'admin') {
        const info = db.prepare('DELETE FROM scans').run();
        return sendJson(res, 200, { deleted: Number(info.changes) });
      }
      if (user) {
        const info = db.prepare('DELETE FROM scans WHERE user_id = ? OR client_id = ?').run(user.id, clientId);
        return sendJson(res, 200, { deleted: Number(info.changes) });
      }
      const info = db.prepare("DELETE FROM scans WHERE client_id = ? AND source != 'seed'").run(clientId);
      return sendJson(res, 200, { deleted: Number(info.changes) });
    }

    // ==================== STATS / DASHBOARD ====================
    if (method === 'GET' && pathname === '/api/stats') {
      const totals = db.prepare(`
        SELECT
          COUNT(*) AS totalScans,
          COALESCE(ROUND(AVG(score), 1), 0) AS avgScore,
          COALESCE(SUM(CASE WHEN level IN ('high', 'critical') THEN 1 ELSE 0 END), 0) AS highRiskScans,
          COALESCE(SUM(CASE WHEN level = 'critical' THEN 1 ELSE 0 END), 0) AS criticalScans,
          COALESCE(SUM(CASE WHEN level = 'high' THEN 1 ELSE 0 END), 0) AS highScans,
          COALESCE(SUM(CASE WHEN level = 'medium' THEN 1 ELSE 0 END), 0) AS mediumScans,
          COALESCE(SUM(CASE WHEN level = 'low' THEN 1 ELSE 0 END), 0) AS lowScans
        FROM scans
      `).get();

      const categoryTotals = db.prepare(`
        SELECT category, COUNT(*) AS hits
        FROM scan_findings
        GROUP BY category
        ORDER BY hits DESC
      `).all();

      const topRules = db.prepare(`
        SELECT title, category, COUNT(*) AS count, ROUND(AVG(weight), 0) AS avgWeight
        FROM scan_findings
        GROUP BY title, category
        ORDER BY count DESC
        LIMIT 8
      `).all();

      const dailyRows = db.prepare(`
        SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count, ROUND(AVG(score), 0) AS avgScore
        FROM scans
        WHERE created_at >= datetime('now', '-6 days')
        GROUP BY day
        ORDER BY day ASC
      `).all();
      const dailyMap = new Map(dailyRows.map(r => [r.day, r]));
      const dailyActivity = [];
      for (let i = 6; i >= 0; i--) {
        const d = new Date(Date.now() - i * 86400_000).toISOString().slice(0, 10);
        const found = dailyMap.get(d);
        dailyActivity.push({ day: d, count: found ? found.count : 0, avgScore: found ? found.avgScore : 0 });
      }

      const reportsCount = db.prepare(`
        SELECT
          COUNT(*) AS total,
          COALESCE(SUM(CASE WHEN status = 'verified' THEN 1 ELSE 0 END), 0) AS verified,
          COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending
        FROM scam_reports
      `).get();

      const indicatorsCount = db.prepare('SELECT COUNT(*) AS c FROM known_indicators').get().c;
      const activeRulesCount = db.prepare('SELECT COUNT(*) AS c FROM threat_rules WHERE is_active = 1').get().c;
      const totalRulesCount = db.prepare('SELECT COUNT(*) AS c FROM threat_rules').get().c;
      const quizStats = db.prepare('SELECT COUNT(*) AS attempts, COALESCE(ROUND(AVG(percentage), 0), 0) AS avgPct FROM quiz_attempts').get();

      return sendJson(res, 200, {
        ...totals,
        categoryTotals,
        topRules,
        dailyActivity,
        reports: reportsCount,
        indicatorsCount,
        activeRulesCount,
        totalRulesCount,
        quizStats
      });
    }

    // ==================== COMMUNITY SCAM REPORTS ====================
    if (method === 'GET' && pathname === '/api/reports') {
      const status = (parsedUrl.searchParams.get('status') || '').toLowerCase();
      const category = (parsedUrl.searchParams.get('category') || '').toLowerCase();
      const clauses = [];
      const params = [];

      if (user && user.role === 'admin') {
        if (ALLOWED_REPORT_STATUS.has(status)) {
          clauses.push('r.status = ?');
          params.push(status);
        }
      } else if (user) {
        if (status === 'verified') {
          clauses.push("r.status = 'verified'");
        } else {
          clauses.push("(r.status = 'verified' OR r.user_id = ? OR r.client_id = ?)");
          params.push(user.id, clientId);
        }
      } else {
        clauses.push("(r.status = 'verified' OR r.client_id = ?)");
        params.push(clientId);
      }

      if (ALLOWED_REPORT_CATS.has(category)) {
        clauses.push('r.category = ?');
        params.push(category);
      }

      const whereSql = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
      const rows = db.prepare(`
        SELECT r.id, r.user_id, r.scan_id, r.category, r.channel, r.suspected_sender,
               r.suspected_url, r.description, r.risk_score, r.status, r.reviewer_notes,
               r.image_id, r.created_at, r.updated_at, u.name AS reporter_name
        FROM scam_reports r
        LEFT JOIN users u ON u.id = r.user_id
        ${whereSql}
        ORDER BY r.created_at DESC
        LIMIT 100
      `).all(...params).map(r => ({ ...r, image_url: r.image_id ? `/api/uploads/${r.image_id}` : null }));

      return sendJson(res, 200, { items: rows });
    }

    if (method === 'POST' && pathname === '/api/reports') {
      const body = await readJsonBody(req);
      const category = ALLOWED_REPORT_CATS.has(body.category) ? body.category : 'other';
      const channel = String(body.channel || 'SMS / WhatsApp').trim().slice(0, 80);
      const suspectedSender = String(body.suspectedSender || '').trim().slice(0, 120);
      const suspectedUrl = String(body.suspectedUrl || '').trim().slice(0, 500);
      const description = String(body.description || '').trim().slice(0, 3000);
      const scanId = Number.isInteger(Number(body.scanId)) && Number(body.scanId) > 0 ? Number(body.scanId) : null;
      const imageId = verifyUploadId(body.imageId, user, clientId);

      if (description.length < 10) {
        return sendJson(res, 400, { error: 'Please include a short description (at least 10 characters).' });
      }

      // Compute risk score automatically from report content
      const { rules, indicators } = getActiveRulesAndIndicators();
      const combined = [description, suspectedUrl].filter(Boolean).join('\n');
      const analysis = analyzeText(combined, { rules, indicators });
      const riskScore = analysis ? analysis.score : 0;

      const info = db.prepare(`
        INSERT INTO scam_reports (user_id, client_id, scan_id, category, channel, suspected_sender, suspected_url, description, risk_score, status, image_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
      `).run(user ? user.id : null, clientId, scanId, category, channel, suspectedSender, suspectedUrl, description, riskScore, imageId);

      const created = db.prepare('SELECT * FROM scam_reports WHERE id = ?').get(Number(info.lastInsertRowid));
      return sendJson(res, 201, { item: { ...created, image_url: created.image_id ? `/api/uploads/${created.image_id}` : null } });
    }

    const repMatch = pathname.match(/^\/api\/reports\/(\d+)$/);
    if (repMatch) {
      const reportId = Number(repMatch[1]);
      const existing = db.prepare('SELECT * FROM scam_reports WHERE id = ?').get(reportId);
      if (!existing) return sendJson(res, 404, { error: 'Report not found.' });

      if (method === 'PATCH') {
        if (!user || user.role !== 'admin') {
          return sendJson(res, 403, { error: 'Admin privileges required.' });
        }
        const body = await readJsonBody(req);
        const status = ALLOWED_REPORT_STATUS.has(body.status) ? body.status : existing.status;
        const notes = body.reviewerNotes !== undefined ? String(body.reviewerNotes).trim().slice(0, 500) : existing.reviewer_notes;

        db.prepare(`
          UPDATE scam_reports
          SET status = ?, reviewer_notes = ?, reviewed_by = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
          WHERE id = ?
        `).run(status, notes, user.id, reportId);

        let promotedDomain = null;
        if (status === 'verified' && body.promoteToIntel !== false) {
          const urlCandidate = existing.suspected_url || (extractUrls(existing.description)[0]?.raw || '');
          const domain = extractDomainFromUrl(urlCandidate);
          if (domain) {
            const cat = ALLOWED_CATEGORIES.has(existing.category) ? existing.category : 'url';
            db.prepare(`
              INSERT OR IGNORE INTO known_indicators (indicator_type, value, reputation, category, notes, source, created_by)
              VALUES ('domain', ?, 'malicious', ?, ?, ?, ?)
            `).run(domain, cat, `Auto-promoted from verified report #${reportId}`, `report:${reportId}`, user.id);
            promotedDomain = domain;
          }
        }

        const updated = db.prepare('SELECT * FROM scam_reports WHERE id = ?').get(reportId);
        return sendJson(res, 200, { item: updated, promotedDomain });
      }

      if (method === 'DELETE') {
        const canDel = (user && user.role === 'admin') || (user && existing.user_id === user.id) || existing.client_id === clientId;
        if (!canDel) return sendJson(res, 403, { error: 'Forbidden.' });
        db.prepare('DELETE FROM scam_reports WHERE id = ?').run(reportId);
        return sendJson(res, 200, { deleted: true, id: reportId });
      }
    }

    // ==================== THREAT INTELLIGENCE INDICATORS ====================
    if (method === 'GET' && pathname === '/api/indicators') {
      const type = (parsedUrl.searchParams.get('type') || '').toLowerCase();
      const rep = (parsedUrl.searchParams.get('reputation') || '').toLowerCase();
      const q = (parsedUrl.searchParams.get('q') || '').trim();
      const clauses = [];
      const params = [];

      if (ALLOWED_IND_TYPES.has(type)) { clauses.push('indicator_type = ?'); params.push(type); }
      if (ALLOWED_IND_REP.has(rep)) { clauses.push('reputation = ?'); params.push(rep); }
      if (q) { clauses.push('(value LIKE ? OR notes LIKE ?)'); params.push(`%${q}%`, `%${q}%`); }

      const whereSql = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
      const rows = db.prepare(`SELECT * FROM known_indicators ${whereSql} ORDER BY created_at DESC LIMIT 200`).all(...params);
      return sendJson(res, 200, { items: rows });
    }

    if (method === 'POST' && pathname === '/api/indicators') {
      if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin privileges required.' });
      const body = await readJsonBody(req);
      const type = ALLOWED_IND_TYPES.has(body.indicatorType) ? body.indicatorType : 'domain';
      const value = String(body.value || '').trim().toLowerCase().slice(0, 255);
      const reputation = ALLOWED_IND_REP.has(body.reputation) ? body.reputation : 'malicious';
      const category = ALLOWED_CATEGORIES.has(body.category) ? body.category : 'url';
      const notes = String(body.notes || '').trim().slice(0, 400);

      if (value.length < 3) return sendJson(res, 400, { error: 'Indicator value must be at least 3 characters.' });

      try {
        const info = db.prepare(`
          INSERT INTO known_indicators (indicator_type, value, reputation, category, notes, source, created_by)
          VALUES (?, ?, ?, ?, ?, 'admin', ?)
        `).run(type, value, reputation, category, notes, user.id);
        const created = db.prepare('SELECT * FROM known_indicators WHERE id = ?').get(Number(info.lastInsertRowid));
        return sendJson(res, 201, { item: created });
      } catch (err) {
        if (String(err.message).includes('UNIQUE')) {
          return sendJson(res, 409, { error: 'This indicator already exists in the database.' });
        }
        throw err;
      }
    }

    const indMatch = pathname.match(/^\/api\/indicators\/(\d+)$/);
    if (indMatch && method === 'DELETE') {
      if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin privileges required.' });
      const id = Number(indMatch[1]);
      const info = db.prepare('DELETE FROM known_indicators WHERE id = ?').run(id);
      if (!info.changes) return sendJson(res, 404, { error: 'Indicator not found.' });
      return sendJson(res, 200, { deleted: true, id });
    }

    // ==================== DYNAMIC DETECTION RULES ====================
    if (method === 'GET' && pathname === '/api/rules') {
      const rows = db.prepare('SELECT * FROM threat_rules ORDER BY category ASC, weight DESC').all();
      return sendJson(res, 200, { items: rows });
    }

    if (method === 'POST' && pathname === '/api/rules') {
      if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin privileges required.' });
      const body = await readJsonBody(req);
      const category = ALLOWED_CATEGORIES.has(body.category) ? body.category : 'phishing';
      const severity = ALLOWED_SEVERITIES.has(body.severity) ? body.severity : 'medium';
      const weight = Math.max(1, Math.min(60, Math.round(Number(body.weight) || 15)));
      const title = String(body.title || '').trim().slice(0, 120);
      const explanation = String(body.explanation || '').trim().slice(0, 400);
      const pattern = String(body.pattern || '').trim();

      if (title.length < 3) return sendJson(res, 400, { error: 'Rule title is required.' });
      if (explanation.length < 5) return sendJson(res, 400, { error: 'Rule explanation is required.' });
      const regexErr = validateSafeRegex(pattern);
      if (regexErr) return sendJson(res, 400, { error: regexErr });

      const ruleKey = 'custom-' + crypto.randomBytes(4).toString('hex');
      const info = db.prepare(`
        INSERT INTO threat_rules (rule_key, category, severity, weight, title, explanation, pattern, is_active, is_system, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
      `).run(ruleKey, category, severity, weight, title, explanation, pattern, user.id);

      const created = db.prepare('SELECT * FROM threat_rules WHERE id = ?').get(Number(info.lastInsertRowid));
      return sendJson(res, 201, { item: created });
    }

    const ruleMatch = pathname.match(/^\/api\/rules\/(\d+)$/);
    if (ruleMatch) {
      if (!user || user.role !== 'admin') return sendJson(res, 403, { error: 'Admin privileges required.' });
      const id = Number(ruleMatch[1]);
      const existing = db.prepare('SELECT * FROM threat_rules WHERE id = ?').get(id);
      if (!existing) return sendJson(res, 404, { error: 'Rule not found.' });

      if (method === 'PATCH') {
        const body = await readJsonBody(req);
        const isActive = body.isActive !== undefined ? (body.isActive ? 1 : 0) : existing.is_active;
        const weight = body.weight !== undefined ? Math.max(1, Math.min(60, Math.round(Number(body.weight)))) : existing.weight;
        const title = body.title !== undefined ? String(body.title).trim().slice(0, 120) : existing.title;
        const explanation = body.explanation !== undefined ? String(body.explanation).trim().slice(0, 400) : existing.explanation;
        let pattern = existing.pattern;
        if (body.pattern !== undefined) {
          const err = validateSafeRegex(String(body.pattern));
          if (err) return sendJson(res, 400, { error: err });
          pattern = String(body.pattern).trim();
        }

        db.prepare(`
          UPDATE threat_rules
          SET is_active = ?, weight = ?, title = ?, explanation = ?, pattern = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
          WHERE id = ?
        `).run(isActive, weight, title, explanation, pattern, id);
        return sendJson(res, 200, { item: db.prepare('SELECT * FROM threat_rules WHERE id = ?').get(id) });
      }

      if (method === 'DELETE') {
        if (existing.is_system) {
          return sendJson(res, 400, { error: 'System rules cannot be deleted — disable them instead.' });
        }
        db.prepare('DELETE FROM threat_rules WHERE id = ?').run(id);
        return sendJson(res, 200, { deleted: true, id });
      }
    }

    // ==================== QUIZ ====================
    if (method === 'GET' && pathname === '/api/quiz/questions') {
      const rows = db.prepare('SELECT id, channel, sample_text, options_json, sort_order FROM quiz_questions ORDER BY sort_order ASC, id ASC').all();
      const items = rows.map(r => ({
        id: r.id,
        channel: r.channel,
        sample: r.sample_text,
        options: JSON.parse(r.options_json)
      }));
      return sendJson(res, 200, { items });
    }

    if (method === 'POST' && pathname === '/api/quiz/attempts') {
      const body = await readJsonBody(req);
      const submitted = Array.isArray(body.answers) ? body.answers : [];
      const questions = db.prepare('SELECT id, correct_index, explanation FROM quiz_questions ORDER BY sort_order ASC, id ASC').all();
      const qMap = new Map(questions.map(q => [q.id, q]));

      let score = 0;
      const results = [];
      for (const q of questions) {
        const ans = submitted.find(a => Number(a.questionId) === q.id);
        const chosen = ans !== undefined ? Number(ans.selectedIndex) : -1;
        const isCorrect = chosen === q.correct_index;
        if (isCorrect) score += 1;
        results.push({
          questionId: q.id,
          selectedIndex: chosen,
          correctIndex: q.correct_index,
          isCorrect,
          explanation: q.explanation
        });
      }

      const total = questions.length;
      const percentage = total > 0 ? Math.round((score / total) * 100) : 0;
      const info = db.prepare(`
        INSERT INTO quiz_attempts (user_id, client_id, score, total_questions, percentage, answers_json)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(user ? user.id : null, clientId, score, total, percentage, JSON.stringify(results));

      return sendJson(res, 201, {
        id: Number(info.lastInsertRowid),
        score,
        totalQuestions: total,
        percentage,
        results
      });
    }

    if (method === 'GET' && pathname === '/api/quiz/attempts') {
      const rows = user && user.role === 'admin'
        ? db.prepare('SELECT id, score, total_questions, percentage, created_at FROM quiz_attempts ORDER BY created_at DESC LIMIT 20').all()
        : db.prepare('SELECT id, score, total_questions, percentage, created_at FROM quiz_attempts WHERE user_id = ? OR client_id = ? ORDER BY created_at DESC LIMIT 20')
            .all(user ? user.id : -1, clientId);
      return sendJson(res, 200, { items: rows });
    }

    // ==================== COLLEGE CYBERSECURITY CHALLENGE ====================
    if (method === 'GET' && pathname === '/api/challenge/scenarios') {
      const rows = db.prepare(`
        SELECT id, title, category, difficulty, xp_points, channel, scenario_text, hint, options_json, sort_order
        FROM challenge_scenarios
        ORDER BY sort_order ASC, id ASC
      `).all();
      const items = rows.map(r => ({
        id: r.id,
        title: r.title,
        category: r.category,
        difficulty: r.difficulty,
        xp: r.xp_points,
        channel: r.channel,
        text: r.scenario_text,
        hint: r.hint,
        options: JSON.parse(r.options_json)
      }));
      return sendJson(res, 200, { items });
    }

    if (method === 'POST' && pathname === '/api/challenge/submit') {
      const body = await readJsonBody(req);
      const playerName = String(body.playerName || (user ? user.name : 'Campus Student')).trim().slice(0, 40) || 'Campus Student';
      const department = String(body.department || 'General').trim().slice(0, 30) || 'General';
      const elapsedSec = Math.max(1, Math.min(3600, Math.round(Number(body.elapsedSec) || 60)));
      const submitted = Array.isArray(body.answers) ? body.answers : [];

      const scenarios = db.prepare('SELECT * FROM challenge_scenarios ORDER BY sort_order ASC, id ASC').all();
      let score = 0;
      let totalXp = 0;
      let streak = 0;
      let bestStreak = 0;
      const results = [];

      for (const s of scenarios) {
        const ans = submitted.find(a => Number(a.scenarioId) === s.id);
        const chosen = ans !== undefined ? Number(ans.selectedIndex) : -1;
        const usedHint = Boolean(ans && ans.usedHint);
        const isCorrect = chosen === s.correct_index;

        let earnedXp = 0;
        if (isCorrect) {
          score += 1;
          streak += 1;
          bestStreak = Math.max(bestStreak, streak);
          earnedXp = s.xp_points + (streak >= 3 ? 25 : 0) - (usedHint ? 20 : 0);
          earnedXp = Math.max(40, earnedXp);
          totalXp += earnedXp;
        } else {
          streak = 0;
        }

        results.push({
          scenarioId: s.id,
          title: s.title,
          category: s.category,
          isCorrect,
          correctIndex: s.correct_index,
          earnedXp,
          explanation: s.explanation
        });
      }

      const total = scenarios.length;
      const percentage = total > 0 ? Math.round((score / total) * 100) : 0;
      // Speed bonus for strong accuracy
      if (percentage >= 70 && elapsedSec <= 90) totalXp += 100;
      else if (percentage >= 70 && elapsedSec <= 150) totalXp += 50;

      const badge = percentage >= 90 ? 'Threat Hunter'
        : percentage >= 75 ? 'SOC Analyst'
          : percentage >= 50 ? 'Campus Defender'
            : 'Cyber Rookie';

      const info = db.prepare(`
        INSERT INTO challenge_attempts (user_id, client_id, player_name, department, score, total_missions, percentage, total_xp, best_streak, elapsed_sec, badge)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(user ? user.id : null, clientId, playerName, department, score, total, percentage, totalXp, bestStreak, elapsedSec, badge);

      const attemptId = Number(info.lastInsertRowid);
      const rankRow = db.prepare(`
        SELECT COUNT(*) + 1 AS rank
        FROM challenge_attempts
        WHERE total_xp > ? OR (total_xp = ? AND elapsed_sec < ?)
      `).get(totalXp, totalXp, elapsedSec);

      return sendJson(res, 201, {
        id: attemptId,
        playerName,
        department,
        score,
        totalMissions: total,
        percentage,
        totalXp,
        bestStreak,
        elapsedSec,
        badge,
        rank: rankRow.rank,
        results
      });
    }

    if (method === 'GET' && pathname === '/api/challenge/leaderboard') {
      const limit = Math.min(50, Math.max(1, Number(parsedUrl.searchParams.get('limit')) || 15));
      const dept = (parsedUrl.searchParams.get('department') || '').trim();
      const rows = dept
        ? db.prepare(`
            SELECT id, player_name, department, score, total_missions, percentage, total_xp, best_streak, elapsed_sec, badge, created_at
            FROM challenge_attempts
            WHERE department = ?
            ORDER BY total_xp DESC, elapsed_sec ASC
            LIMIT ?
          `).all(dept, limit)
        : db.prepare(`
            SELECT id, player_name, department, score, total_missions, percentage, total_xp, best_streak, elapsed_sec, badge, created_at
            FROM challenge_attempts
            ORDER BY total_xp DESC, elapsed_sec ASC
            LIMIT ?
          `).all(limit);
      return sendJson(res, 200, { items: rows });
    }

    return sendJson(res, 404, { error: 'API endpoint not found.' });
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch(err => {
      const status = err && Number.isInteger(err.status) ? err.status : 500;
      if (status >= 500) console.error('[ShieldCheck Server Error]', err);
      sendJson(res, status, { error: status >= 500 ? 'Internal server error.' : err.message });
    });
  });

  return { server, db, dbPath: resolvedDbPath, adminEmail };
}

if (require.main === module) {
  const os = require('node:os');
  const port = Number(process.env.PORT) || 3000;
  // Bind to 0.0.0.0 so phones/devices on the same Wi-Fi network can open the app
  const host = process.env.HOST || '0.0.0.0';
  const { server, dbPath, adminEmail } = createServer();
  server.listen(port, host, () => {
    const lanUrls = [];
    const nets = os.networkInterfaces();
    for (const iface of Object.values(nets)) {
      for (const addr of iface || []) {
        if (addr.family === 'IPv4' && !addr.internal) {
          lanUrls.push(`http://${addr.address}:${port}`);
        }
      }
    }
    console.log('');
    console.log('  ShieldCheck Full-Stack Server running');
    console.log(`  Computer URL : http://127.0.0.1:${port}`);
    if (lanUrls.length > 0) {
      for (const u of lanUrls) {
        console.log(`  Phone Wi-Fi  : ${u}`);
      }
    } else {
      console.log('  Phone Wi-Fi  : Connect to Wi-Fi and check your IP with ipconfig');
    }
    const adminPassNote = process.env.ADMIN_PASSWORD
      ? '(configured via ADMIN_PASSWORD env var)'
      : 'Admin@12345 (default demo — set ADMIN_PASSWORD in production)';
    console.log(`  Database     : ${dbPath} (node:sqlite WAL mode)`);
    console.log(`  Admin Account: ${adminEmail} / ${adminPassNote}`);
    console.log('');
  });
}

module.exports = { createServer };
