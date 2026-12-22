/**
 * Shared Threat Analyzer Engine (Server-side authoritative version)
 * Evaluates text & URLs using:
 *   1. Structural URL heuristics (homoglyphs, punycode, '@', IP host, shorteners, TLDs, brand spoofing)
 *   2. Dynamic regex rules loaded from SQLite `threat_rules`
 *   3. Known blocklist/allowlist indicators loaded from SQLite `known_indicators`
 */
'use strict';

const CATEGORY_META = {
  phishing: { label: 'Phishing & Social Engineering', short: 'Phishing', cap: 55 },
  url: { label: 'Deceptive URLs', short: 'URL Risk', cap: 60 },
  arrest: { label: 'Digital Arrest Scams', short: 'Digital Arrest', cap: 75 },
  malware: { label: 'Malicious Applications', short: 'Malicious App', cap: 70 },
  internship: { label: 'Fake Internship & Placement', short: 'Internship', cap: 75 },
  scholarship: { label: 'Fake Scholarship', short: 'Scholarship', cap: 75 },
  notice: { label: 'Fake College Notice', short: 'College Notice', cap: 75 },
  qr: { label: 'QR Code & UPI Traps', short: 'QR Safety', cap: 75 }
};

const FREE_EMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'yahoo.in', 'outlook.com', 'hotmail.com', 'live.com',
  'rediffmail.com', 'icloud.com', 'protonmail.com', 'proton.me', 'mail.com', 'gmx.com'
]);

const CAMPUS_TRUSTED_TLDS = ['.gov.in', '.nic.in', '.ac.in', '.edu.in', '.edu', '.gov'];

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly', 'shorturl.at',
  'ow.ly', 'tiny.cc', 'goo.gl', 's.id', 'rebrand.ly', 'bl.ink', 'buff.ly',
  't.ly', 'v.gd', 'u.to', 'short.io', 'clck.ru', 'lnkd.in'
]);

const RISKY_TLDS = new Set([
  'xyz', 'top', 'click', 'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq',
  'icu', 'buzz', 'loan', 'rest', 'cfd', 'sbs', 'vip', 'support', 'cam',
  'work', 'date', 'download', 'stream', 'party', 'racing', 'review',
  'monster', 'cyou', 'quest', 'lol', 'live', 'online', 'site', 'club'
]);

const KNOWN_COMMON_TLDS = new Set([
  'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'co', 'in', 'uk', 'us',
  'ca', 'au', 'de', 'fr', 'jp', 'sg', 'ae', 'io', 'ai', 'app', 'dev', 'me',
  'info', 'biz', 'tv', 'bank', 'sbi', 'gov.in', 'nic.in', 'co.in', 'co.uk',
  'ac.in', 'org.in', 'edu.in', 'net.in', ...RISKY_TLDS
]);

const BRANDS = [
  { name: 'Google', keywords: ['google', 'gmail', 'youtube'], official: ['google.com', 'google.co.in', 'gmail.com', 'youtube.com', 'accounts.google.com', 'withgoogle.com'] },
  { name: 'Microsoft', keywords: ['microsoft', 'outlook', 'office365', 'onedrive'], official: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'] },
  { name: 'Apple', keywords: ['apple', 'icloud'], official: ['apple.com', 'icloud.com'] },
  { name: 'Amazon', keywords: ['amazon', 'primevideo'], official: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'primevideo.com', 'amzn.to'] },
  { name: 'PayPal', keywords: ['paypal'], official: ['paypal.com', 'paypal.me'] },
  { name: 'Netflix', keywords: ['netflix'], official: ['netflix.com'] },
  { name: 'WhatsApp', keywords: ['whatsapp'], official: ['whatsapp.com', 'wa.me'] },
  { name: 'Instagram', keywords: ['instagram'], official: ['instagram.com'] },
  { name: 'Facebook / Meta', keywords: ['facebook', 'meta'], official: ['facebook.com', 'fb.com', 'meta.com'] },
  { name: 'Telegram', keywords: ['telegram'], official: ['telegram.org', 't.me'] },
  { name: 'SBI', keywords: ['sbi', 'onlinesbi', 'yonosbi'], official: ['onlinesbi.sbi', 'sbi.co.in', 'sbicard.com', 'yonosbi.com'] },
  { name: 'HDFC Bank', keywords: ['hdfc', 'hdfcbank'], official: ['hdfcbank.com', 'hdfc.com'] },
  { name: 'ICICI Bank', keywords: ['icici', 'icicibank'], official: ['icicibank.com'] },
  { name: 'Axis Bank', keywords: ['axisbank'], official: ['axisbank.com'] },
  { name: 'Paytm', keywords: ['paytm'], official: ['paytm.com', 'paytmbank.com'] },
  { name: 'PhonePe', keywords: ['phonepe'], official: ['phonepe.com'] },
  { name: 'UIDAI / Aadhaar', keywords: ['uidai', 'aadhaar', 'aadhar'], official: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'] },
  { name: 'Income Tax India', keywords: ['incometax', 'epfo'], official: ['incometax.gov.in', 'incometaxindia.gov.in', 'epfindia.gov.in'] },
  { name: 'India Post', keywords: ['indiapost'], official: ['indiapost.gov.in'] },
  { name: 'FedEx', keywords: ['fedex'], official: ['fedex.com'] },
  { name: 'DHL', keywords: ['dhl'], official: ['dhl.com', 'dhl.co.in'] },
  { name: 'Chase', keywords: ['chase'], official: ['chase.com'] },
  { name: 'Bank of America', keywords: ['bankofamerica', 'bofa'], official: ['bankofamerica.com'] },
  { name: 'Binance / Crypto', keywords: ['binance', 'coinbase', 'metamask'], official: ['binance.com', 'coinbase.com', 'metamask.io'] }
];

function deLeet(str) {
  return str
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    const cur = [i + 1];
    for (let j = 0; j < b.length; j++) {
      const cost = a[i] === b[j] ? 0 : 1;
      cur[j + 1] = Math.min(cur[j] + 1, prev[j + 1] + 1, prev[j] + cost);
    }
    for (let k = 0; k < cur.length; k++) prev[k] = cur[k];
  }
  return prev[b.length];
}

function hasHomoglyphs(host) {
  return /[^\x00-\x7F]/.test(host);
}

function isOfficialDomain(host, brand) {
  return brand.official.some(d => host === d || host.endsWith('.' + d));
}

function getRegisteredParts(host) {
  const clean = host.toLowerCase().replace(/\.$/, '');
  const labels = clean.split('.').filter(Boolean);
  if (labels.length < 2) return { subdomain: '', root: clean, sld: clean, tld: '', labels };

  const lastTwo = labels.slice(-2).join('.');
  const multiSuffix = ['co.in', 'gov.in', 'nic.in', 'ac.in', 'org.in', 'net.in', 'co.uk', 'org.uk', 'gov.uk', 'com.au', 'co.jp', 'com.sg'];
  if (multiSuffix.includes(lastTwo) && labels.length >= 3) {
    return {
      subdomain: labels.slice(0, -3).join('.'),
      root: labels.slice(-3).join('.'),
      sld: labels[labels.length - 3],
      tld: lastTwo,
      labels
    };
  }
  return {
    subdomain: labels.slice(0, -2).join('.'),
    root: labels.slice(-2).join('.'),
    sld: labels[labels.length - 2],
    tld: labels[labels.length - 1],
    labels
  };
}

function refang(raw) {
  return String(raw || '')
    .replace(/^hxxps/i, 'https')
    .replace(/^hxxp/i, 'http')
    .replace(/\[\.\]/g, '.')
    .replace(/\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/');
}

function extractUrls(text) {
  const urls = [];
  const seenRanges = [];
  const overlaps = (s, e) => seenRanges.some(([rs, re]) => s < re && e > rs);

  const protoRe = /\b(?:https?|hxxps?|ftp)(?:\[:\]|:)\/\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])+/gi;
  let m;
  while ((m = protoRe.exec(text)) !== null) {
    const cleaned = m[0].replace(/[.,;!?]+$/, '');
    if (cleaned.length > 8) {
      urls.push({ raw: cleaned, start: m.index, end: m.index + cleaned.length });
      seenRanges.push([m.index, m.index + cleaned.length]);
    }
  }

  const bareRe = /\b(?:(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+[a-z]{2,15})(?::\d{2,5})?(?:\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])*)?/gi;
  while ((m = bareRe.exec(text)) !== null) {
    const start = m.index;
    const prevChar = start > 0 ? text[start - 1] : '';
    if (prevChar === '@' || prevChar === '/' || /[a-z0-9_-]/i.test(prevChar)) continue;

    const cleaned = m[0].replace(/[.,;!?]+$/, '');
    const end = start + cleaned.length;
    if (overlaps(start, end)) continue;

    const ref = refang(cleaned);
    const hostPart = ref.split('/')[0].split(':')[0].toLowerCase();
    const parts = hostPart.split('.');
    const tld = parts[parts.length - 1];
    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostPart);

    const fileExts = new Set(['apk', 'exe', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'gif', 'txt', 'csv', 'mp4', 'mp3', 'zip', 'rar', 'msi', 'bat', 'scr', 'vbs', 'jar']);
    if (!isIpv4 && fileExts.has(tld) && !cleaned.includes('/')) continue;
    if (!isIpv4 && !KNOWN_COMMON_TLDS.has(tld) && !cleaned.includes('/')) continue;
    if (isIpv4 && parts.some(n => Number(n) > 255)) continue;
    if (!isIpv4 && hostPart.length < 5) continue;

    urls.push({ raw: cleaned, start, end });
    seenRanges.push([start, end]);
  }

  return urls.sort((a, b) => a.start - b.start);
}

function inspectUrl(rawUrl, safeDomains = new Set()) {
  const normalized = refang(rawUrl);
  const hasScheme = /^(?:https?|ftp):\/\//i.test(normalized);
  const parseTarget = hasScheme ? normalized : 'http://' + normalized;
  const flags = [];
  let score = 0;

  let parsed;
  try {
    parsed = new URL(parseTarget);
  } catch {
    return {
      raw: rawUrl,
      normalized,
      hostname: '',
      root: normalized,
      score: 18,
      parts: { protocol: hasScheme ? normalized.split('://')[0] + '://' : 'none', subdomain: '', root: normalized, path: '' },
      riskyParts: ['root'],
      flags: [{ title: 'Malformed or obfuscated URL', severity: 'medium', weight: 18, detail: 'This link uses unusual formatting that fails standard URL parsing.' }]
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const { subdomain, root, sld, tld } = getRegisteredParts(hostname);
  const fullPath = (parsed.pathname || '') + (parsed.search || '') + (parsed.hash || '');
  const riskyParts = new Set();

  // Check allowlisted safe domain from DB
  if (safeDomains.has(hostname) || safeDomains.has(root)) {
    return {
      raw: rawUrl,
      normalized,
      hostname,
      root,
      score: 0,
      parts: {
        protocol: hasScheme ? normalized.split('://')[0].toLowerCase() + '://' : '(none)',
        subdomain: subdomain || '',
        root,
        path: fullPath && fullPath !== '/' ? fullPath : ''
      },
      riskyParts: [],
      flags: [],
      allowlisted: true
    };
  }

  const addFlag = (title, severity, weight, detail, part) => {
    flags.push({ title, severity, weight, detail });
    score += weight;
    if (part) riskyParts.add(part);
  };

  const wasHttp = /^http:\/\//i.test(normalized);
  if (wasHttp) {
    addFlag('Unencrypted HTTP link', 'medium', 10, 'Uses http:// instead of https://. Genuine banks and login portals always encrypt traffic with HTTPS.', 'protocol');
  }

  if (parsed.username || rawUrl.includes('@')) {
    addFlag('"@" symbol URL masking trick', 'critical', 34, 'Everything before "@" is ignored by browsers as a fake username — you actually get sent to the domain after "@".', 'subdomain');
  }

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || (/^\[?[0-9a-f:]+\]?$/i.test(hostname) && hostname.includes(':'))) {
    addFlag('Raw IP address instead of domain', 'high', 26, 'Legitimate companies rarely ask customers to log in via a raw numeric IP address.', 'root');
  }

  if (hostname.includes('xn--') || hasHomoglyphs(rawUrl)) {
    addFlag('Lookalike / Punycode homoglyph domain', 'critical', 32, 'Contains hidden internationalized characters (xn-- or non-ASCII letters) used to visually imitate a trusted website.', 'root');
  }

  if (SHORTENERS.has(hostname) || SHORTENERS.has(root)) {
    addFlag('Shortened URL hides true destination', 'medium', 16, 'Link shorteners mask where the click actually takes you. Avoid opening shortened links from unexpected messages.', 'root');
  }

  if (RISKY_TLDS.has(tld)) {
    addFlag(`High-risk domain extension (.${tld})`, 'medium', 14, `The .${tld} TLD is cheap and frequently abused for temporary phishing and malware campaigns.`, 'root');
  }

  let brandHit = false;
  const hostNoDots = hostname.replace(/\./g, ' ');
  const hostDeLeet = deLeet(hostname);
  const sldDeLeet = sld ? deLeet(sld.replace(/-/g, '')) : '';

  for (const brand of BRANDS) {
    if (isOfficialDomain(hostname, brand)) {
      brandHit = false;
      break;
    }
    const directMatch = brand.keywords.some(kw =>
      (kw.length >= 3 && new RegExp(`(?:^|[^a-z0-9])${kw}(?:[^a-z0-9]|$)`).test(hostNoDots)) ||
      (kw.length >= 5 && hostname.includes(kw))
    );
    const leetMatch = brand.keywords.some(kw => kw.length >= 4 && hostDeLeet.includes(kw) && !hostname.includes(kw));
    const typoMatch = sldDeLeet && brand.keywords.some(kw =>
      kw.length >= 5 && Math.abs(sldDeLeet.length - kw.length) <= 1 && levenshtein(sldDeLeet, kw) === 1
    );

    if (directMatch || leetMatch || typoMatch) {
      brandHit = true;
      const reason = leetMatch
        ? `Uses visual character substitution to impersonate ${brand.name} on an unofficial domain (${root}).`
        : typoMatch
          ? `Domain "${root}" is a 1-character typo lookalike of ${brand.name}.`
          : `Mentions ${brand.name} inside an unofficial domain (${root}). Trusted brand names in subdomains or hyphens do NOT mean the site is real.`;
      addFlag(`Possible ${brand.name} brand spoofing`, 'critical', leetMatch || typoMatch ? 34 : 28, reason, subdomain && subdomain.includes(brand.keywords[0]) ? 'subdomain' : 'root');
      break;
    }
  }

  const labelCount = hostname.split('.').filter(Boolean).length;
  if (labelCount >= 4 && !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    addFlag('Excessive subdomains', 'medium', 12, `Uses ${labelCount} domain levels. Attackers stack familiar names in front of their real domain (${root}).`, 'subdomain');
  }

  if (sld && !sld.startsWith('xn--') && (sld.split('-').length - 1) >= 2) {
    addFlag('Multiple hyphens in domain name', 'low', 8, 'Hyphen-stuffed domains (like secure-bank-verify-login) are commonly used for disposable phishing pages.', 'root');
  } else if (!brandHit && sld && /\d{4,}/.test(sld)) {
    addFlag('Random numbers inside domain name', 'low', 8, 'Long numeric sequences in a root domain often indicate auto-generated scam infrastructure.', 'root');
  }

  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    addFlag(`Non-standard port (:${parsed.port})`, 'medium', 14, 'Standard public websites serve on ports 80/443. Custom ports are often tied to temporary scam servers.', 'root');
  }

  if (/\.(?:apk|xapk|exe|msi|bat|scr|vbs|jar|ps1)(?:$|\?|#)/i.test(fullPath)) {
    addFlag('Direct app/executable download link', 'critical', 32, 'Link points directly to an installable APK or executable file that can compromise your device.', 'path');
  } else if (/\.(?:pdf|doc|docx|jpg|png|txt)\.(?:exe|apk|bat|scr|zip)/i.test(fullPath)) {
    addFlag('Deceptive double file extension', 'critical', 34, 'File pretends to be a harmless document/image while actually ending in an executable format.', 'path');
  }

  const pathMatch = fullPath.match(/(?:login|signin|sign-in|verify|verification|kyc|update-?account|password|reset-?pin|otp|refund|claim|unlock|suspend|secure|netbanking|reward)/gi);
  if (pathMatch && (score > 0 || wasHttp)) {
    const uniqueWords = [...new Set(pathMatch.map(w => w.toLowerCase()))].slice(0, 3).join(', ');
    addFlag('Sensitive action keyword in URL path', 'medium', 9, `Path requests high-sensitivity action (${uniqueWords}) combined with other suspicious URL signals.`, 'path');
  }

  if (rawUrl.length > 105) {
    addFlag('Unusually long URL', 'low', 6, 'Very long links are often used to push the suspicious domain out of view on mobile screens.', 'path');
  }

  return {
    raw: rawUrl,
    normalized,
    hostname,
    root,
    score: Math.min(60, score),
    parts: {
      protocol: hasScheme ? normalized.split('://')[0].toLowerCase() + '://' : '(none)',
      subdomain: subdomain || '',
      root,
      path: fullPath && fullPath !== '/' ? fullPath : ''
    },
    riskyParts: [...riskyParts],
    flags
  };
}

function buildActions(score, categoryScores, hasUrl, mode = 'general') {
  const actions = [];
  if (categoryScores.arrest > 0) {
    actions.push('<strong>Hang up / stop replying immediately.</strong> Police, CBI, ED, Customs, and courts never conduct arrests or interrogations over video calls.');
    actions.push('<strong>Never transfer money</strong> to any "safe", "RBI", or "verification" account. Tell a trusted family member right away.');
  }
  if (categoryScores.qr > 0 || mode === 'qr') {
    actions.push('<strong>Stop before entering your UPI PIN.</strong> You <em>never</em> scan a QR code or enter your PIN to receive a refund, scholarship, prize, or stipend.');
    actions.push('Check the <strong>real payee name &amp; UPI ID</strong> on your payment screen — avoid scanning random stickers pasted over canteen, noticeboard, or event QR codes.');
  }
  if (categoryScores.internship > 0 || mode === 'internship') {
    actions.push('<strong>Legitimate companies never charge fees</strong> for internship registration, interviews, training certificates, laptops, or offer letters.');
    actions.push('Verify the recruiter email domain, LinkedIn profile, and official careers portal — or confirm directly with your <strong>College Training &amp; Placement Cell (TPO)</strong>.');
  }
  if (categoryScores.scholarship > 0 || mode === 'scholarship') {
    actions.push('<strong>Official scholarships never ask for processing fees, OTPs, or UPI PINs.</strong> Apply only via official portals like <code>scholarships.gov.in</code> (NSP) or your university portal.');
    actions.push('Check that the website ends in <code>.gov.in</code>, <code>.nic.in</code>, <code>.ac.in</code>, or <code>.edu</code> before uploading Aadhaar or bank passbooks.');
  }
  if (categoryScores.notice > 0 || mode === 'notice') {
    actions.push('<strong>Cross-check every urgent notice</strong> on your official college ERP, student portal, department bulletin board, or directly with your class advisor / Exam Cell.');
    actions.push('Never pay exam fines, revaluation fees, or hall-ticket charges to a <strong>personal UPI ID</strong> sent on WhatsApp.');
  }
  if (categoryScores.malware > 0) {
    actions.push('<strong>Do not download or install any file.</strong> Never sideload APKs received on WhatsApp or install remote screen-sharing apps like AnyDesk.');
    actions.push('If already installed, turn on <strong>Airplane Mode</strong>, uninstall the app from Settings, and scan your phone using a trusted security tool.');
  }
  if (hasUrl && (categoryScores.url >= 12 || score >= 25)) {
    actions.push('<strong>Do not click the link.</strong> Open the official website or app yourself by typing the address manually.');
  }
  if (categoryScores.phishing >= 14) {
    actions.push('<strong>Never share OTPs, PINs, CVVs, or passwords.</strong> Call the official number on the back of your bank card to confirm.');
  }
  if (score >= 50) {
    actions.push('<strong>Report to Campus Cyber Cell / TPO</strong> and preserve screenshots. For financial fraud in India, dial <code>1930</code> or file at <code>cybercrime.gov.in</code>.');
  }
  if (actions.length === 0) {
    actions.push('No strong scam patterns were detected, though <strong>you should still verify</strong> unexpected requests for money, links, or personal info through a known official channel.');
    actions.push('Check the sender address carefully — subtle spoofing can slip past automated keyword checks.');
  }
  return actions.slice(0, 6);
}

/**
 * Run authoritative analysis with DB-loaded dynamic rules, known threat indicators,
 * optional campus mode ('general' | 'internship' | 'scholarship' | 'notice' | 'qr'),
 * and optional structured metadata (hrEmail, collegeDomain, senderId, feeAmount).
 */
function analyzeText(rawText, { rules = [], indicators = [], mode = 'general', meta = {} } = {}) {
  const text = String(rawText || '').trim();
  if (!text) return null;

  const findings = [];
  const highlights = [];
  const categoryRaw = { phishing: 0, url: 0, arrest: 0, malware: 0, internship: 0, scholarship: 0, notice: 0, qr: 0 };

  const safeDomains = new Set();
  const badIndicators = [];
  for (const ind of indicators) {
    const val = String(ind.value || '').trim().toLowerCase();
    if (!val) continue;
    if (ind.reputation === 'safe' && ind.indicator_type === 'domain') {
      safeDomains.add(val);
    } else if (ind.reputation === 'malicious' || ind.reputation === 'suspicious') {
      badIndicators.push(ind);
    }
  }

  // 1. Inspect URLs
  const extractedUrls = extractUrls(text);
  const inspectedUrls = extractedUrls.map(u => {
    const info = inspectUrl(u.raw, safeDomains);

    for (const ind of badIndicators) {
      const val = ind.value.toLowerCase();
      const matched =
        (ind.indicator_type === 'domain' && (info.hostname === val || info.root === val || info.hostname.endsWith('.' + val))) ||
        (ind.indicator_type === 'url' && info.normalized.toLowerCase().includes(refang(val)));
      if (matched) {
        const w = ind.reputation === 'malicious' ? 40 : 22;
        const sev = ind.reputation === 'malicious' ? 'critical' : 'high';
        info.flags.unshift({
          title: `Threat Intel Match: ${ind.reputation} ${ind.indicator_type}`,
          severity: sev,
          weight: w,
          detail: ind.notes || `This ${ind.indicator_type} is recorded in the ShieldCheck threat intelligence database (${ind.source}).`
        });
        info.score = Math.min(60, info.score + w);
        info.riskyParts = [...new Set([...info.riskyParts, 'root'])];
        break;
      }
    }

    if (info.flags.length > 0) {
      highlights.push({
        start: u.start,
        end: u.end,
        category: 'url',
        title: info.flags.map(f => f.title).join(' • '),
        weight: info.score
      });
    }
    info.flags.forEach(flag => {
      findings.push({
        category: 'url',
        severity: flag.severity,
        weight: flag.weight,
        title: flag.title,
        explanation: flag.detail,
        match: u.raw
      });
      categoryRaw.url += flag.weight;
    });
    return info;
  });

  // 2. Check structured metadata signals (mode-specific)
  const addMetaFinding = (category, severity, weight, title, explanation, match) => {
    findings.push({ category, severity, weight, title, explanation, match: match || '' });
    categoryRaw[category] += weight;
  };

  const hrEmail = String(meta.hrEmail || meta.senderId || '').trim().toLowerCase();
  if (hrEmail && hrEmail.includes('@')) {
    const emailDomain = hrEmail.split('@').pop();
    if (FREE_EMAIL_DOMAINS.has(emailDomain)) {
      if (mode === 'internship') {
        addMetaFinding('internship', 'high', 24, 'Recruiter using free personal email domain',
          `Genuine corporate HR teams send offers from official company domains — not @${emailDomain}.`, hrEmail);
      } else if (mode === 'notice') {
        addMetaFinding('notice', 'high', 26, 'College notice sent from personal email',
          `Official Registrar/Exam Cell notices come from institutional domains (.ac.in / .edu), not @${emailDomain}.`, hrEmail);
      } else if (mode === 'scholarship') {
        addMetaFinding('scholarship', 'high', 24, 'Scholarship email from personal webmail',
          `Official government or university scholarship boards never operate from @${emailDomain}.`, hrEmail);
      }
    }
  }

  const feeNum = Number(String(meta.feeAmount || '').replace(/[^\d.]/g, '')) || 0;
  if (feeNum > 0) {
    if (mode === 'internship') {
      addMetaFinding('internship', 'critical', 34, 'Upfront fee demanded for internship/placement',
        `A fee of ₹${feeNum} was reported. Legitimate employers never charge students for interviews, training kits, or offer letters.`, `₹${feeNum}`);
    } else if (mode === 'scholarship') {
      addMetaFinding('scholarship', 'critical', 36, 'Upfront fee demanded to claim scholarship',
        `A fee of ₹${feeNum} was reported. Real scholarships NEVER ask students to pay a processing or verification fee.`, `₹${feeNum}`);
    }
  }

  const collegeDomain = String(meta.collegeDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (mode === 'notice' && collegeDomain && inspectedUrls.length > 0) {
    const mismatch = inspectedUrls.find(u =>
      u.hostname && !u.hostname.endsWith(collegeDomain) && !u.allowlisted
    );
    if (mismatch) {
      addMetaFinding('notice', 'critical', 32, 'Link does not match your official college domain',
        `Notice links to "${mismatch.root}" instead of your college domain "${collegeDomain}".`, mismatch.raw);
    }
  }
  if (mode === 'scholarship' && inspectedUrls.length > 0) {
    const nonGovEdu = inspectedUrls.find(u =>
      u.hostname && !CAMPUS_TRUSTED_TLDS.some(tld => u.hostname.endsWith(tld)) && !u.allowlisted
    );
    if (nonGovEdu && /gov|nsp|pm[- ]?usp|aicte|ugc|ministry|national\s+scholarship/i.test(text)) {
      addMetaFinding('scholarship', 'critical', 28, 'Government scholarship claim on non-.gov/.edu domain',
        `Message claims a government/official scholarship, yet links to "${nonGovEdu.root}" instead of .gov.in / .nic.in / .ac.in.`, nonGovEdu.raw);
    }
  }

  // 3. Check text against DB known keyword/phone indicators
  const lowerText = text.toLowerCase();
  const digitsOnly = text.replace(/\D/g, '');
  for (const ind of badIndicators) {
    if (ind.indicator_type !== 'keyword' && ind.indicator_type !== 'phone') continue;
    const val = ind.value.toLowerCase().trim();
    if (!val) continue;

    let hitIndex = -1;
    let matchText = '';
    if (ind.indicator_type === 'keyword') {
      hitIndex = lowerText.indexOf(val);
      if (hitIndex !== -1) matchText = text.slice(hitIndex, hitIndex + val.length);
    } else if (ind.indicator_type === 'phone') {
      const targetDigits = val.replace(/\D/g, '');
      if (targetDigits.length >= 6 && digitsOnly.includes(targetDigits)) {
        hitIndex = lowerText.indexOf(val);
        matchText = ind.value;
      }
    }

    if (matchText) {
      const w = ind.reputation === 'malicious' ? 32 : 18;
      const cat = CATEGORY_META[ind.category] ? ind.category : 'phishing';
      findings.push({
        category: cat,
        severity: ind.reputation === 'malicious' ? 'critical' : 'high',
        weight: w,
        title: `Threat Intel Match: flagged ${ind.indicator_type}`,
        explanation: ind.notes || `Matches a ${ind.reputation} ${ind.indicator_type} tracked in the ShieldCheck database (${ind.source}).`,
        match: matchText
      });
      categoryRaw[cat] += w;
      if (hitIndex >= 0) {
        highlights.push({
          start: hitIndex,
          end: hitIndex + matchText.length,
          category: cat,
          title: `Threat Intel Match: ${ind.value}`,
          weight: w
        });
      }
    }
  }

  // 4. Evaluate active DB regex rules
  for (const rule of rules) {
    if (!rule.is_active) continue;
    if (!CATEGORY_META[rule.category]) continue;
    let re;
    try {
      re = new RegExp(rule.pattern, 'gi');
    } catch {
      continue;
    }
    const matches = [];
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      matches.push({ text: m[0], start: m.index, end: m.index + m[0].length });
      if (matches.length >= 6) break;
    }
    if (matches.length === 0) continue;

    matches.slice(0, 3).forEach(hit => {
      highlights.push({
        start: hit.start,
        end: hit.end,
        category: rule.category,
        title: rule.title,
        weight: rule.weight
      });
    });

    const extraBonus = matches.length > 1 ? Math.min(8, (matches.length - 1) * 4) : 0;
    const effectiveWeight = rule.weight + extraBonus;
    categoryRaw[rule.category] += effectiveWeight;

    const uniqueMatches = [...new Set(matches.map(x => x.text.trim()))];
    findings.push({
      category: rule.category,
      severity: rule.severity,
      weight: effectiveWeight,
      title: rule.title,
      explanation: rule.explanation,
      match: uniqueMatches.slice(0, 2).join(' | ')
    });
  }

  const categoryScores = {
    phishing: Math.min(CATEGORY_META.phishing.cap, categoryRaw.phishing),
    url: Math.min(CATEGORY_META.url.cap, categoryRaw.url),
    arrest: Math.min(CATEGORY_META.arrest.cap, categoryRaw.arrest),
    malware: Math.min(CATEGORY_META.malware.cap, categoryRaw.malware),
    internship: Math.min(CATEGORY_META.internship.cap, categoryRaw.internship),
    scholarship: Math.min(CATEGORY_META.scholarship.cap, categoryRaw.scholarship),
    notice: Math.min(CATEGORY_META.notice.cap, categoryRaw.notice),
    qr: Math.min(CATEGORY_META.qr.cap, categoryRaw.qr)
  };

  const activeCats = Object.values(categoryScores).filter(v => v >= 12).length;
  const synergy = activeCats >= 3 ? 14 : activeCats === 2 ? 8 : 0;
  let totalScore = Object.values(categoryScores).reduce((sum, v) => sum + v, 0) + synergy;

  const hasExplicitDA = findings.some(f => f.category === 'arrest' && f.title.includes('Explicit "Digital Arrest"'));
  const hasSafeAccount = findings.some(f => f.category === 'arrest' && f.title.includes('safe / verification account'));
  const hasApkAndLure = findings.some(f => f.category === 'malware' && f.title.includes('APK')) &&
    findings.some(f => f.category === 'malware' && (f.title.includes('Sideloading') || f.title.includes('lure') || f.title.includes('Remote')));
  const hasBrandSpoof = findings.some(f => f.category === 'url' && f.title.includes('brand spoofing'));
  const hasIntelMalicious = findings.some(f => f.title.includes('Threat Intel Match: malicious'));

  if (hasExplicitDA && (hasSafeAccount || categoryScores.arrest >= 55)) totalScore = Math.max(totalScore, 88);
  else if (hasExplicitDA) totalScore = Math.max(totalScore, 72);
  if (hasApkAndLure) totalScore = Math.max(totalScore, 76);
  if (hasBrandSpoof && (categoryScores.phishing >= 14 || findings.some(f => f.title.includes('Sensitive action')))) {
    totalScore = Math.max(totalScore, 78);
  }
  if (hasIntelMalicious) totalScore = Math.max(totalScore, 72);
  if (feeNum > 0 && (mode === 'internship' || mode === 'scholarship')) totalScore = Math.max(totalScore, 74);

  totalScore = Math.max(0, Math.min(100, Math.round(totalScore)));
  findings.sort((a, b) => b.weight - a.weight);

  let level, label, verdict, summary;
  if (totalScore >= 75) {
    level = 'critical';
    label = 'Critical Risk';
    verdict = mode === 'internship' ? 'Likely fake internship or job scam'
      : mode === 'scholarship' ? 'Likely fake scholarship scam'
        : mode === 'notice' ? 'Likely forged college notice'
          : mode === 'qr' ? 'Dangerous QR code / payment trap'
            : 'Likely active scam or malware attempt';
    summary = 'Multiple severe threat indicators matched known scam scripts, threat intelligence, or deceptive link techniques. Do not engage, click, pay, or install anything.';
  } else if (totalScore >= 50) {
    level = 'high';
    label = 'High Risk';
    verdict = 'Strong signs of phishing or campus fraud';
    summary = 'This content combines risky patterns commonly seen in credential theft, fake campus notices, fee scams, or malicious links.';
  } else if (totalScore >= 25) {
    level = 'medium';
    label = 'Suspicious';
    verdict = 'Proceed with caution and verify independently';
    summary = 'Some warning signs were found. Confirm directly with your official college office, portal, or employer before acting.';
  } else {
    level = 'low';
    label = 'Low Risk';
    verdict = 'Few or no strong threat indicators found';
    summary = 'No major scam signatures were triggered. Stay vigilant — always verify unexpected links, QR codes, or payment requests.';
  }

  return {
    text,
    mode,
    score: totalScore,
    level,
    label,
    verdict,
    summary,
    categoryScores,
    categoryMeta: CATEGORY_META,
    findings,
    highlights,
    urls: inspectedUrls,
    actions: buildActions(totalScore, categoryScores, inspectedUrls.length > 0, mode),
    timestamp: new Date().toISOString()
  };
}

/**
 * Dedicated QR Code Payload Safety Analyzer
 * Supports: UPI URIs, URLs, Wi-Fi QR strings, SMS/Tel links, javascript:/data:, and vCards.
 */
function analyzeQrPayload(rawPayload, { rules = [], indicators = [], claimedPurpose = '' } = {}) {
  const payload = String(rawPayload || '').trim();
  if (!payload) return null;

  const base = analyzeText([payload, claimedPurpose].filter(Boolean).join('\n'), { rules, indicators, mode: 'qr' });
  const qrDetails = { type: 'text', fields: [], warnings: [] };
  const lower = payload.toLowerCase();
  let extraScore = 0;

  const addQrFinding = (severity, weight, title, explanation, match = payload.slice(0, 80)) => {
    base.findings.unshift({ category: 'qr', severity, weight, title, explanation, match });
    base.categoryScores.qr = Math.min(CATEGORY_META.qr.cap, base.categoryScores.qr + weight);
    extraScore += weight;
    qrDetails.warnings.push(title);
  };

  if (lower.startsWith('upi://')) {
    qrDetails.type = 'upi';
    try {
      const u = new URL(payload);
      const pa = u.searchParams.get('pa') || '';
      const pn = u.searchParams.get('pn') || '';
      const am = u.searchParams.get('am') || '';
      const tn = u.searchParams.get('tn') || '';
      const cu = u.searchParams.get('cu') || 'INR';
      qrDetails.fields = [
        { label: 'Payee UPI ID (pa)', value: pa || '(missing)' },
        { label: 'Payee Name (pn)', value: pn || '(unspecified)' },
        { label: 'Pre-filled Amount (am)', value: am ? `${cu} ${am}` : 'None (user enters)' },
        { label: 'Transaction Note (tn)', value: tn || '(none)' }
      ];

      // Core UPI QR safety logic
      if (am && Number(am) > 0) {
        addQrFinding('high', 26, 'QR code pre-fills a debit payment amount',
          `Scanning this QR initiates an outgoing payment of ${cu} ${am} from your account. Never scan if you expected to receive money.`, `am=${am}`);
      }
      const receiveBait = /\b(refund|cashback|prize|stipend|scholarship|receive|credit|reward|salary)\b/i.test(tn + ' ' + claimedPurpose);
      if (receiveBait) {
        addQrFinding('critical', 42, '"Scan QR to Receive Money" UPI scam trap',
          'UPI QR codes ONLY send money OUT of your bank account — they can NEVER credit a refund, prize, stipend, or scholarship.', tn || claimedPurpose);
      }
      const institutionalClaim = /\b(college|university|exam|hostel|library|fee|registrar|scholarship|canteen|placement|tpo|admin)\b/i.test(pn + ' ' + tn + ' ' + claimedPurpose);
      const personalHandle = /@(ybl|ibl|axl|okaxis|okicici|oksbi|okhdfcbank|paytm|apl|upi)$/i.test(pa) && !/\b(edu|college|univ|inst|trust|campus)\b/i.test(pa);
      if (institutionalClaim && personalHandle) {
        addQrFinding('high', 24, 'Personal UPI handle used for college/official payment',
          `Payee ID "${pa}" looks like a personal handle rather than a verified institutional merchant account.`, pa);
      }
    } catch {
      addQrFinding('high', 22, 'Malformed UPI QR payload', 'The UPI link structure is invalid or obfuscated.');
    }
  } else if (lower.startsWith('wifi:')) {
    qrDetails.type = 'wifi';
    const auth = (payload.match(/T:([^;]*)/i) || [])[1] || 'nopass';
    const ssid = (payload.match(/S:([^;]*)/i) || [])[1] || '(hidden)';
    const pass = (payload.match(/P:([^;]*)/i) || [])[1] || '';
    qrDetails.fields = [
      { label: 'Network Name (SSID)', value: ssid },
      { label: 'Security Type', value: auth || 'OPEN (None)' },
      { label: 'Password Included', value: pass ? 'Yes (hidden for safety)' : 'No' }
    ];
    if (!auth || /^(nopass|none|wep)$/i.test(auth)) {
      addQrFinding('high', 32, 'Insecure / Open rogue Wi-Fi QR code',
        `Connects your device to "${ssid}" with no strong encryption (${auth || 'open'}), exposing traffic to eavesdropping / evil-twin attacks.`, ssid);
    }
    if (/\b(free|college|campus|exam|portal|hostel|guest|library|wifi)\b/i.test(ssid)) {
      addQrFinding('medium', 16, 'Verify campus Wi-Fi QR before connecting',
        'Attackers paste fake "Free Campus Wi-Fi" QR stickers to hijack traffic. Confirm SSID with college IT.', ssid);
    }
  } else if (/^(javascript|data|vbscript):/i.test(payload)) {
    qrDetails.type = 'script';
    qrDetails.fields = [{ label: 'Dangerous Scheme', value: payload.split(':')[0] + ':' }];
    addQrFinding('critical', 60, 'Executable script / data URI inside QR code',
      'This QR payload attempts to execute script code or render an inline fake webpage directly inside a scanner.');
  } else if (/^(smsto|sms|tel|callto|mmsto):/i.test(payload)) {
    qrDetails.type = 'action';
    qrDetails.fields = [{ label: 'Auto-Action URI', value: payload }];
    addQrFinding('high', 28, 'QR code triggers automatic SMS or phone call',
      'Attackers use SMSTO/TEL QR codes to dial premium-rate lines or send verification SMS messages without consent.');
  } else if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('hxxp') || base.urls.length > 0) {
    qrDetails.type = 'url';
    const first = base.urls[0];
    if (first) {
      qrDetails.fields = [
        { label: 'Protocol', value: first.parts.protocol },
        { label: 'Real Domain', value: first.parts.root },
        { label: 'Path / Query', value: first.parts.path || '/' }
      ];
      if (/\b(exam|notice|portal|college|scholarship|internship|wifi|attend|login)\b/i.test(first.normalized + ' ' + claimedPurpose) &&
          !CAMPUS_TRUSTED_TLDS.some(tld => first.hostname.endsWith(tld)) && !first.allowlisted) {
        addQrFinding('medium', 18, 'Campus-themed QR links outside .edu / .ac.in / .gov.in',
          `Verify "${first.parts.root}" with your college noticeboard or IT office before entering credentials.`, first.raw);
      }
    }
  } else if (lower.startsWith('begin:vcard')) {
    qrDetails.type = 'vcard';
    const fn = (payload.match(/FN:([^\r\n]+)/i) || [])[1] || '(unknown)';
    qrDetails.fields = [{ label: 'Contact Name', value: fn }];
    addQrFinding('low', 8, 'vCard contact auto-import QR', 'Verify the contact details before saving to avoid impersonation.');
  } else {
    qrDetails.type = 'text';
    qrDetails.fields = [{ label: 'Plain Text Payload', value: payload.slice(0, 120) }];
  }

  // Recompute total score including QR-specific findings
  base.score = Math.max(base.score, Math.min(100, Object.values(base.categoryScores).reduce((a, b) => a + b, 0)));
  if (extraScore >= 40) base.score = Math.max(base.score, 78);
  base.score = Math.max(0, Math.min(100, Math.round(base.score)));
  base.findings.sort((a, b) => b.weight - a.weight);

  if (base.score >= 75) {
    base.level = 'critical'; base.label = 'Critical Risk'; base.verdict = 'Unsafe QR Code — Do NOT proceed';
  } else if (base.score >= 50) {
    base.level = 'high'; base.label = 'High Risk'; base.verdict = 'Suspicious QR Code — High fraud risk';
  } else if (base.score >= 25) {
    base.level = 'medium'; base.label = 'Suspicious'; base.verdict = 'Verify source before trusting this QR';
  } else {
    base.level = 'low'; base.label = 'Low Risk'; base.verdict = 'No major QR threats detected';
  }

  base.qrDetails = qrDetails;
  base.mode = 'qr';
  base.actions = buildActions(base.score, base.categoryScores, base.urls.length > 0, 'qr');
  return base;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { analyzeText, analyzeQrPayload, extractUrls, refang, CATEGORY_META };
}
if (typeof window !== 'undefined') {
  window.ThreatAnalyzer = {
    analyze: (text, opts) => analyzeText(text, opts),
    analyzeText,
    analyzeQrPayload,
    extractUrls,
    refang,
    CATEGORY_META
  };
}
