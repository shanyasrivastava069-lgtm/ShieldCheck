/**
 * ShieldCheck Server-Side Threat Analyzer Engine
 * Supports DB-driven dynamic regex rules, known threat-intel indicators,
 * Campus Hub modes (internship, scholarship, notice, qr), and QR payload inspection.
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

const FREE_EMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'yahoo.in', 'hotmail.com', 'outlook.com',
  'live.com', 'rediffmail.com', 'protonmail.com', 'proton.me', 'mail.com',
  'zoho.com', 'ymail.com', 'aol.com', 'gmx.com'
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
  const src = String(text || '');
  const urls = [];
  const seenRanges = [];
  const overlaps = (s, e) => seenRanges.some(([rs, re]) => s < re && e > rs);

  const protoRe = /\b(?:https?|hxxps?|ftp)(?:\[:\]|:)\/\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])+/gi;
  let m;
  while ((m = protoRe.exec(src)) !== null) {
    const cleaned = m[0].replace(/[.,;!?]+$/, '');
    if (cleaned.length > 8) {
      urls.push({ raw: cleaned, start: m.index, end: m.index + cleaned.length });
      seenRanges.push([m.index, m.index + cleaned.length]);
    }
  }

  const bareRe = /\b(?:(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+[a-z]{2,15})(?::\d{2,5})?(?:\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])*)?/gi;
  const fileExts = new Set(['apk', 'exe', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'gif', 'txt', 'csv', 'mp4', 'mp3', 'zip', 'rar', 'msi', 'bat', 'scr', 'vbs', 'jar']);
  while ((m = bareRe.exec(src)) !== null) {
    const start = m.index;
    const prevChar = start > 0 ? src[start - 1] : '';
    if (prevChar === '@' || prevChar === '/' || /[a-z0-9_-]/i.test(prevChar)) continue;

    const cleaned = m[0].replace(/[.,;!?]+$/, '');
    const end = start + cleaned.length;
    if (overlaps(start, end)) continue;

    const ref = refang(cleaned);
    const hostPart = ref.split('/')[0].split(':')[0].toLowerCase();
    const parts = hostPart.split('.');
    const tld = parts[parts.length - 1];
    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostPart);

    if (!isIpv4 && fileExts.has(tld) && !cleaned.includes('/')) continue;
    if (!isIpv4 && !KNOWN_COMMON_TLDS.has(tld) && !cleaned.includes('/')) continue;
    if (isIpv4 && parts.some(n => Number(n) > 255)) continue;
    if (!isIpv4 && hostPart.length < 5) continue;

    urls.push({ raw: cleaned, start, end });
    seenRanges.push([start, end]);
  }

  return urls.sort((a, b) => a.start - b.start);
}

function inspectUrl(rawUrl) {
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
      score: 18,
      hostname: '',
      root: normalized,
      parts: { protocol: hasScheme ? normalized.split('://')[0] + '://' : 'none', subdomain: '', root: normalized, path: '' },
      riskyParts: ['root'],
      flags: [{ title: 'Malformed or obfuscated URL', severity: 'medium', weight: 18, detail: 'This link uses unusual formatting that fails standard URL parsing.' }]
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const { subdomain, root, sld, tld } = getRegisteredParts(hostname);
  const fullPath = (parsed.pathname || '') + (parsed.search || '') + (parsed.hash || '');
  const riskyParts = new Set();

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
    const leetMatch = brand.keywords.some(kw =>
      kw.length >= 4 && hostDeLeet.includes(kw) && !hostname.includes(kw)
    );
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
      addFlag(
        `Possible ${brand.name} brand spoofing`,
        'critical',
        leetMatch || typoMatch ? 34 : 28,
        reason,
        subdomain && subdomain.includes(brand.keywords[0]) ? 'subdomain' : 'root'
      );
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
    score: Math.min(60, score),
    hostname,
    root,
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

function buildActions(score, categoryScores, hasUrl, mode) {
  const actions = [];
  if (categoryScores.arrest > 0) {
    actions.push('<strong>Hang up / stop replying immediately.</strong> Police, CBI, ED, Customs, and courts never conduct arrests or interrogations over video calls.');
    actions.push('<strong>Never transfer money</strong> to any "safe", "RBI", or "verification" account. Tell a trusted family member right away.');
  }
  if (categoryScores.malware > 0) {
    actions.push('<strong>Do not download or install any file.</strong> Never sideload APKs received on WhatsApp or install remote screen-sharing apps like AnyDesk.');
    actions.push('If already installed, turn on <strong>Airplane Mode</strong>, uninstall the app from Settings, and scan your phone using a trusted security tool.');
  }
  if (categoryScores.internship > 0 || mode === 'internship') {
    actions.push('<strong>Never pay to get an internship.</strong> Verify the recruiter’s email domain and check the company’s official careers page.');
  }
  if (categoryScores.scholarship > 0 || mode === 'scholarship') {
    actions.push('<strong>Verify scholarships on official portals only</strong> (e.g. <code>scholarships.gov.in</code>). Never pay a processing fee or share OTPs.');
  }
  if (categoryScores.notice > 0 || mode === 'notice') {
    actions.push('<strong>Confirm with your HOD, class advisor, or official college website</strong> before paying any fine or clicking exam notice links.');
  }
  if (categoryScores.qr > 0 || mode === 'qr') {
    actions.push('<strong>Never scan a QR code or enter your UPI PIN to receive money.</strong> Payments only deduct funds when you authorize them.');
  }
  if (hasUrl && (categoryScores.url >= 12 || score >= 25)) {
    actions.push('<strong>Do not click the link.</strong> Open the official website or app yourself by typing the address manually.');
  }
  if (categoryScores.phishing >= 14) {
    actions.push('<strong>Never share OTPs, PINs, CVVs, or passwords.</strong> Call the official number on the back of your bank card to confirm.');
  }
  if (score >= 50) {
    actions.push('<strong>Block and report the sender</strong> inside the app and preserve screenshots before deleting. In India, report fraud at <code>1930</code> or <code>cybercrime.gov.in</code>.');
  }
  if (actions.length === 0) {
    actions.push('No strong scam patterns were detected, though <strong>you should still verify</strong> unexpected requests for money, links, or personal info through a known official channel.');
    actions.push('Check the sender address carefully — subtle spoofing can slip past automated keyword checks.');
  }
  return actions;
}

function bandForScore(totalScore) {
  if (totalScore >= 75) {
    return {
      level: 'critical',
      label: 'Critical Risk',
      verdict: 'Likely active scam or malware attempt',
      summary: 'Multiple severe threat indicators matched known scam scripts or deceptive link techniques. Do not engage, click, pay, or install anything.'
    };
  }
  if (totalScore >= 50) {
    return {
      level: 'high',
      label: 'High Risk',
      verdict: 'Strong signs of phishing or fraud',
      summary: 'This content combines risky patterns commonly seen in credential theft, digital arrest threats, impersonation, or malicious app lures.'
    };
  }
  if (totalScore >= 25) {
    return {
      level: 'medium',
      label: 'Suspicious',
      verdict: 'Proceed with caution and verify independently',
      summary: 'Some warning signs were found. Do not trust the message or link until you confirm it through an official channel.'
    };
  }
  return {
    level: 'low',
    label: 'Low Risk',
    verdict: 'Few or no strong threat indicators found',
    summary: 'No major phishing, digital arrest, or malware signatures were triggered. Stay vigilant — automated checks cannot catch every new scam.'
  };
}

function analyzeText(rawText, { rules = [], indicators = [], mode = 'general', meta = {} } = {}) {
  const text = String(rawText || '').trim();
  if (!text) return null;

  const findings = [];
  const highlights = [];
  const categoryRaw = {
    phishing: 0, url: 0, arrest: 0, malware: 0,
    internship: 0, scholarship: 0, notice: 0, qr: 0
  };
  const safeDomains = new Set();

  // Check allowlisted safe domains first
  for (const ind of indicators) {
    if (ind && ind.reputation === 'safe' && ind.indicator_type === 'domain' && ind.value) {
      safeDomains.add(String(ind.value).toLowerCase());
    }
  }

  // 1. Inspect URLs
  const extractedUrls = extractUrls(text);
  const inspectedUrls = extractedUrls.map(u => {
    const info = inspectUrl(u.raw);
    const isAllowlisted = info.hostname && [...safeDomains].some(d => info.hostname === d || info.hostname.endsWith('.' + d));
    if (isAllowlisted && info.flags.every(f => f.severity === 'low')) {
      info.flags = [];
      info.score = 0;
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

  // 2. Match DB-driven dynamic regex rules
  for (const rule of rules) {
    if (!rule || !rule.pattern || rule.is_active === 0) continue;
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

    const cat = CATEGORY_META[rule.category] ? rule.category : 'phishing';
    matches.slice(0, 3).forEach(hit => {
      highlights.push({
        start: hit.start,
        end: hit.end,
        category: cat,
        title: rule.title,
        weight: Number(rule.weight) || 15
      });
    });

    const baseWeight = Number(rule.weight) || 15;
    const extraBonus = matches.length > 1 ? Math.min(8, (matches.length - 1) * 4) : 0;
    const effectiveWeight = baseWeight + extraBonus;
    categoryRaw[cat] += effectiveWeight;

    const uniqueMatches = [...new Set(matches.map(x => x.text.trim()))];
    findings.push({
      category: cat,
      severity: rule.severity || 'medium',
      weight: effectiveWeight,
      title: rule.title,
      explanation: rule.explanation || 'Matched active detection rule.',
      match: uniqueMatches.slice(0, 2).join(' | ')
    });
  }

  // 3. Match DB-driven known threat intelligence indicators
  const lowerText = text.toLowerCase();
  const hostList = inspectedUrls.map(u => u.hostname).filter(Boolean);
  for (const ind of indicators) {
    if (!ind || !ind.value || ind.reputation === 'safe') continue;
    const val = String(ind.value).toLowerCase().trim();
    if (!val) continue;

    let hit = false;
    if (ind.indicator_type === 'domain') {
      hit = hostList.some(h => h === val || h.endsWith('.' + val)) || lowerText.includes(val);
    } else if (ind.indicator_type === 'url') {
      hit = lowerText.includes(val) || refang(lowerText).includes(val);
    } else if (ind.indicator_type === 'keyword' || ind.indicator_type === 'phone') {
      hit = lowerText.includes(val);
    }
    if (!hit) continue;

    const cat = CATEGORY_META[ind.category] ? ind.category : 'url';
    const isMal = ind.reputation === 'malicious';
    const weight = isMal ? 28 : 16;
    categoryRaw[cat] += weight;
    findings.push({
      category: cat,
      severity: isMal ? 'critical' : 'medium',
      weight,
      title: isMal ? `Known malicious ${ind.indicator_type} indicator` : `Suspicious ${ind.indicator_type} indicator`,
      explanation: ind.notes || `Flagged in ShieldCheck threat intelligence (${ind.source || 'intel'}).`,
      match: ind.value
    });
  }

  // 4. Campus Hub metadata checks
  if (meta && typeof meta === 'object') {
    const hrEmail = String(meta.hrEmail || '').trim().toLowerCase();
    const feeVal = String(meta.feeAmount || '').replace(/[^\d.]/g, '');
    const feeNum = feeVal ? Number(feeVal) : 0;
    const collegeDomain = String(meta.collegeDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];

    if (hrEmail && hrEmail.includes('@')) {
      const emailDomain = hrEmail.split('@')[1];
      if (FREE_EMAIL_DOMAINS.has(emailDomain) && ['internship', 'scholarship', 'notice'].includes(mode)) {
        const cat = CATEGORY_META[mode] ? mode : 'phishing';
        const weight = 20;
        categoryRaw[cat] += weight;
        findings.push({
          category: cat,
          severity: 'high',
          weight,
          title: 'Free personal email used for official communication',
          explanation: `Official ${mode} notices rarely come from free email providers like @${emailDomain}. Verify with the institution directly.`,
          match: hrEmail
        });
      }
      if (collegeDomain && mode === 'notice' && emailDomain !== collegeDomain && !emailDomain.endsWith('.' + collegeDomain)) {
        categoryRaw.notice += 24;
        findings.push({
          category: 'notice',
          severity: 'high',
          weight: 24,
          title: 'Sender email does not match official college domain',
          explanation: `Expected an address ending in @${collegeDomain}, but got @${emailDomain}.`,
          match: hrEmail
        });
      }
    }

    if (feeNum > 0 && ['internship', 'scholarship'].includes(mode)) {
      const cat = CATEGORY_META[mode] ? mode : 'phishing';
      categoryRaw[cat] += 32;
      findings.push({
        category: cat,
        severity: 'critical',
        weight: 32,
        title: `Upfront fee reported (${String(meta.feeAmount).trim()})`,
        explanation: `Legitimate ${mode} programs do not ask applicants to pay registration, laptop, or processing fees upfront.`,
        match: String(meta.feeAmount).trim()
      });
    }

    if (collegeDomain && mode === 'notice' && hostList.length > 0) {
      const mismatch = hostList.find(h => h !== collegeDomain && !h.endsWith('.' + collegeDomain));
      if (mismatch) {
        categoryRaw.notice += 22;
        findings.push({
          category: 'notice',
          severity: 'high',
          weight: 22,
          title: 'Link domain does not match your college domain',
          explanation: `Link points to "${mismatch}" instead of your official domain "${collegeDomain}".`,
          match: mismatch
        });
      }
    }
  }

  // Cap each category
  const categoryScores = {};
  for (const [k, metaInfo] of Object.entries(CATEGORY_META)) {
    categoryScores[k] = Math.min(metaInfo.cap, categoryRaw[k] || 0);
  }

  const activeCats = Object.values(categoryScores).filter(v => v >= 12).length;
  const synergy = activeCats >= 3 ? 14 : activeCats === 2 ? 8 : 0;
  let totalScore = Object.values(categoryScores).reduce((sum, v) => sum + v, 0) + synergy;

  // Floor guards for unmistakable scams
  const hasExplicitDA = findings.some(f => f.category === 'arrest' && f.title.includes('Explicit "Digital Arrest"'));
  const hasSafeAccount = findings.some(f => f.category === 'arrest' && f.title.includes('safe / verification account'));
  const hasApkAndLure = findings.some(f => f.category === 'malware' && f.title.includes('APK')) &&
    findings.some(f => f.category === 'malware' && (f.title.includes('Sideloading') || f.title.includes('lure') || f.title.includes('Remote')));
  const hasBrandSpoof = findings.some(f => f.category === 'url' && f.title.includes('brand spoofing'));

  if (hasExplicitDA && (hasSafeAccount || categoryScores.arrest >= 55)) totalScore = Math.max(totalScore, 88);
  else if (hasExplicitDA) totalScore = Math.max(totalScore, 72);
  if (hasApkAndLure) totalScore = Math.max(totalScore, 76);
  if (hasBrandSpoof && (categoryScores.phishing >= 14 || findings.some(f => f.title.includes('Sensitive action')))) {
    totalScore = Math.max(totalScore, 78);
  }
  if (categoryScores.internship >= 50 || categoryScores.scholarship >= 50 || categoryScores.notice >= 50) {
    totalScore = Math.max(totalScore, 75);
  }

  totalScore = Math.max(0, Math.min(100, Math.round(totalScore)));
  findings.sort((a, b) => b.weight - a.weight);

  const band = bandForScore(totalScore);
  return {
    text,
    score: totalScore,
    ...band,
    categoryScores,
    categoryMeta: CATEGORY_META,
    findings,
    highlights,
    urls: inspectedUrls,
    actions: buildActions(totalScore, categoryScores, inspectedUrls.length > 0, mode),
    timestamp: new Date().toISOString()
  };
}

function analyzeQrPayload(rawPayload, { rules = [], indicators = [], claimedPurpose = '' } = {}) {
  const payload = String(rawPayload || '').trim();
  const purpose = String(claimedPurpose || '').trim();
  const qrDetails = { type: 'text', fields: [] };

  const baseResult = analyzeText(payload, { rules, indicators, mode: 'qr' }) || {
    text: payload,
    score: 0,
    ...bandForScore(0),
    categoryScores: { phishing: 0, url: 0, arrest: 0, malware: 0, internship: 0, scholarship: 0, notice: 0, qr: 0 },
    categoryMeta: CATEGORY_META,
    findings: [],
    highlights: [],
    urls: [],
    actions: [],
    timestamp: new Date().toISOString()
  };

  const extraFindings = [];
  let qrBonus = 0;

  if (/^upi:\/\/pay/i.test(payload)) {
    qrDetails.type = 'upi';
    try {
      const u = new URL(payload);
      const pa = u.searchParams.get('pa') || '';
      const pn = u.searchParams.get('pn') || '';
      const am = u.searchParams.get('am') || '';
      const tn = u.searchParams.get('tn') || '';
      const cu = u.searchParams.get('cu') || 'INR';

      if (pa) qrDetails.fields.push({ label: 'Payee UPI ID', value: pa });
      if (pn) qrDetails.fields.push({ label: 'Payee Name', value: pn });
      if (am) qrDetails.fields.push({ label: 'Pre-filled Amount', value: `${cu} ${am}` });
      if (tn) qrDetails.fields.push({ label: 'Note', value: tn });

      extraFindings.push({
        category: 'qr',
        severity: 'high',
        weight: 22,
        title: 'QR code initiates a UPI PAYMENT (sends money)',
        explanation: 'This is a debit payment request (upi://pay). Scanning it will ask you to SEND money, never receive money.',
        match: pa || 'upi://pay'
      });
      qrBonus += 22;

      const combinedPurpose = `${purpose} ${tn}`.toLowerCase();
      if (/refund|cashback|receive|credit|prize|reward|lottery|scholarship/.test(combinedPurpose)) {
        extraFindings.push({
          category: 'qr',
          severity: 'critical',
          weight: 42,
          title: 'Classic "Scan QR to receive refund/money" scam',
          explanation: `The QR claims to be for "${purpose || tn}", yet it is a upi://pay request that deducts funds${am ? ` (${cu} ${am})` : ''}.`,
          match: purpose || tn
        });
        qrBonus += 42;
      }

      if (am && Number(am) > 0) {
        extraFindings.push({
          category: 'qr',
          severity: 'medium',
          weight: 14,
          title: `Pre-filled payment amount (${cu} ${am})`,
          explanation: 'Attackers pre-fill the amount in refund/support QR codes hoping victims enter their PIN without checking.',
          match: `${cu} ${am}`
        });
        qrBonus += 14;
      }
    } catch {
      qrDetails.fields.push({ label: 'Raw Payload', value: payload });
    }
  } else if (/^WIFI:/i.test(payload)) {
    qrDetails.type = 'wifi';
    const authMatch = payload.match(/T:([^;]*)/i);
    const ssidMatch = payload.match(/S:([^;]*)/i);
    const auth = (authMatch ? authMatch[1] : 'unknown').trim() || 'nopass';
    const ssid = (ssidMatch ? ssidMatch[1] : 'Hidden Network').trim();

    qrDetails.fields.push({ label: 'Network Name (SSID)', value: ssid });
    qrDetails.fields.push({ label: 'Security Type', value: auth.toUpperCase() });

    if (/^nopass$/i.test(auth) || !authMatch) {
      extraFindings.push({
        category: 'qr',
        severity: 'high',
        weight: 30,
        title: 'Open, unencrypted Wi-Fi QR code',
        explanation: `Joining "${ssid}" without encryption exposes your browsing traffic to eavesdropping and fake login traps.`,
        match: `T:${auth};S:${ssid}`
      });
      qrBonus += 30;
    }
  } else if (/^(?:https?|hxxps?):\/\//i.test(payload)) {
    qrDetails.type = 'url';
    const firstUrl = baseResult.urls && baseResult.urls[0];
    if (firstUrl) {
      qrDetails.fields.push({ label: 'Destination Domain', value: firstUrl.root || firstUrl.hostname || payload });
      qrDetails.fields.push({ label: 'Protocol', value: firstUrl.parts.protocol });
      if (firstUrl.parts.path) qrDetails.fields.push({ label: 'Path', value: firstUrl.parts.path });
    }
  } else if (/^(?:tel:|sms:|smsto:|mailto:)/i.test(payload)) {
    const scheme = payload.split(':')[0].toLowerCase();
    qrDetails.type = scheme;
    qrDetails.fields.push({ label: 'Action', value: `Opens ${scheme.toUpperCase()} app` });
    qrDetails.fields.push({ label: 'Target', value: payload.slice(scheme.length + 1) });
    extraFindings.push({
      category: 'qr',
      severity: 'low',
      weight: 8,
      title: `QR code triggers ${scheme.toUpperCase()} action`,
      explanation: 'Verify the recipient number or email address before sending any message or placing a call.',
      match: payload.slice(0, 80)
    });
    qrBonus += 8;
  } else {
    qrDetails.type = 'text';
    qrDetails.fields.push({ label: 'Decoded Text', value: payload.slice(0, 180) });
  }

  const allFindings = [...extraFindings, ...baseResult.findings].sort((a, b) => b.weight - a.weight);
  const categoryScores = {
    ...baseResult.categoryScores,
    qr: Math.min(CATEGORY_META.qr.cap, (baseResult.categoryScores.qr || 0) + qrBonus)
  };
  let totalScore = Math.max(0, Math.min(100, baseResult.score + qrBonus));
  if (extraFindings.some(f => f.title.includes('Classic "Scan QR to receive'))) {
    totalScore = Math.max(totalScore, 85);
  }
  const band = bandForScore(totalScore);

  return {
    ...baseResult,
    score: totalScore,
    ...band,
    categoryScores,
    findings: allFindings,
    qrDetails,
    actions: buildActions(totalScore, categoryScores, baseResult.urls.length > 0, 'qr')
  };
}

module.exports = {
  analyzeText,
  analyzeQrPayload,
  extractUrls,
  refang,
  CATEGORY_META
};
