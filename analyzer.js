/**
 * ShieldCheck Threat Analyzer Engine (100% client-side heuristics)
 * Evaluates text messages, emails, and URLs for:
 *  - Phishing & social engineering patterns
 *  - Deceptive / lookalike URLs
 *  - Digital arrest scam scripts
 *  - Malicious application (APK / remote access) lures
 */
(function (global) {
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
    'gq', 'monster', 'cyou', 'quest', 'lol', 'live', 'online', 'site', 'club'
  ]);

  const KNOWN_COMMON_TLDS = new Set([
    'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'co', 'in', 'uk', 'us',
    'ca', 'au', 'de', 'fr', 'jp', 'sg', 'ae', 'io', 'ai', 'app', 'dev', 'me',
    'info', 'biz', 'tv', 'bank', 'sbi', 'gov.in', 'nic.in', 'co.in', 'co.uk',
    'ac.in', 'org.in', 'edu.in', 'net.in', ...RISKY_TLDS
  ]);

  // Official domains per brand to avoid false positives on genuine links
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

  // Text detection rules across categories
  const RULES = [
    // --- DIGITAL ARREST ---
    {
      id: 'da-explicit',
      category: 'arrest',
      severity: 'critical',
      weight: 42,
      title: 'Explicit "Digital Arrest" threat',
      explanation: 'No law enforcement agency in the world can arrest or detain you over a phone call, Skype, or WhatsApp video call.',
      pattern: /\b(digital(?:ly)?\s+arrest(?:ed)?|virtual\s+arrest|under\s+house\s+arrest\s+(?:via|on|over)\s+(?:call|video|skype|zoom))\b/gi
    },
    {
      id: 'da-agency',
      category: 'arrest',
      severity: 'high',
      weight: 16,
      title: 'Law enforcement or regulatory impersonation',
      explanation: 'Scammers impersonate agencies like CBI, ED, NCB, Cyber Cell, Customs, or courts to trigger panic and force compliance.',
      pattern: /\b(cbi\s+officer|enforcement\s+directorate|narcotics\s+(?:control\s+)?bureau|\bncb\b|cyber\s*(?:crime\s*)?cell|crime\s+branch|mumbai\s+police|delhi\s+police|supreme\s+court\s+(?:notice|order|warrant)|high\s+court\s+warrant|rbi\s+(?:official|clearance|verification)|customs\s+(?:officer|department|seized))\b/gi
    },
    {
      id: 'da-parcel',
      category: 'arrest',
      severity: 'high',
      weight: 22,
      title: 'Seized parcel / contraband accusation',
      explanation: 'A classic opening script claims a FedEx/DHL courier in your name contained drugs, fake passports, or illegal items.',
      pattern: /\b((?:fedex|dhl|bluedart|courier|parcel|package).{0,45}(?:seized|intercepted|held|detained|drugs|mdma|cocaine|narcotics|illegal|contraband|passport|customs))\b/gi
    },
    {
      id: 'da-video-interrogate',
      category: 'arrest',
      severity: 'critical',
      weight: 24,
      title: 'Forced video-call interrogation',
      explanation: 'Scammers isolate victims on Skype, WhatsApp Video, or Zoom to simulate a fake police station or courtroom.',
      pattern: /\b((?:skype|whatsapp\s+video|zoom|video\s+call).{0,40}(?:statement|interrogat\w*|investigation|appear|clearance|stay\s+on|do\s+not\s+leave|camera\s+on)|stay\s+on\s+(?:the\s+)?(?:video\s+)?call|keep\s+your\s+camera\s+on|appear\s+before\s+(?:the\s+)?(?:magistrate|court|officer)\s+(?:online|on\s+video))\b/gi
    },
    {
      id: 'da-secrecy',
      category: 'arrest',
      severity: 'high',
      weight: 22,
      title: 'Isolation & secrecy coercion',
      explanation: 'Demanding that you tell no one or stay silent is designed to stop family or friends from warning you it is a scam.',
      pattern: /\b(do\s+not\s+(?:inform|tell|contact|share\s+with)\s+(?:anyone|family|friends|police|lawyer)|strictly\s+confidential\s+(?:investigation|case)|national\s+secret(?:s|ive)?|don'?t\s+disconnect\s+(?:the\s+)?call|do\s+not\s+hang\s+up)\b/gi
    },
    {
      id: 'da-safe-account',
      category: 'arrest',
      severity: 'critical',
      weight: 30,
      title: 'Fake "safe / verification account" transfer',
      explanation: 'No real agency ever asks you to transfer money to a "safe", "escrow", "RBI verification", or "court clearance" account.',
      pattern: /\b((?:transfer|deposit|send|move).{0,40}(?:safe\s+account|verification\s+account|rbi\s+account|escrow\s+account|government\s+account|supreme\s+court\s+account|security\s+deposit)|asset\s+verification\s+(?:transfer|deposit)|refundable\s+verification\s+fee)\b/gi
    },
    {
      id: 'da-warrant',
      category: 'arrest',
      severity: 'high',
      weight: 18,
      title: 'Fake arrest warrant, FIR, or money laundering claim',
      explanation: 'Linking your Aadhaar/ID to an FIR, money laundering case, or imminent arrest warrant is a hallmark intimidation tactic.',
      pattern: /\b(arrest\s+warrant|non[- ]bailable\s+warrant|money\s+laundering|hawala\s+case|fir\s+(?:has\s+been\s+)?(?:filed|registered)|aadha?ar.{0,30}(?:linked|used|found).{0,30}(?:crime|laundering|illegal|drugs|account))\b/gi
    },

  // Also check explicit double extension lures in text (e.g. "invoice.pdf.exe")
    {
      id: 'mal-double-ext',
      category: 'malware',
      severity: 'critical',
      weight: 34,
      title: 'Deceptive double file extension',
      explanation: 'Files like "invoice.pdf.exe" or "invite.jpg.apk" disguise malware as ordinary documents or photos.',
      pattern: /\b[\w\-() ]{1,45}\.(?:pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp4)\.(?:apk|xapk|exe|msi|bat|scr|vbs|jar|ps1)\b/gi
    },
    // --- MALICIOUS APPLICATIONS ---
    {
      id: 'mal-apk-file',
      category: 'malware',
      severity: 'critical',
      weight: 30,
      title: 'Executable or Android APK file reference',
      explanation: 'Installing .apk, .exe, .bat, or .scr files sent via messaging apps bypasses app store security checks and can install spyware or banking trojans.',
      pattern: /\b[\w\-() ]{1,45}\.(?:apk|xapk|apks|exe|msi|bat|scr|vbs|jar|ps1)\b/gi
    },
    {
      id: 'mal-apk-lure',
      category: 'malware',
      severity: 'high',
      weight: 22,
      title: 'Known malicious APK lure theme',
      explanation: 'Attackers disguise Android trojans as wedding invitations, traffic e-challans, electricity bill apps, bank reward apps, or loan updates.',
      pattern: /\b((?:wedding\s+invit\w*|e[- ]?challan|traffic\s+challan|rto\s+challan|electricity\s+bill|pm\s+kisan|reward\s+points?|cashback\s+app|loan\s+app|kyc\s+update\s+app|support\s+app).{0,30}(?:apk|download|install|app)|install\s+(?:this|the)\s+(?:attached\s+)?app)\b/gi
    },
    {
      id: 'mal-sideload',
      category: 'malware',
      severity: 'critical',
      weight: 28,
      title: 'Sideloading / security bypass instruction',
      explanation: 'Instructions to allow "Unknown Sources", ignore warnings, or disable Play Protect directly expose your device to malware.',
      pattern: /\b(unknown\s+sources?|install\s+from\s+this\s+source|disable\s+(?:google\s+)?play\s*protect|turn\s+off\s+play\s*protect|install\s+anyway|sideload\w*|cracked\s+(?:app|apk)|mod\s+apk)\b/gi
    },
    {
      id: 'mal-remote',
      category: 'malware',
      severity: 'critical',
      weight: 26,
      title: 'Remote screen-sharing / access app request',
      explanation: 'Scammers ask you to install AnyDesk, TeamViewer, QuickSupport, or RustDesk to watch your screen, steal OTPs, or operate your banking app.',
      pattern: /\b(anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\s*share\s+app|remote\s+(?:access|support|desktop)\s+app|share\s+(?:your\s+)?(?:9[- ]digit|anydesk|teamviewer)\s+(?:code|id))\b/gi
    },
    {
      id: 'mal-permissions',
      category: 'malware',
      severity: 'high',
      weight: 18,
      title: 'High-risk Android permission prompt',
      explanation: 'Granting Accessibility, SMS reading, or Device Admin access to an unknown app lets malware intercept OTPs and hijack banking apps.',
      pattern: /\b(accessibility\s+(?:service|permission|settings)|device\s+admin(?:istrator)?|allow\s+sms\s+(?:read|access)|overlay\s+permission|display\s+over\s+other\s+apps|notification\s+access)\b/gi
    },

    // --- PHISHING & SOCIAL ENGINEERING ---
    {
      id: 'phish-urgency',
      category: 'phishing',
      severity: 'medium',
      weight: 14,
      title: 'Urgency & fear pressure',
      explanation: 'Scammers invent tight deadlines ("within 24 hours", "immediately") so you act before verifying.',
      pattern: /\b(urgent|immediately|act\s+now|within\s+(?:\d+\s+)?(?:hours?|mins?|minutes?)|expires?\s+(?:today|tonight|soon)|final\s+(?:warning|notice|reminder)|last\s+chance|tonight\s+at\s+\d)\b/gi
    },
    {
      id: 'phish-suspend',
      category: 'phishing',
      severity: 'high',
      weight: 17,
      title: 'Account suspension or service cut-off threat',
      explanation: 'Threatening to block your bank account, SIM card, or electricity tonight is a classic phishing trigger.',
      pattern: /\b((?:account|card|upi|sim|number|wallet|power|electricity|connection).{0,28}(?:suspend\w*|blocked?|deactivat\w*|frozen|disconnected?|terminated?|locked|closed)|will\s+be\s+(?:blocked|suspended|deactivated|disconnected|terminated))\b/gi
    },
    {
      id: 'phish-creds',
      category: 'phishing',
      severity: 'high',
      weight: 22,
      title: 'Credential, OTP, or banking secret request',
      explanation: 'Legitimate banks and agencies never ask you to send your OTP, CVV, UPI PIN, ATM PIN, or password via message or link.',
      pattern: /\b(share\s+(?:your\s+)?(?:otp|pin|cvv|password)|enter\s+(?:your\s+)?(?:otp|pin|cvv|card\s+number|password|mpin|upi\s+pin)|send\s+(?:your\s+)?(?:otp|code|password)|verify\s+(?:your\s+)?(?:password|pin|cvv|bank\s+details))\b/gi
    },
    {
      id: 'phish-kyc',
      category: 'phishing',
      severity: 'high',
      weight: 18,
      title: 'KYC / PAN / Aadhaar update lure',
      explanation: 'Fake KYC expiration messages push victims toward credential-harvesting websites or malicious APK downloads.',
      pattern: /\b((?:update|complete|verify|re-?verify|pending|expired?)\s+(?:your\s+)?(?:kyc|pan(?:\s+card)?|aadha?ar)|kyc\s+(?:update|verification|expired?|pending|suspended)|link\s+(?:your\s+)?pan\s+(?:card|immediately))\b/gi
    },
    {
      id: 'phish-reward',
      category: 'phishing',
      severity: 'medium',
      weight: 16,
      title: 'Too-good-to-be-true prize, refund, or job lure',
      explanation: 'Unexpected lottery wins, tax refunds, cashback claims, or high-pay part-time task jobs are common scam hooks.',
      pattern: /\b(congratulations.{0,25}(?:won|selected|winner)|claim\s+(?:your\s+)?(?:prize|reward|refund|cashback|bonus|voucher)|lottery\s+(?:winner|prize)|tax\s+refund\s+(?:pending|approved)|part[- ]?time\s+job.{0,30}(?:daily|per\s+day|earn|rs\.?|₹|\$)|guaranteed\s+returns?|double\s+your\s+money)\b/gi
    },
    {
      id: 'phish-payment',
      category: 'phishing',
      severity: 'high',
      weight: 19,
      title: 'Irreversible payment method request',
      explanation: 'Requests for gift cards, crypto transfers, wire transfers, or approving an unknown UPI collect request are red flags.',
      pattern: /\b(gift\s*cards?|bitcoin|usdt|crypto(?:currency)?\s+wallet|wire\s+transfer|western\s+union|processing\s+fee\s+to\s+(?:claim|release|withdraw)|approve\s+(?:the\s+)?(?:upi|collect)\s+request|scan\s+(?:this\s+)?qr\s+(?:code\s+)?to\s+receive)\b/gi
    },
    {
      id: 'phish-generic-greet',
      category: 'phishing',
      severity: 'low',
      weight: 7,
      title: 'Impersonal mass-message greeting',
      explanation: 'Official notices usually address you by name; generic greetings like "Dear Customer" are common in bulk phishing.',
      pattern: /\b(dear\s+(?:valued\s+)?(?:customer|user|account\s+holder|sir\s*\/\s*madam|member)|valued\s+customer)\b/gi
    },
    {
      id: 'phish-offplatform',
      category: 'phishing',
      severity: 'low',
      weight: 10,
      title: 'Push to move conversation off-platform',
      explanation: 'Scammers move targets to WhatsApp or Telegram where messages can be deleted and platform protections are weaker.',
      pattern: /\b(message\s+(?:us|me)\s+on\s+(?:whatsapp|telegram)|contact\s+(?:on\s+)?(?:whatsapp|telegram)|join\s+(?:our\s+)?(?:telegram|whatsapp)\s+group)\b/gi
    }
  ];

  // Utility: normalize visual leetspeak for brand typo detection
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

  // Levenshtein edit distance (small strings only)
  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 0; i < a.length; i++) {
      let cur = [i + 1];
      for (let j = 0; j < b.length; j++) {
        const cost = a[i] === b[j] ? 0 : 1;
        cur[j + 1] = Math.min(cur[j] + 1, prev[j + 1] + 1, prev[j] + cost);
      }
      for (let k = 0; k < cur.length; k++) prev[k] = cur[k];
    }
    return prev[b.length];
  }

  // Detect mixed non-ASCII homoglyphs (e.g. Cyrillic а/е/о/р/с/х)
  function hasHomoglyphs(host) {
    return /[^\x00-\x7F]/.test(host);
  }

  function isOfficialDomain(host, brand) {
    return brand.official.some(d => host === d || host.endsWith('.' + d));
  }

  function getRegisteredParts(host) {
    const clean = host.toLowerCase().replace(/\.$/, '');
    const labels = clean.split('.').filter(Boolean);
    if (labels.length < 2) return { subdomain: '', root: clean, tld: '', labels };

    // Handle common 2-part public suffixes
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

  // Defang URLs like hxxp://example[.]com/login
  function refang(raw) {
    return raw
      .replace(/^hxxps/i, 'https')
      .replace(/^hxxp/i, 'http')
      .replace(/\[\.\]/g, '.')
      .replace(/\(dot\)/gi, '.')
      .replace(/\[:\]/g, ':')
      .replace(/\[\/\]/g, '/');
  }

  // Extract URLs safely while preserving original text indices
  function extractUrls(text) {
    const urls = [];
    const seenRanges = [];

    const overlaps = (s, e) => seenRanges.some(([rs, re]) => s < re && e > rs);

    // 1. Explicit protocol URLs (including defanged hxxp:// and [.])
    const protoRe = /\b(?:https?|hxxps?|ftp)(?:\[:\]|:)\/\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])+/gi;
    let m;
    while ((m = protoRe.exec(text)) !== null) {
      const cleaned = m[0].replace(/[.,;!?]+$/, '');
      if (cleaned.length > 8) {
        urls.push({ raw: cleaned, start: m.index, end: m.index + cleaned.length });
        seenRanges.push([m.index, m.index + cleaned.length]);
      }
    }

    // 2. Bare domains or IPv4 URLs (supports defanged [.] )
    const bareRe = /\b(?:(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+[a-z]{2,15})(?::\d{2,5})?(?:\/(?:(?:\[\.\]|\[:\]|\[\/\])|[^\s<>"')\]}])*)?/gi;
    while ((m = bareRe.exec(text)) !== null) {
      const start = m.index;
      // Skip if preceded by '@' (email address) or alphanumeric/hyphen/slash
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

      // Avoid treating filenames like "invoice.apk" or "e.g" as URLs
      const fileExts = new Set(['apk', 'exe', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'gif', 'txt', 'csv', 'mp4', 'mp3', 'zip', 'rar', 'msi', 'bat', 'scr', 'vbs', 'jar']);
      if (!isIpv4 && fileExts.has(tld) && !cleaned.includes('/')) continue;
      if (!isIpv4 && !KNOWN_COMMON_TLDS.has(tld) && !cleaned.includes('/')) continue;
      if (isIpv4 && parts.some(n => Number(n) > 255)) continue;
      // Avoid matching decimal versions or short tokens like "vs.in"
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

    // 1. Defanged indicator (just informational if user pasted safe defanged text)
    const wasHttp = /^http:\/\//i.test(normalized);
    if (wasHttp) {
      addFlag(
        'Unencrypted HTTP link',
        'medium',
        10,
        'Uses http:// instead of https://. Genuine banks and login portals always encrypt traffic with HTTPS.',
        'protocol'
      );
    }

    // 2. '@' credential/redirect trick
    if (parsed.username || rawUrl.includes('@')) {
      addFlag(
        '"@" symbol URL masking trick',
        'critical',
        34,
        'Everything before "@" is ignored by browsers as a fake username — you actually get sent to the domain after "@".',
        'subdomain'
      );
    }

    // 3. Raw IP address host
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || /^\[?[0-9a-f:]+\]?$/i.test(hostname) && hostname.includes(':')) {
      addFlag(
        'Raw IP address instead of domain',
        'high',
        26,
        'Legitimate companies rarely ask customers to log in via a raw numeric IP address.',
        'root'
      );
    }

    // 4. Punycode or Unicode homoglyphs
    if (hostname.includes('xn--') || hasHomoglyphs(rawUrl)) {
      addFlag(
        'Lookalike / Punycode homoglyph domain',
        'critical',
        32,
        'Contains hidden internationalized characters (xn-- or non-ASCII letters) used to visually imitate a trusted website.',
        'root'
      );
    }

    // 5. Shortened URL
    if (SHORTENERS.has(hostname) || SHORTENERS.has(root)) {
      addFlag(
        'Shortened URL hides true destination',
        'medium',
        16,
        'Link shorteners mask where the click actually takes you. Avoid opening shortened links from unexpected messages.',
        'root'
      );
    }

    // 6. Risky TLD
    if (RISKY_TLDS.has(tld)) {
      addFlag(
        `High-risk domain extension (.${tld})`,
        'medium',
        14,
        `The .${tld} TLD is cheap and frequently abused for temporary phishing and malware campaigns.`,
        'root'
      );
    }

    // 7. Brand impersonation / typosquatting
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
        kw.length >= 3 && new RegExp(`(?:^|[^a-z0-9])${kw}(?:[^a-z0-9]|$)`).test(hostNoDots) ||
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

    // 8. Excessive subdomains
    const labelCount = hostname.split('.').filter(Boolean).length;
    if (labelCount >= 4 && !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
      addFlag(
        'Excessive subdomains',
        'medium',
        12,
        `Uses ${labelCount} domain levels. Attackers stack familiar names in front of their real domain (${root}).`,
        'subdomain'
      );
    }

    // 9. Hyphen-heavy or digit-heavy domain (skip punycode prefix xn--)
    if (sld && !sld.startsWith('xn--') && (sld.split('-').length - 1) >= 2) {
      addFlag(
        'Multiple hyphens in domain name',
        'low',
        8,
        'Hyphen-stuffed domains (like secure-bank-verify-login) are commonly used for disposable phishing pages.',
        'root'
      );
    } else if (!brandHit && sld && /\d{4,}/.test(sld)) {
      addFlag(
        'Random numbers inside domain name',
        'low',
        8,
        'Long numeric sequences in a root domain often indicate auto-generated scam infrastructure.',
        'root'
      );
    }

    // 10. Non-standard port
    if (parsed.port && !['80', '443'].includes(parsed.port)) {
      addFlag(
        `Non-standard port (:${parsed.port})`,
        'medium',
        14,
        'Standard public websites serve on ports 80/443. Custom ports are often tied to temporary scam servers.',
        'root'
      );
    }

    // 11. Executable / APK download or double extension
    if (/\.(?:apk|xapk|exe|msi|bat|scr|vbs|jar|ps1)(?:$|\?|#)/i.test(fullPath)) {
      addFlag(
        'Direct app/executable download link',
        'critical',
        32,
        'Link points directly to an installable APK or executable file that can compromise your device.',
        'path'
      );
    } else if (/\.(?:pdf|doc|docx|jpg|png|txt)\.(?:exe|apk|bat|scr|zip)/i.test(fullPath)) {
      addFlag(
        'Deceptive double file extension',
        'critical',
        34,
        'File pretends to be a harmless document/image while actually ending in an executable format.',
        'path'
      );
    }

    // 12. Suspicious path keywords on non-obvious domains
    const pathMatch = fullPath.match(/(?:login|signin|sign-in|verify|verification|kyc|update-?account|password|reset-?pin|otp|refund|claim|unlock|suspend|secure|netbanking|reward)/gi);
    if (pathMatch && (score > 0 || wasHttp)) {
      const uniqueWords = [...new Set(pathMatch.map(w => w.toLowerCase()))].slice(0, 3).join(', ');
      addFlag(
        'Sensitive action keyword in URL path',
        'medium',
        9,
        `Path requests high-sensitivity action (${uniqueWords}) combined with other suspicious URL signals.`,
        'path'
      );
    }

    // 13. Very long obfuscated URL
    if (rawUrl.length > 105) {
      addFlag(
        'Unusually long URL',
        'low',
        6,
        'Very long links are often used to push the suspicious domain out of view on mobile screens.',
        'path'
      );
    }

    return {
      raw: rawUrl,
      normalized,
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

  function buildActions(score, categoryScores, hasUrl) {
    const actions = [];
    if (categoryScores.arrest > 0) {
      actions.push('<strong>Hang up / stop replying immediately.</strong> Police, CBI, ED, Customs, and courts never conduct arrests or interrogations over video calls.');
      actions.push('<strong>Never transfer money</strong> to any "safe", "RBI", or "verification" account. Tell a trusted family member right away.');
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
      actions.push('<strong>Block and report the sender</strong> inside the app and preserve screenshots before deleting. In India, report fraud at <code>1930</code> or <code>cybercrime.gov.in</code>.');
    }
    if (actions.length === 0) {
      actions.push('No strong scam patterns were detected, though <strong>you should still verify</strong> unexpected requests for money, links, or personal info through a known official channel.');
      actions.push('Check the sender address carefully — subtle spoofing can slip past automated keyword checks.');
    }
    return actions;
  }

  function analyze(rawText) {
    const text = (rawText || '').trim();
    if (!text) {
      return null;
    }

    const findings = [];
    const highlights = []; // { start, end, category, title, weight }
    const categoryRaw = { phishing: 0, url: 0, arrest: 0, malware: 0 };

    // 1. Inspect URLs
    const extractedUrls = extractUrls(text);
    const inspectedUrls = extractedUrls.map(u => {
      const info = inspectUrl(u.raw);
      // Add URL highlights when risky (or even neutral if suspicious overall later)
      if (info.flags.length > 0) {
        highlights.push({
          start: u.start,
          end: u.end,
          category: 'url',
          title: info.flags.map(f => f.title).join(' • '),
          weight: info.score
        });
      }
      // Surface each flag as a finding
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

    // 2. Inspect text rules (avoid matching inside URLs only if purely URL rule noise; actually allow malware/apk in URL too)
    for (const rule of RULES) {
      rule.pattern.lastIndex = 0;
      const matches = [];
      let m;
      while ((m = rule.pattern.exec(text)) !== null) {
        matches.push({ text: m[0], start: m.index, end: m.index + m[0].length });
        if (matches.length >= 6) break;
      }
      if (matches.length === 0) continue;

      // Highlight up to 3 matches per rule
      matches.slice(0, 3).forEach(hit => {
        highlights.push({
          start: hit.start,
          end: hit.end,
          category: rule.category,
          title: rule.title,
          weight: rule.weight
        });
      });

      // Slight diminishing return if same rule fires multiple times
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

    // Cap each category
    const categoryScores = {
      phishing: Math.min(CATEGORY_META.phishing.cap, categoryRaw.phishing),
      url: Math.min(CATEGORY_META.url.cap, categoryRaw.url),
      arrest: Math.min(CATEGORY_META.arrest.cap, categoryRaw.arrest),
      malware: Math.min(CATEGORY_META.malware.cap, categoryRaw.malware)
    };

    // Combine scores with synergy bonus when multiple attack vectors appear together
    const activeCats = Object.values(categoryScores).filter(v => v >= 12).length;
    const synergy = activeCats >= 3 ? 14 : activeCats === 2 ? 8 : 0;
    let totalScore = categoryScores.phishing + categoryScores.url + categoryScores.arrest + categoryScores.malware + synergy;

    // Critical floor guards for unmistakable scam scripts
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

    totalScore = Math.max(0, Math.min(100, Math.round(totalScore)));

    // Sort findings by weight desc
    findings.sort((a, b) => b.weight - a.weight);

    // Risk level band
    let level, label, verdict, summary;
    if (totalScore >= 75) {
      level = 'critical';
      label = 'Critical Risk';
      verdict = 'Likely active scam or malware attempt';
      summary = 'Multiple severe threat indicators matched known scam scripts or deceptive link techniques. Do not engage, click, pay, or install anything.';
    } else if (totalScore >= 50) {
      level = 'high';
      label = 'High Risk';
      verdict = 'Strong signs of phishing or fraud';
      summary = 'This content combines risky patterns commonly seen in credential theft, digital arrest threats, or malicious app lures.';
    } else if (totalScore >= 25) {
      level = 'medium';
      label = 'Suspicious';
      verdict = 'Proceed with caution and verify independently';
      summary = 'Some warning signs were found. Do not trust the message or link until you confirm it through an official channel.';
    } else {
      level = 'low';
      label = 'Low Risk';
      verdict = 'Few or no strong threat indicators found';
      summary = 'No major phishing, digital arrest, or malware signatures were triggered. Stay vigilant — automated checks cannot catch every new scam.';
    }

    return {
      text,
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
      actions: buildActions(totalScore, categoryScores, inspectedUrls.length > 0),
      timestamp: new Date().toISOString()
    };
  }

  global.ThreatAnalyzer = { analyze, CATEGORY_META, refang };
})(window);
