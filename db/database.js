/**
 * ShieldCheck SQLite Database Layer (node:sqlite built-in, zero npm dependencies)
 * Manages schema initialization, WAL mode, password/token crypto, and initial seed data.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || !storedHash.includes(':')) {
    return false;
  }
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  try {
    const derived = crypto.scryptSync(String(password), salt, 64);
    const keyBuf = Buffer.from(keyHex, 'hex');
    if (derived.length !== keyBuf.length) return false;
    return crypto.timingSafeEqual(derived, keyBuf);
  } catch {
    return false;
  }
}

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

const DEFAULT_RULES = [
  // --- Digital Arrest ---
  {
    rule_key: 'da-explicit',
    category: 'arrest',
    severity: 'critical',
    weight: 42,
    title: 'Explicit "Digital Arrest" threat',
    explanation: 'No law enforcement agency in the world can arrest or detain you over a phone call, Skype, or WhatsApp video call.',
    pattern: '\\b(digital(?:ly)?\\s+arrest(?:ed)?|virtual\\s+arrest|under\\s+house\\s+arrest\\s+(?:via|on|over)\\s+(?:call|video|skype|zoom))\\b'
  },
  {
    rule_key: 'da-agency',
    category: 'arrest',
    severity: 'high',
    weight: 16,
    title: 'Law enforcement or regulatory impersonation',
    explanation: 'Scammers impersonate agencies like CBI, ED, NCB, Cyber Cell, Customs, or courts to trigger panic and force compliance.',
    pattern: '\\b(cbi\\s+officer|enforcement\\s+directorate|narcotics\\s+(?:control\\s+)?bureau|\\bncb\\b|cyber\\s*(?:crime\\s*)?cell|crime\\s+branch|mumbai\\s+police|delhi\\s+police|supreme\\s+court\\s+(?:notice|order|warrant)|high\\s+court\\s+warrant|rbi\\s+(?:official|clearance|verification)|customs\\s+(?:officer|department|seized))\\b'
  },
  {
    rule_key: 'da-parcel',
    category: 'arrest',
    severity: 'high',
    weight: 22,
    title: 'Seized parcel / contraband accusation',
    explanation: 'A classic opening script claims a FedEx/DHL courier in your name contained drugs, fake passports, or illegal items.',
    pattern: '\\b((?:fedex|dhl|bluedart|courier|parcel|package).{0,45}(?:seized|intercepted|held|detained|drugs|mdma|cocaine|narcotics|illegal|contraband|passport|customs))\\b'
  },
  {
    rule_key: 'da-video-interrogate',
    category: 'arrest',
    severity: 'critical',
    weight: 24,
    title: 'Forced video-call interrogation',
    explanation: 'Scammers isolate victims on Skype, WhatsApp Video, or Zoom to simulate a fake police station or courtroom.',
    pattern: '\\b((?:skype|whatsapp\\s+video|zoom|video\\s+call).{0,40}(?:statement|interrogat\\w*|investigation|appear|clearance|stay\\s+on|do\\s+not\\s+leave|camera\\s+on)|stay\\s+on\\s+(?:the\\s+)?(?:video\\s+)?call|keep\\s+your\\s+camera\\s+on|appear\\s+before\\s+(?:the\\s+)?(?:magistrate|court|officer)\\s+(?:online|on\\s+video))\\b'
  },
  {
    rule_key: 'da-secrecy',
    category: 'arrest',
    severity: 'high',
    weight: 22,
    title: 'Isolation & secrecy coercion',
    explanation: 'Demanding that you tell no one or stay silent is designed to stop family or friends from warning you it is a scam.',
    pattern: "\\b(do\\s+not\\s+(?:inform|tell|contact|share\\s+with)\\s+(?:anyone|family|friends|police|lawyer)|strictly\\s+confidential\\s+(?:investigation|case)|national\\s+secret(?:s|ive)?|don'?t\\s+disconnect\\s+(?:the\\s+)?call|do\\s+not\\s+hang\\s+up)\\b"
  },
  {
    rule_key: 'da-safe-account',
    category: 'arrest',
    severity: 'critical',
    weight: 30,
    title: 'Fake "safe / verification account" transfer',
    explanation: 'No real agency ever asks you to transfer money to a "safe", "escrow", "RBI verification", or "court clearance" account.',
    pattern: '\\b((?:transfer|deposit|send|move).{0,40}(?:safe\\s+account|verification\\s+account|rbi\\s+account|escrow\\s+account|government\\s+account|supreme\\s+court\\s+account|security\\s+deposit)|asset\\s+verification\\s+(?:transfer|deposit)|refundable\\s+verification\\s+fee)\\b'
  },
  {
    rule_key: 'da-warrant',
    category: 'arrest',
    severity: 'high',
    weight: 18,
    title: 'Fake arrest warrant, FIR, or money laundering claim',
    explanation: 'Linking your Aadhaar/ID to an FIR, money laundering case, or imminent arrest warrant is a hallmark intimidation tactic.',
    pattern: '\\b(arrest\\s+warrant|non[- ]bailable\\s+warrant|money\\s+laundering|hawala\\s+case|fir\\s+(?:has\\s+been\\s+)?(?:filed|registered)|aadha?ar.{0,30}(?:linked|used|found).{0,30}(?:crime|laundering|illegal|drugs|account))\\b'
  },

  // --- Malicious Applications ---
  {
    rule_key: 'mal-double-ext',
    category: 'malware',
    severity: 'critical',
    weight: 34,
    title: 'Deceptive double file extension',
    explanation: 'Files like "invoice.pdf.exe" or "invite.jpg.apk" disguise malware as ordinary documents or photos.',
    pattern: '\\b[\\w\\-() ]{1,45}\\.(?:pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp4)\\.(?:apk|xapk|exe|msi|bat|scr|vbs|jar|ps1)\\b'
  },
  {
    rule_key: 'mal-apk-file',
    category: 'malware',
    severity: 'critical',
    weight: 30,
    title: 'Executable or Android APK file reference',
    explanation: 'Installing .apk, .exe, .bat, or .scr files sent via messaging apps bypasses app store security checks and can install spyware or banking trojans.',
    pattern: '\\b[\\w\\-() ]{1,45}\\.(?:apk|xapk|apks|exe|msi|bat|scr|vbs|jar|ps1)\\b'
  },
  {
    rule_key: 'mal-apk-lure',
    category: 'malware',
    severity: 'high',
    weight: 22,
    title: 'Known malicious APK lure theme',
    explanation: 'Attackers disguise Android trojans as wedding invitations, traffic e-challans, electricity bill apps, bank reward apps, or loan updates.',
    pattern: '\\b((?:wedding\\s+invit\\w*|e[- ]?challan|traffic\\s+challan|rto\\s+challan|electricity\\s+bill|pm\\s+kisan|reward\\s+points?|cashback\\s+app|loan\\s+app|kyc\\s+update\\s+app|support\\s+app).{0,30}(?:apk|download|install|app)|install\\s+(?:this|the)\\s+(?:attached\\s+)?app)\\b'
  },
  {
    rule_key: 'mal-sideload',
    category: 'malware',
    severity: 'critical',
    weight: 28,
    title: 'Sideloading / security bypass instruction',
    explanation: 'Instructions to allow "Unknown Sources", ignore warnings, or disable Play Protect directly expose your device to malware.',
    pattern: '\\b(unknown\\s+sources?|install\\s+from\\s+this\\s+source|disable\\s+(?:google\\s+)?play\\s*protect|turn\\s+off\\s+play\\s*protect|install\\s+anyway|sideload\\w*|cracked\\s+(?:app|apk)|mod\\s+apk)\\b'
  },
  {
    rule_key: 'mal-remote',
    category: 'malware',
    severity: 'critical',
    weight: 26,
    title: 'Remote screen-sharing / access app request',
    explanation: 'Scammers ask you to install AnyDesk, TeamViewer, QuickSupport, or RustDesk to watch your screen, steal OTPs, or operate your banking app.',
    pattern: '\\b(anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\\s*share\\s+app|remote\\s+(?:access|support|desktop)\\s+app|share\\s+(?:your\\s+)?(?:9[- ]digit|anydesk|teamviewer)\\s+(?:code|id))\\b'
  },
  {
    rule_key: 'mal-permissions',
    category: 'malware',
    severity: 'high',
    weight: 18,
    title: 'High-risk Android permission prompt',
    explanation: 'Granting Accessibility, SMS reading, or Device Admin access to an unknown app lets malware intercept OTPs and hijack banking apps.',
    pattern: '\\b(accessibility\\s+(?:service|permission|settings)|device\\s+admin(?:istrator)?|allow\\s+sms\\s+(?:read|access)|overlay\\s+permission|display\\s+over\\s+other\\s+apps|notification\\s+access)\\b'
  },

  // --- Phishing & Social Engineering ---
  {
    rule_key: 'phish-urgency',
    category: 'phishing',
    severity: 'medium',
    weight: 14,
    title: 'Urgency & fear pressure',
    explanation: 'Scammers invent tight deadlines ("within 24 hours", "immediately") so you act before verifying.',
    pattern: '\\b(urgent|immediately|act\\s+now|within\\s+(?:\\d+\\s+)?(?:hours?|mins?|minutes?)|expires?\\s+(?:today|tonight|soon)|final\\s+(?:warning|notice|reminder)|last\\s+chance|tonight\\s+at\\s+\\d)\\b'
  },
  {
    rule_key: 'phish-suspend',
    category: 'phishing',
    severity: 'high',
    weight: 17,
    title: 'Account suspension or service cut-off threat',
    explanation: 'Threatening to block your bank account, SIM card, or electricity tonight is a classic phishing trigger.',
    pattern: '\\b((?:account|card|upi|sim|number|wallet|power|electricity|connection).{0,28}(?:suspend\\w*|blocked?|deactivat\\w*|frozen|disconnected?|terminated?|locked|closed)|will\\s+be\\s+(?:blocked|suspended|deactivated|disconnected|terminated))\\b'
  },
  {
    rule_key: 'phish-creds',
    category: 'phishing',
    severity: 'high',
    weight: 22,
    title: 'Credential, OTP, or banking secret request',
    explanation: 'Legitimate banks and agencies never ask you to send your OTP, CVV, UPI PIN, ATM PIN, or password via message or link.',
    pattern: '\\b(share\\s+(?:your\\s+)?(?:otp|pin|cvv|password)|enter\\s+(?:your\\s+)?(?:otp|pin|cvv|card\\s+number|password|mpin|upi\\s+pin)|send\\s+(?:your\\s+)?(?:otp|code|password)|verify\\s+(?:your\\s+)?(?:password|pin|cvv|otp|bank\\s+details))\\b'
  },
  {
    rule_key: 'phish-kyc',
    category: 'phishing',
    severity: 'high',
    weight: 18,
    title: 'KYC / PAN / Aadhaar update lure',
    explanation: 'Fake KYC expiration messages push victims toward credential-harvesting websites or malicious APK downloads.',
    pattern: '\\b((?:update|complete|verify|re-?verify|pending|expired?)\\s+(?:your\\s+)?(?:kyc|pan(?:\\s+card)?|aadha?ar)|kyc\\s+(?:update|verification|expired?|pending|suspended)|link\\s+(?:your\\s+)?pan\\s+(?:card|immediately))\\b'
  },
  {
    rule_key: 'phish-reward',
    category: 'phishing',
    severity: 'medium',
    weight: 16,
    title: 'Too-good-to-be-true prize, refund, or job lure',
    explanation: 'Unexpected lottery wins, tax refunds, cashback claims, or high-pay part-time task jobs are common scam hooks.',
    pattern: '\\b(congratulations.{0,25}(?:won|selected|winner)|claim\\s+(?:your\\s+)?(?:prize|reward|refund|cashback|bonus|voucher)|lottery\\s+(?:winner|prize)|tax\\s+refund\\s+(?:pending|approved)|part[- ]?time\\s+job.{0,30}(?:daily|per\\s+day|earn|rs\\.?|₹|\\$)|guaranteed\\s+returns?|double\\s+your\\s+money)\\b'
  },
  {
    rule_key: 'phish-payment',
    category: 'phishing',
    severity: 'high',
    weight: 19,
    title: 'Irreversible payment method request',
    explanation: 'Requests for gift cards, crypto transfers, wire transfers, or approving an unknown UPI collect request are red flags.',
    pattern: '\\b(gift\\s*cards?|bitcoin|usdt|crypto(?:currency)?\\s+wallet|wire\\s+transfer|western\\s+union|processing\\s+fee\\s+to\\s+(?:claim|release|withdraw)|approve\\s+(?:the\\s+)?(?:upi|collect)\\s+request|scan\\s+(?:this\\s+)?qr\\s+(?:code\\s+)?to\\s+receive)\\b'
  },
  {
    rule_key: 'phish-generic-greet',
    category: 'phishing',
    severity: 'low',
    weight: 7,
    title: 'Impersonal mass-message greeting',
    explanation: 'Official notices usually address you by name; generic greetings like "Dear Customer" are common in bulk phishing.',
    pattern: '\\b(dear\\s+(?:valued\\s+)?(?:customer|user|account\\s+holder|sir\\s*\\/\\s*madam|member)|valued\\s+customer)\\b'
  },
  {
    rule_key: 'phish-offplatform',
    category: 'phishing',
    severity: 'low',
    weight: 10,
    title: 'Push to move conversation off-platform',
    explanation: 'Scammers move targets to WhatsApp or Telegram where messages can be deleted and platform protections are weaker.',
    pattern: '\\b(message\\s+(?:us|me)\\s+on\\s+(?:whatsapp|telegram)|contact\\s+(?:hr\\s+)?(?:on\\s+)?(?:whatsapp|telegram)|join\\s+(?:our\\s+)?(?:telegram|whatsapp)\\s+group)\\b'
  },

  // --- Campus Hub: Internship & Placement ---
  {
    rule_key: 'int-no-interview',
    category: 'internship',
    severity: 'high',
    weight: 26,
    title: 'Direct selection without interview',
    explanation: 'Genuine employers and internships evaluate candidates through interviews or assessments before sending offers.',
    pattern: '\\b(selected\\s+directly|no\\s+interview|without\\s+(?:any\\s+)?interview|direct\\s+(?:offer|selection|joining))\\b'
  },
  {
    rule_key: 'int-fee',
    category: 'internship',
    severity: 'critical',
    weight: 34,
    title: 'Upfront internship / placement fee demand',
    explanation: 'Real companies never charge refundable registration fees, laptop security deposits, or training fees to hire interns.',
    pattern: '\\b((?:pay|deposit|transfer).{0,35}(?:registration|laptop|training|security|kit|onboarding|id\\s+card|slot)\\s*(?:fee|deposit|charge)?|refundable\\s+(?:registration|laptop|security)\\s+fee|lock\\s+your\\s+slot)\\b'
  },
  {
    rule_key: 'int-id-before-join',
    category: 'internship',
    severity: 'high',
    weight: 18,
    title: 'Sensitive ID or bank details requested prematurely',
    explanation: 'Asking for Aadhaar, PAN, or bank details before a verified interview and formal offer letter risks identity theft.',
    pattern: '\\b(submit.{0,30}(?:aadha?ar|pan|bank\\s+details).{0,25}before\\s+joining|send\\s+(?:your\\s+)?aadha?ar\\s+(?:and|&)\\s+bank)\\b'
  },

  // --- Campus Hub: Scholarship ---
  {
    rule_key: 'sch-fee',
    category: 'scholarship',
    severity: 'critical',
    weight: 34,
    title: 'Upfront scholarship processing fee',
    explanation: 'Legitimate government and university scholarships never charge a fee or ask for an OTP to credit award funds.',
    pattern: '\\b((?:processing|application|release|verification)\\s+fee.{0,35}scholarship|scholarship.{0,35}(?:processing|registration|claim)\\s+fee|pay\\s+(?:₹|rs\\.?|\\$)\\s*\\d+.{0,30}(?:processing|claim|credit))\\b'
  },
  {
    rule_key: 'sch-preapproved',
    category: 'scholarship',
    severity: 'high',
    weight: 22,
    title: 'Pre-approved / limited-quota scholarship lure',
    explanation: 'Official scholarships publish transparent eligibility lists on verified portals (e.g., scholarships.gov.in) rather than random SMS quotas.',
    pattern: '\\b(pre[- ]?approved\\s+(?:for\\s+)?(?:the\\s+)?(?:pm\\s+)?(?:student|laptop|national)?\\s*scholarship|limited\\s+quota.{0,30}claim|pm\\s+student\\s+laptop|free\\s+laptop\\s+scholarship)\\b'
  },

  // --- Campus Hub: Fake College Notice ---
  {
    rule_key: 'not-debar',
    category: 'notice',
    severity: 'high',
    weight: 24,
    title: 'Exam debarment or hall-ticket threat',
    explanation: 'Fake college notices threaten immediate exam cancellation or hall-ticket suspension to force panicked UPI payments.',
    pattern: '\\b(hall\\s*ticket\\s+(?:will\\s+be\\s+)?cancelled|debarred\\s+from\\s+exams?|attendance\\s+fine|grace\\s+marks\\s+form|controller\\s+of\\s+examinations.{0,40}cancelled)\\b'
  },
  {
    rule_key: 'not-personal-upi',
    category: 'notice',
    severity: 'critical',
    weight: 30,
    title: 'Personal UPI ID for official fee payment',
    explanation: 'Colleges collect fines and tuition through official portals or verified institutional accounts — never a personal UPI handle.',
    pattern: '\\b(personal\\s+upi|[a-z0-9._-]+@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|paytm|axl))\\b'
  },
  {
    rule_key: 'not-no-hod',
    category: 'notice',
    severity: 'high',
    weight: 20,
    title: 'Discouraging verification with college authorities',
    explanation: 'Telling students not to contact the HOD, admin office, or faculty is a major red flag for impersonation scams.',
    pattern: '\\b(do\\s+not\\s+(?:call|contact|inform|ask)\\s+(?:the\\s+)?(?:hod|dean|principal|faculty|exam\\s+cell|office))\\b'
  },

  // --- Campus Hub: QR & UPI Traps ---
  {
    rule_key: 'qr-receive-trap',
    category: 'qr',
    severity: 'critical',
    weight: 35,
    title: 'QR / UPI "scan to receive" trap',
    explanation: 'Scanning a payment QR code or entering your UPI PIN only SENDS money — you never scan or enter a PIN to receive a refund.',
    pattern: '\\b(scan\\s+(?:this\\s+)?qr\\s+to\\s+receive|upi\\s+pin\\s+to\\s+receive|enter\\s+(?:your\\s+)?pin\\s+to\\s+(?:get|receive|credit)|receive\\s+(?:refund|cashback)\\s+via\\s+qr)\\b'
  }
];

const DEFAULT_INDICATORS = [
  { indicator_type: 'domain', value: 'sbi-kyc-update-secure.xyz', reputation: 'malicious', category: 'phishing', notes: 'Known SBI KYC phishing lookalike domain', source: 'seed' },
  { indicator_type: 'domain', value: 'paypa1-secure.top', reputation: 'malicious', category: 'url', notes: 'Typosquatted PayPal credential harvester', source: 'seed' },
  { indicator_type: 'domain', value: 'pm-scholarship-claim.top', reputation: 'malicious', category: 'scholarship', notes: 'Fake government scholarship fee trap', source: 'seed' },
  { indicator_type: 'domain', value: 'internship-offer-india.xyz', reputation: 'malicious', category: 'internship', notes: 'Fake internship registration fee scam', source: 'seed' },
  { indicator_type: 'domain', value: 'verify-student.xyz', reputation: 'malicious', category: 'notice', notes: 'Fake college attendance portal', source: 'seed' },
  { indicator_type: 'domain', value: 'bill-update-power.xyz', reputation: 'malicious', category: 'phishing', notes: 'Fake electricity bill disconnection link', source: 'seed' },
  { indicator_type: 'domain', value: 'onlinesbi.sbi', reputation: 'safe', category: 'url', notes: 'Official State Bank of India banking domain', source: 'seed' },
  { indicator_type: 'domain', value: 'scholarships.gov.in', reputation: 'safe', category: 'scholarship', notes: 'Official National Scholarship Portal (India)', source: 'seed' },
  { indicator_type: 'domain', value: 'cybercrime.gov.in', reputation: 'safe', category: 'arrest', notes: 'Official National Cyber Crime Reporting Portal', source: 'seed' },
  { indicator_type: 'domain', value: 'uidai.gov.in', reputation: 'safe', category: 'phishing', notes: 'Official UIDAI / Aadhaar portal', source: 'seed' },
  { indicator_type: 'keyword', value: 'digital arrest', reputation: 'malicious', category: 'arrest', notes: 'Core extortion phrase used in fake police video-call scams', source: 'seed' },
  { indicator_type: 'keyword', value: 'refunddesk99@ybl', reputation: 'malicious', category: 'qr', notes: 'Reported fraudulent UPI refund handle', source: 'seed' }
];

const DEFAULT_QUIZ = [
  {
    channel: 'WhatsApp Message',
    sample_text: 'Hi! Sending you our wedding invite. Kindly open the attached file to check the venue map and timings: Marriage_Card_Final.apk',
    options: ['Safe Message', 'Malicious App Scam', 'Phishing Refund', 'Legitimate Invite'],
    correct_index: 1,
    explanation: 'A real wedding invitation is a photo (JPG/PNG) or PDF — NEVER an .apk file. Installing an APK from WhatsApp can silently install a banking trojan that steals OTPs and spreads to your contacts.'
  },
  {
    channel: 'Phone Call Transcript',
    sample_text: '"This is Inspector Verma from Mumbai Cyber Cell. Your Aadhaar is linked to a money laundering account. Stay on this Skype video call — you are under digital arrest. Do not tell your family until you transfer ₹2 lakh to the RBI verification account."',
    options: ['Routine Police Check', 'Bank Fraud Alert', 'Digital Arrest Scam', 'Legitimate Court Order'],
    correct_index: 2,
    explanation: 'Law enforcement never conducts "digital arrests" over video calls, never forbids talking to family, and never asks you to transfer money to a "verification account". Hang up immediately.'
  },
  {
    channel: 'SMS Link Check',
    sample_text: 'Dear User, your electricity connection will be cut tonight at 9:30 PM due to unpaid bill. Pay now: http://bill-update-power.xyz/pay',
    options: ['Official Utility Notice', 'Phishing / Smishing', 'Safe Reminder', 'Software Update'],
    correct_index: 1,
    explanation: 'It combines urgency ("cut tonight at 9:30 PM"), an unencrypted http:// link, and a high-risk .xyz domain unrelated to any real electricity provider.'
  },
  {
    channel: 'Email URL Check',
    sample_text: 'Verify your account security settings at: https://www.onlinesbi.sbi/personal/home.html',
    options: ['Fake Lookalike URL', 'Malicious APK Link', 'Digital Arrest Trap', 'Likely Legitimate Official Domain'],
    correct_index: 3,
    explanation: 'Uses HTTPS and ends directly at the official root domain onlinesbi.sbi before the first single "/". Still, typing the address manually is always the safest habit.'
  },
  {
    channel: 'Support Call Script',
    sample_text: '"Sir, to process your ₹4,500 cashback refund, please download QuickSupport from the Play Store, read me the 9-digit ID, and type your UPI PIN to receive the amount."',
    options: ['Normal Refund Process', 'Remote Access + UPI Scam', 'Safe Bank Helpdesk', 'KYC Renewal'],
    correct_index: 1,
    explanation: 'Two huge red flags: (1) asking for remote screen-sharing access (QuickSupport/AnyDesk), and (2) asking for your UPI PIN — you NEVER enter your PIN to receive money.'
  },
  {
    channel: 'Browser Address Bar',
    sample_text: 'https://www.google.com.security-check@g00gle-verify.top/account/login',
    options: ['Official Google Page', 'Safe Cloud Redirect', 'Deceptive Spoofed URL', 'Government Portal'],
    correct_index: 2,
    explanation: 'Everything before "@" is ignored as a fake username, and the real host uses zeros ("g00gle") on a .top domain. Never enter credentials on such a page.'
  }
];

const DEFAULT_CHALLENGES = [
  {
    title: 'Midnight Exam Fine Notice',
    category: 'notice',
    difficulty: 'Easy',
    xp_points: 100,
    channel: 'WhatsApp Forward',
    scenario_text: '"URGENT: Controller of Examinations — Your hall ticket will be cancelled tonight unless you pay ₹1,200 attendance fine to examcell.ramesh@okaxis. Do not call the HOD."',
    hint: 'Check who owns the UPI ID and why it warns you not to talk to your HOD.',
    options: [
      'Pay immediately so the hall ticket is safe',
      'Ignore it completely and share with friends as a joke',
      'Do NOT pay; verify directly with the HOD/official college portal and report the scam',
      'Reply asking for a discount on the fine'
    ],
    correct_index: 2,
    explanation: 'Official college fines never go to personal UPI handles and never forbid checking with faculty.'
  },
  {
    title: 'No-Interview WFH Internship',
    category: 'internship',
    difficulty: 'Easy',
    xp_points: 100,
    channel: 'Email',
    scenario_text: 'From hr.placement2026@gmail.com: "Congratulations! Direct selection (no interview) for ₹65,000/month WFH internship. Pay ₹1,999 refundable laptop deposit within 4 hours to lock your slot."',
    hint: 'Look at the sender email domain and the upfront deposit demand.',
    options: [
      'Pay ₹1,999 since it says "refundable"',
      'Send Aadhaar and PAN first to confirm legitimacy',
      'Flag as a fake internship scam — legitimate employers do not charge onboarding deposits',
      'Forward your resume and UPI PIN'
    ],
    correct_index: 2,
    explanation: 'Free Gmail HR addresses, zero interview, tight urgency, and refundable laptop/registration fees are textbook fake internship traps.'
  },
  {
    title: 'Hostel Mess Refund QR Code',
    category: 'qr',
    difficulty: 'Medium',
    xp_points: 120,
    channel: 'Telegram DM',
    scenario_text: 'A stranger claiming to be from Hostel Accounts sends a QR code: "Scan this QR and enter your UPI PIN to receive your ₹3,500 mess deposit refund."',
    hint: 'Remember the golden rule of UPI QR codes.',
    options: [
      'Scan it and enter the UPI PIN only once',
      'Refuse — scanning a payment QR and entering a UPI PIN always deducts money, never receives it',
      'Ask them to send the same QR over WhatsApp instead',
      'Try scanning with a friend’s account first'
    ],
    correct_index: 1,
    explanation: 'You NEVER need to scan a QR code or enter your UPI PIN to receive money.'
  },
  {
    title: 'PM Laptop Scholarship Alert',
    category: 'scholarship',
    difficulty: 'Medium',
    xp_points: 120,
    channel: 'SMS',
    scenario_text: '"Pre-approved for ₹50,000 PM Student Laptop Scholarship! Pay ₹499 processing fee & verify OTP at http://pm-scholarship-claim.top/verify within 2 hours."',
    hint: 'Check the domain extension and compare it to official Indian government portals (.gov.in).',
    options: [
      'Claim it fast before the 2-hour quota expires',
      'Click the link without paying to check your name',
      'Delete and check only official portals like scholarships.gov.in — no govt scheme asks for OTP/fees',
      'Reply with your student ID number'
    ],
    correct_index: 2,
    explanation: 'Official scholarships live on .gov.in domains and never demand OTPs or processing fees via SMS.'
  },
  {
    title: 'Free Exam Hall Wi-Fi QR',
    category: 'qr',
    difficulty: 'Hard',
    xp_points: 150,
    channel: 'Notice Board Poster',
    scenario_text: 'A sticky note QR taped over a library poster decodes to: WIFI:T:nopass;S:Free-College-Exam-WiFi;;',
    hint: 'What does T:nopass mean for network encryption?',
    options: [
      'Safe to join if you only check email',
      'An open, unencrypted rogue hotspot risk — do not join; report the tampered poster to campus IT',
      'Safer than mobile data inside campus',
      'Automatically encrypted by Chrome'
    ],
    correct_index: 1,
    explanation: 'Open Wi-Fi hotspots (T:nopass) from unverified QR stickers can intercept traffic or serve fake login pages.'
  },
  {
    title: 'Fake Cyber Cell Video Call',
    category: 'arrest',
    difficulty: 'Hard',
    xp_points: 150,
    channel: 'Skype / Phone Call',
    scenario_text: 'Caller claims a parcel with your Aadhaar contained illegal drugs and orders you to stay on video call under "Digital Arrest", tell nobody, and transfer ₹50,000 to a verification account.',
    hint: 'Can law enforcement conduct arrests over video calls?',
    options: [
      'Stay on the call until they send an FIR photo',
      'Transfer a smaller amount to prove innocence',
      'Disconnect immediately, inform family/campus security, and report to 1930 or cybercrime.gov.in',
      'Share your live location so they clear your name'
    ],
    correct_index: 2,
    explanation: '"Digital Arrest" does not exist in law. Disconnecting and alerting someone you trust breaks the scammer’s isolation tactic.'
  }
];

function createDatabase(customDbPath) {
  const resolvedPath = customDbPath || process.env.DB_PATH || path.join(__dirname, '..', 'data', 'shieldcheck.db');
  if (resolvedPath !== ':memory:') {
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  const db = new DatabaseSync(resolvedPath);
  db.exec('PRAGMA foreign_keys = ON;');
  if (resolvedPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS uploads (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      stored_name TEXT NOT NULL UNIQUE,
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      purpose TEXT NOT NULL DEFAULT 'scan',
      user_id INTEGER,
      client_id TEXT,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS threat_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      rule_key TEXT NOT NULL UNIQUE,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      weight INTEGER NOT NULL DEFAULT 15,
      title TEXT NOT NULL,
      explanation TEXT NOT NULL,
      pattern TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      is_system INTEGER NOT NULL DEFAULT 0,
      created_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS known_indicators (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      indicator_type TEXT NOT NULL,
      value TEXT NOT NULL,
      reputation TEXT NOT NULL DEFAULT 'malicious',
      category TEXT NOT NULL DEFAULT 'url',
      notes TEXT NOT NULL DEFAULT '',
      source TEXT NOT NULL DEFAULT 'admin',
      created_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      UNIQUE(indicator_type, value),
      FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      client_id TEXT,
      content_text TEXT NOT NULL,
      score INTEGER NOT NULL DEFAULT 0,
      level TEXT NOT NULL DEFAULT 'low',
      verdict TEXT NOT NULL DEFAULT '',
      summary TEXT NOT NULL DEFAULT '',
      phishing_score INTEGER NOT NULL DEFAULT 0,
      url_score INTEGER NOT NULL DEFAULT 0,
      arrest_score INTEGER NOT NULL DEFAULT 0,
      malware_score INTEGER NOT NULL DEFAULT 0,
      internship_score INTEGER NOT NULL DEFAULT 0,
      scholarship_score INTEGER NOT NULL DEFAULT 0,
      notice_score INTEGER NOT NULL DEFAULT 0,
      qr_score INTEGER NOT NULL DEFAULT 0,
      findings_json TEXT NOT NULL DEFAULT '[]',
      highlights_json TEXT NOT NULL DEFAULT '[]',
      urls_json TEXT NOT NULL DEFAULT '[]',
      actions_json TEXT NOT NULL DEFAULT '[]',
      source TEXT NOT NULL DEFAULT 'web',
      image_id INTEGER,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (image_id) REFERENCES uploads(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS scan_findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      weight INTEGER NOT NULL,
      title TEXT NOT NULL,
      matched_text TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scam_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      client_id TEXT,
      scan_id INTEGER,
      category TEXT NOT NULL DEFAULT 'other',
      channel TEXT NOT NULL DEFAULT 'SMS / WhatsApp',
      suspected_sender TEXT NOT NULL DEFAULT '',
      suspected_url TEXT NOT NULL DEFAULT '',
      description TEXT NOT NULL,
      risk_score INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      reviewer_notes TEXT NOT NULL DEFAULT '',
      reviewed_by INTEGER,
      image_id INTEGER,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
      FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (image_id) REFERENCES uploads(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS quiz_questions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      channel TEXT NOT NULL,
      sample_text TEXT NOT NULL,
      options_json TEXT NOT NULL,
      correct_index INTEGER NOT NULL,
      explanation TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS quiz_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      client_id TEXT,
      score INTEGER NOT NULL,
      total_questions INTEGER NOT NULL,
      percentage INTEGER NOT NULL,
      answers_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS challenge_scenarios (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      difficulty TEXT NOT NULL DEFAULT 'Medium',
      xp_points INTEGER NOT NULL DEFAULT 100,
      channel TEXT NOT NULL,
      scenario_text TEXT NOT NULL,
      hint TEXT NOT NULL DEFAULT '',
      options_json TEXT NOT NULL,
      correct_index INTEGER NOT NULL,
      explanation TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS challenge_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      client_id TEXT,
      player_name TEXT NOT NULL,
      department TEXT NOT NULL DEFAULT 'General',
      score INTEGER NOT NULL,
      total_missions INTEGER NOT NULL,
      percentage INTEGER NOT NULL,
      total_xp INTEGER NOT NULL,
      best_streak INTEGER NOT NULL DEFAULT 0,
      elapsed_sec INTEGER NOT NULL DEFAULT 60,
      badge TEXT NOT NULL DEFAULT 'Cyber Rookie',
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_level ON scans(level);
    CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
    CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_scam_reports_status ON scam_reports(status);
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_challenge_xp ON challenge_attempts(total_xp DESC, elapsed_sec ASC);
  `);

  // Seed admin user
  const adminEmail = String(process.env.ADMIN_EMAIL || 'admin@shieldcheck.local').trim().toLowerCase();
  const adminPassword = String(process.env.ADMIN_PASSWORD || 'Admin@123');
  let adminRow = db.prepare('SELECT id FROM users WHERE email = ?').get(adminEmail);
  if (!adminRow) {
    const info = db.prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)')
      .run('ShieldCheck Admin', adminEmail, hashPassword(adminPassword), 'admin');
    adminRow = { id: Number(info.lastInsertRowid) };
  }

  // Seed threat rules
  const insRule = db.prepare(`
    INSERT OR IGNORE INTO threat_rules (rule_key, category, severity, weight, title, explanation, pattern, is_active, is_system, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
  `);
  for (const r of DEFAULT_RULES) {
    insRule.run(r.rule_key, r.category, r.severity, r.weight, r.title, r.explanation, r.pattern, adminRow.id);
  }

  // Seed known indicators
  const insInd = db.prepare(`
    INSERT OR IGNORE INTO known_indicators (indicator_type, value, reputation, category, notes, source, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const ind of DEFAULT_INDICATORS) {
    insInd.run(ind.indicator_type, ind.value.toLowerCase(), ind.reputation, ind.category, ind.notes, ind.source, adminRow.id);
  }

  // Seed quiz questions (only if empty)
  const quizCount = db.prepare('SELECT COUNT(*) AS c FROM quiz_questions').get().c;
  if (quizCount === 0) {
    const insQuiz = db.prepare(`
      INSERT INTO quiz_questions (channel, sample_text, options_json, correct_index, explanation, sort_order)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    DEFAULT_QUIZ.forEach((q, idx) => {
      insQuiz.run(q.channel, q.sample_text, JSON.stringify(q.options), q.correct_index, q.explanation, idx + 1);
    });
  }

  // Seed challenge scenarios (only if empty)
  const chCount = db.prepare('SELECT COUNT(*) AS c FROM challenge_scenarios').get().c;
  if (chCount === 0) {
    const insCh = db.prepare(`
      INSERT INTO challenge_scenarios (title, category, difficulty, xp_points, channel, scenario_text, hint, options_json, correct_index, explanation, sort_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    DEFAULT_CHALLENGES.forEach((c, idx) => {
      insCh.run(c.title, c.category, c.difficulty, c.xp_points, c.channel, c.scenario_text, c.hint, JSON.stringify(c.options), c.correct_index, c.explanation, idx + 1);
    });
  }

  // Seed sample verified community report if empty
  const repCount = db.prepare('SELECT COUNT(*) AS c FROM scam_reports').get().c;
  if (repCount === 0) {
    db.prepare(`
      INSERT INTO scam_reports (user_id, client_id, category, channel, suspected_sender, suspected_url, description, risk_score, status, reviewer_notes, reviewed_by)
      VALUES (?, 'seed', 'phishing', 'SMS', 'VK-SBIALT', 'http://sbi-kyc-update-secure.xyz/login', 'SMS claiming bank account and UPI will be blocked tonight unless PAN/KYC is updated at a .xyz link.', 84, 'verified', 'Confirmed phishing domain; added to threat intel blocklist.', ?)
    `).run(adminRow.id, adminRow.id);
    db.prepare(`
      INSERT INTO scam_reports (user_id, client_id, category, channel, suspected_sender, suspected_url, description, risk_score, status, reviewer_notes, reviewed_by)
      VALUES (?, 'seed', 'internship', 'Email', 'hr.placement2026@gmail.com', 'http://internship-offer-india.xyz/confirm', 'Fake direct-selection internship offer demanding a refundable ₹1,999 registration and laptop deposit.', 88, 'verified', 'Confirmed campus placement fee scam.', ?)
    `).run(adminRow.id, adminRow.id);
  }

  return { db, dbPath: resolvedPath, adminEmail };
}

module.exports = {
  createDatabase,
  hashPassword,
  verifyPassword,
  hashToken,
  generateToken
};
