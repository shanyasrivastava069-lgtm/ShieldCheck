/**
 * ShieldCheck SQLite Database Layer (using Node.js built-in node:sqlite)
 * Initializes schema, handles password hashing, and seeds initial data idempotently.
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { analyzeText } = require('./analyzer');

const DEFAULT_DB_PATH = path.join(__dirname, 'data', 'shieldcheck.db');
const SCHEMA_PATH = path.join(__dirname, 'schema.sql');

// ---------- Password & Token Security ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(String(password), salt, keyBuf.length);
  return keyBuf.length === derived.length && crypto.timingSafeEqual(keyBuf, derived);
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

// ---------- Seed Data ----------
const SEED_RULES = [
  // Digital Arrest
  ['da-explicit', 'arrest', 'critical', 42, 'Explicit "Digital Arrest" threat',
    'No law enforcement agency in the world can arrest or detain you over a phone call, Skype, or WhatsApp video call.',
    '\\b(digital(?:ly)?\\s+arrest(?:ed)?|virtual\\s+arrest|under\\s+house\\s+arrest\\s+(?:via|on|over)\\s+(?:call|video|skype|zoom))\\b'],
  ['da-agency', 'arrest', 'high', 16, 'Law enforcement or regulatory impersonation',
    'Scammers impersonate agencies like CBI, ED, NCB, Cyber Cell, Customs, or courts to trigger panic and force compliance.',
    '\\b(cbi\\s+officer|enforcement\\s+directorate|narcotics\\s+(?:control\\s+)?bureau|\\bncb\\b|cyber\\s*(?:crime\\s*)?cell|crime\\s+branch|mumbai\\s+police|delhi\\s+police|supreme\\s+court\\s+(?:notice|order|warrant)|high\\s+court\\s+warrant|rbi\\s+(?:official|clearance|verification)|customs\\s+(?:officer|department|seized))\\b'],
  ['da-parcel', 'arrest', 'high', 22, 'Seized parcel / contraband accusation',
    'A classic opening script claims a FedEx/DHL courier in your name contained drugs, fake passports, or illegal items.',
    '\\b((?:fedex|dhl|bluedart|courier|parcel|package).{0,45}(?:seized|intercepted|held|detained|drugs|mdma|cocaine|narcotics|illegal|contraband|passport|customs))\\b'],
  ['da-video-interrogate', 'arrest', 'critical', 24, 'Forced video-call interrogation',
    'Scammers isolate victims on Skype, WhatsApp Video, or Zoom to simulate a fake police station or courtroom.',
    '\\b((?:skype|whatsapp\\s+video|zoom|video\\s+call).{0,40}(?:statement|interrogat\\w*|investigation|appear|clearance|stay\\s+on|do\\s+not\\s+leave|camera\\s+on)|stay\\s+on\\s+(?:the\\s+)?(?:video\\s+)?call|keep\\s+your\\s+camera\\s+on|appear\\s+before\\s+(?:the\\s+)?(?:magistrate|court|officer)\\s+(?:online|on\\s+video))\\b'],
  ['da-secrecy', 'arrest', 'high', 22, 'Isolation & secrecy coercion',
    'Demanding that you tell no one or stay silent is designed to stop family or friends from warning you it is a scam.',
    '\\b(do\\s+not\\s+(?:inform|tell|contact|share\\s+with)\\s+(?:anyone|family|friends|police|lawyer)|strictly\\s+confidential\\s+(?:investigation|case)|national\\s+secret(?:s|ive)?|don\'?t\\s+disconnect\\s+(?:the\\s+)?call|do\\s+not\\s+hang\\s+up)\\b'],
  ['da-safe-account', 'arrest', 'critical', 30, 'Fake "safe / verification account" transfer',
    'No real agency ever asks you to transfer money to a "safe", "escrow", "RBI verification", or "court clearance" account.',
    '\\b((?:transfer|deposit|send|move).{0,40}(?:safe\\s+account|verification\\s+account|rbi\\s+account|escrow\\s+account|government\\s+account|supreme\\s+court\\s+account|security\\s+deposit)|asset\\s+verification\\s+(?:transfer|deposit)|refundable\\s+verification\\s+fee)\\b'],
  ['da-warrant', 'arrest', 'high', 18, 'Fake arrest warrant, FIR, or money laundering claim',
    'Linking your Aadhaar/ID to an FIR, money laundering case, or imminent arrest warrant is a hallmark intimidation tactic.',
    '\\b(arrest\\s+warrant|non[- ]bailable\\s+warrant|money\\s+laundering|hawala\\s+case|fir\\s+(?:has\\s+been\\s+)?(?:filed|registered)|aadha?ar.{0,30}(?:linked|used|found).{0,30}(?:crime|laundering|illegal|drugs|account))\\b'],

  // Malicious Apps
  ['mal-double-ext', 'malware', 'critical', 34, 'Deceptive double file extension',
    'Files like "invoice.pdf.exe" or "invite.jpg.apk" disguise malware as ordinary documents or photos.',
    '\\b[\\w\\-() ]{1,45}\\.(?:pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp4)\\.(?:apk|xapk|exe|msi|bat|scr|vbs|jar|ps1)\\b'],
  ['mal-apk-file', 'malware', 'critical', 30, 'Executable or Android APK file reference',
    'Installing .apk, .exe, .bat, or .scr files sent via messaging apps bypasses app store security checks and can install spyware or banking trojans.',
    '\\b[\\w\\-() ]{1,45}\\.(?:apk|xapk|apks|exe|msi|bat|scr|vbs|jar|ps1)\\b'],
  ['mal-apk-lure', 'malware', 'high', 22, 'Known malicious APK lure theme',
    'Attackers disguise Android trojans as wedding invitations, traffic e-challans, electricity bill apps, bank reward apps, or loan updates.',
    '\\b((?:wedding\\s+invit\\w*|e[- ]?challan|traffic\\s+challan|rto\\s+challan|electricity\\s+bill|pm\\s+kisan|reward\\s+points?|cashback\\s+app|loan\\s+app|kyc\\s+update\\s+app|support\\s+app).{0,30}(?:apk|download|install|app)|install\\s+(?:this|the)\\s+(?:attached\\s+)?app)\\b'],
  ['mal-sideload', 'malware', 'critical', 28, 'Sideloading / security bypass instruction',
    'Instructions to allow "Unknown Sources", ignore warnings, or disable Play Protect directly expose your device to malware.',
    '\\b(unknown\\s+sources?|install\\s+from\\s+this\\s+source|disable\\s+(?:google\\s+)?play\\s*protect|turn\\s+off\\s+play\\s*protect|install\\s+anyway|sideload\\w*|cracked\\s+(?:app|apk)|mod\\s+apk)\\b'],
  ['mal-remote', 'malware', 'critical', 26, 'Remote screen-sharing / access app request',
    'Scammers ask you to install AnyDesk, TeamViewer, QuickSupport, or RustDesk to watch your screen, steal OTPs, or operate your banking app.',
    '\\b(anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen\\s*share\\s+app|remote\\s+(?:access|support|desktop)\\s+app|share\\s+(?:your\\s+)?(?:9[- ]digit|anydesk|teamviewer)\\s+(?:code|id))\\b'],
  ['mal-permissions', 'malware', 'high', 18, 'High-risk Android permission prompt',
    'Granting Accessibility, SMS reading, or Device Admin access to an unknown app lets malware intercept OTPs and hijack banking apps.',
    '\\b(accessibility\\s+(?:service|permission|settings)|device\\s+admin(?:istrator)?|allow\\s+sms\\s+(?:read|access)|overlay\\s+permission|display\\s+over\\s+other\\s+apps|notification\\s+access)\\b'],

  // Phishing
  ['phish-urgency', 'phishing', 'medium', 14, 'Urgency & fear pressure',
    'Scammers invent tight deadlines ("within 24 hours", "immediately") so you act before verifying.',
    '\\b(urgent|immediately|act\\s+now|within\\s+(?:\\d+\\s+)?(?:hours?|mins?|minutes?)|expires?\\s+(?:today|tonight|soon)|final\\s+(?:warning|notice|reminder)|last\\s+chance|tonight\\s+at\\s+\\d)\\b'],
  ['phish-suspend', 'phishing', 'high', 17, 'Account suspension or service cut-off threat',
    'Threatening to block your bank account, SIM card, or electricity tonight is a classic phishing trigger.',
    '\\b((?:account|card|upi|sim|number|wallet|power|electricity|connection).{0,28}(?:suspend\\w*|blocked?|deactivat\\w*|frozen|disconnected?|terminated?|locked|closed)|will\\s+be\\s+(?:blocked|suspended|deactivated|disconnected|terminated))\\b'],
  ['phish-creds', 'phishing', 'high', 22, 'Credential, OTP, or banking secret request',
    'Legitimate banks and agencies never ask you to send your OTP, CVV, UPI PIN, ATM PIN, or password via message or link.',
    '\\b(share\\s+(?:your\\s+)?(?:otp|pin|cvv|password)|enter\\s+(?:your\\s+)?(?:otp|pin|cvv|card\\s+number|password|mpin|upi\\s+pin)|send\\s+(?:your\\s+)?(?:otp|code|password)|verify\\s+(?:your\\s+)?(?:password|pin|cvv|bank\\s+details))\\b'],
  ['phish-kyc', 'phishing', 'high', 18, 'KYC / PAN / Aadhaar update lure',
    'Fake KYC expiration messages push victims toward credential-harvesting websites or malicious APK downloads.',
    '\\b((?:update|complete|verify|re-?verify|pending|expired?)\\s+(?:your\\s+)?(?:kyc|pan(?:\\s+card)?|aadha?ar)|kyc\\s+(?:update|verification|expired?|pending|suspended)|link\\s+(?:your\\s+)?pan\\s+(?:card|immediately))\\b'],
  ['phish-reward', 'phishing', 'medium', 16, 'Too-good-to-be-true prize, refund, or job lure',
    'Unexpected lottery wins, tax refunds, cashback claims, or high-pay part-time task jobs are common scam hooks.',
    '\\b(congratulations.{0,25}(?:won|selected|winner)|claim\\s+(?:your\\s+)?(?:prize|reward|refund|cashback|bonus|voucher)|lottery\\s+(?:winner|prize)|tax\\s+refund\\s+(?:pending|approved)|part[- ]?time\\s+job.{0,30}(?:daily|per\\s+day|earn|rs\\.?|₹|\\$)|guaranteed\\s+returns?|double\\s+your\\s+money)\\b'],
  ['phish-payment', 'phishing', 'high', 19, 'Irreversible payment method request',
    'Requests for gift cards, crypto transfers, wire transfers, or approving an unknown UPI collect request are red flags.',
    '\\b(gift\\s*cards?|bitcoin|usdt|crypto(?:currency)?\\s+wallet|wire\\s+transfer|western\\s+union|processing\\s+fee\\s+to\\s+(?:claim|release|withdraw)|approve\\s+(?:the\\s+)?(?:upi|collect)\\s+request|scan\\s+(?:this\\s+)?qr\\s+(?:code\\s+)?to\\s+receive)\\b'],
  ['phish-generic-greet', 'phishing', 'low', 7, 'Impersonal mass-message greeting',
    'Official notices usually address you by name; generic greetings like "Dear Customer" are common in bulk phishing.',
    '\\b(dear\\s+(?:valued\\s+)?(?:customer|user|account\\s+holder|sir\\s*\\/\\s*madam|member)|valued\\s+customer)\\b'],
  ['phish-offplatform', 'phishing', 'low', 10, 'Push to move conversation off-platform',
    'Scammers move targets to WhatsApp or Telegram where messages can be deleted and platform protections are weaker.',
    '\\b(message\\s+(?:us|me)\\s+on\\s+(?:whatsapp|telegram)|contact\\s+(?:on\\s+)?(?:whatsapp|telegram)|join\\s+(?:our\\s+)?(?:telegram|whatsapp)\\s+group)\\b'],

  // Fake Internship & Placement
  ['int-fee', 'internship', 'critical', 34, 'Registration, training, or offer fee demanded',
    'Legitimate companies NEVER charge students for internship registration, interviews, security deposits, training kits, or laptop shipping.',
    '\\b((?:registration|training|security|confirmation|onboarding|laptop|offer\\s+letter|joining|certificate|placement|interview)\\s+(?:fee|fees|deposit|charges?|amount)|pay\\s+(?:rs\\.?|₹|\\$)\\s*\\d+.{0,30}(?:internship|placement|offer|joining|seat|slot|kit))\\b'],
  ['int-no-interview', 'internship', 'high', 24, 'Guaranteed placement / no-interview offer',
    'Offering high-paying MNC internships with zero interview, no coding test, or "direct selection" is a hallmark placement scam.',
    '\\b(no\\s+interview|without\\s+interview|direct\\s+(?:selection|joining|offer|placement)|100%\\s+(?:guaranteed\\s+)?(?:placement|job|selection)|selected\\s+without\\s+applying|instant\\s+offer\\s+letter)\\b'],
  ['int-stipend-lure', 'internship', 'medium', 16, 'Unrealistic stipend or daily task lure',
    'Promises of effortless daily income or unusually massive WFH stipends for freshers are frequently used to hook students into task scams.',
    '\\b(earn\\s+(?:rs\\.?|₹|\\$)\\s*\\d{3,6}\\s*(?:per\\s+day|daily|\\/day)|stipend.{0,20}(?:50,?000|75,?000|1,?00,?000|1\\s*lakh).{0,20}(?:wfh|part[- ]?time|freshers?|no\\s+experience)|simple\\s+(?:typing|like|review|rating)\\s+(?:task|job|internship))\\b'],
  ['int-unverified-hr', 'internship', 'high', 20, 'Unverified HR contact (WhatsApp / Telegram / Gmail)',
    'Corporate recruiters contact candidates through official company domains and ATS portals — not Telegram channels or personal @gmail.com IDs.',
    '\\b(hr\\s*(?:team|manager|recruiter)?\\s*[:\\-]?\\s*[\\w.+-]+@(?:gmail|yahoo|outlook|hotmail)\\.com|(?:send|share)\\s+(?:resume|cv|fee).{0,25}(?:whatsapp|telegram)|confirm\\s+slot\\s+on\\s+telegram)\\b'],
  ['int-pre-docs', 'internship', 'high', 18, 'Sensitive ID / bank details before official offer',
    'Asking for Aadhaar, PAN, bank account numbers, or UPI details before a verified interview exposes students to identity theft or mule accounts.',
    '\\b((?:send|share|upload|submit).{0,35}(?:aadha?ar|pan\\s+card|bank\\s+(?:account|details|passbook)|cancelled\\s+cheque).{0,35}(?:before|for\\s+interview|shortlist|confirm|joining))\\b'],

  // Fake Scholarship
  ['sch-fee', 'scholarship', 'critical', 36, 'Fee or deposit demanded to claim scholarship',
    'Genuine government, NGO, or university scholarships NEVER require a processing, verification, or GST fee to disburse funds.',
    '\\b((?:processing|verification|disbursement|gst|registration|release|clearance)\\s+(?:fee|fees|charges?|deposit).{0,35}(?:scholarship|grant|stipend|fellowship)|pay\\s+(?:rs\\.?|₹|\\$)\\s*\\d+.{0,35}(?:scholarship|grant|fellowship|claim|release))\\b'],
  ['sch-guaranteed', 'scholarship', 'high', 22, 'Pre-approved or unapplied scholarship lure',
    'Messages claiming you are "selected / approved" for a scholarship you never applied for are classic phishing hooks.',
    '\\b((?:selected|approved|shortlisted|eligible|won).{0,35}(?:pm\\s+scholarship|national\\s+scholarship|aicte\\s+scholarship|ugc\\s+grant|laptop\\s+scheme|free\\s+laptop|scholarship\\s+of\\s+(?:rs\\.?|₹))|100%\\s+(?:scholarship\\s+)?approval|without\\s+exam\\s+scholarship)\\b'],
  ['sch-otp-upi', 'scholarship', 'critical', 32, 'OTP / UPI PIN requested for scholarship credit',
    'No portal ever asks for an OTP, UPI PIN, ATM PIN, or debit card CVV to transfer a scholarship into your account.',
    '\\b((?:otp|upi\\s+pin|mpin|cvv|card\\s+details?).{0,35}(?:scholarship|grant|fellowship|disburse|credit|laptop)|scan\\s+qr.{0,25}(?:scholarship|stipend|grant|receive))\\b'],
  ['sch-urgent', 'scholarship', 'medium', 16, 'Fake scholarship deadline / quota panic',
    'Scammers push "only 2 hours left" or "limited student quota" urgency to make students rush into clicking unofficial links.',
    '\\b(scholarship.{0,35}(?:expires?|last\\s+day|closing\\s+(?:today|tonight|soon)|within\\s+\\d+\\s+hours?|limited\\s+(?:slots|seats|quota))|(?:claim|apply)\\s+(?:now|immediately).{0,30}(?:scholarship|free\\s+laptop|grant))\\b'],

  // Fake College Notice
  ['not-personal-pay', 'notice', 'critical', 32, 'College fee/fine requested to personal UPI or account',
    'Official colleges collect tuition, exam fees, and fines strictly via the authorized student ERP/bank challan — never via personal UPI IDs.',
    '\\b((?:exam|revaluation|hall\\s+ticket|tuition|library|attendance|fine|late|hostel)\\s+(?:fee|fees|fine|dues|penalty).{0,45}(?:upi|gpay|phonepe|paytm|qr\\s+code|@[a-z]{3,})|pay\\s+(?:fine|fee|dues).{0,30}(?:@[a-z]{3,}|personal\\s+account))\\b'],
  ['not-threat', 'notice', 'high', 22, 'Debarment / rustication / hall-ticket hold threat',
    'Forged notices use extreme academic panic ("debarred from exams tonight", "hall ticket cancelled") to bypass rational verification.',
    '\\b((?:debarred|detained|rusticated|expelled|cancelled|withheld|suspended).{0,35}(?:exam|semester|hall\\s+ticket|admit\\s+card|result|degree|registration)|hall\\s+ticket\\s+(?:will\\s+be\\s+)?(?:blocked|cancelled|held))\\b'],
  ['not-unofficial-form', 'notice', 'medium', 18, 'Unofficial link or chat forward for exam/grace marks',
    'Requests for attendance waivers, grace marks, revaluation, or official circulars sent via random forms or WhatsApp forwards are high-risk.',
    '\\b((?:grace\\s+marks|attendance\\s+(?:waiver|shortage|update)|revaluation\\s+result|leak(?:ed)?\\s+(?:exam|paper|question)|buy\\s+(?:question|exam)\\s+paper).{0,35}(?:link|form|whatsapp|telegram|pay|fee|click)|official\\s+circular.{0,30}(?:bit\\.ly|tinyurl|\\.xyz|\\.top|\\.click))\\b'],
  ['not-impersonate', 'notice', 'high', 18, 'Principal / HOD / Exam Cell impersonation cues',
    'Scammers imitate college authorities on unknown WhatsApp numbers demanding confidential student action, gift cards, or urgent payments.',
    '\\b((?:principal|registrar|dean|hod|controller\\s+of\\s+exam(?:ination)?s?|exam\\s+cell).{0,40}(?:urgent|confidential|do\\s+not\\s+call|immediately\\s+pay|upi|gift\\s*card|whatsapp\\s+only)|new\\s+number\\s+of\\s+(?:principal|hod|dean|registrar))\\b'],

  // QR Code & UPI Safety
  ['qr-receive-trap', 'qr', 'critical', 40, '"Scan QR to Receive Money" trap',
    'Scanning a payment QR code only SENDS money out of your account — you never scan a QR code to receive a refund, prize, stipend, or scholarship.',
    '\\b(scan\\s+(?:this\\s+|the\\s+)?qr(?:\\s+code)?.{0,35}(?:receive|get|claim|refund|cashback|credit|prize|stipend|scholarship|reward|salary))\\b'],
  ['qr-campus-sticker', 'qr', 'medium', 16, 'Suspicious campus QR payment/wifi prompt',
    'Verify pasted QR stickers on canteen counters, parking lots, noticeboards, and event posters before scanning or paying.',
    '\\b(free\\s+(?:campus|college|hostel|exam)\\s+wi[- ]?fi\\s+qr|scan\\s+qr\\s+to\\s+(?:download\\s+apk|verify\\s+kyc|unlock\\s+account|get\\s+attendance|pay\\s+exam\\s+fine))\\b']
];

const SEED_INDICATORS = [
  ['domain', 'sbi-kyc-update-secure.xyz', 'malicious', 'url', 'Known fake SBI KYC credential-harvesting domain.', 'seed'],
  ['domain', 'paypa1-secure.top', 'malicious', 'url', 'Typosquatted PayPal phishing host using digit substitution.', 'seed'],
  ['domain', 'bill-update-power.xyz', 'malicious', 'url', 'Reported fake electricity bill disconnection scam site.', 'seed'],
  ['keyword', 'rbi safe account', 'malicious', 'arrest', 'Signature phrase used in digital arrest extortion transfers.', 'seed'],
  ['keyword', 'marriage_card_final.apk', 'malicious', 'malware', 'Known malicious Android trojan lure filename.', 'seed'],
  ['phone', '+91-9876500112', 'suspicious', 'arrest', 'Example reported robocall impersonation number (demo entry).', 'seed'],
  ['domain', 'onlinesbi.sbi', 'safe', 'url', 'Official State Bank of India internet banking domain.', 'seed'],
  ['domain', 'cybercrime.gov.in', 'safe', 'url', 'Official National Cyber Crime Reporting Portal (India).', 'seed'],
  ['domain', 'scholarships.gov.in', 'safe', 'scholarship', 'Official National Scholarship Portal (Government of India).', 'seed'],
  ['domain', 'internship-offer-india.xyz', 'malicious', 'internship', 'Reported fake student internship fee portal.', 'seed'],
  ['domain', 'pm-scholarship-claim.top', 'malicious', 'scholarship', 'Reported fake government scholarship phishing domain.', 'seed'],
  ['keyword', 'paytm exam fine personal', 'suspicious', 'notice', 'Fake college exam fine WhatsApp payment pattern.', 'seed']
];

const SEED_CHALLENGE = [
  {
    title: 'Dream MNC Internship Offer',
    category: 'Internship Scam',
    difficulty: 'Easy',
    xp: 100,
    channel: 'Email (hr.google.careers@gmail.com)',
    text: 'Congratulations! You are selected directly (no interview!) for a 2-month WFH internship with ₹65,000/month stipend. Pay ₹1,999 refundable laptop & registration fee within 4 hours to lock your slot.',
    hint: 'Check the email domain and whether real companies charge upfront fees.',
    options: ['Accept & pay quickly', 'Fake Internship Scam', 'Negotiate fee down', 'Forward to classmates'],
    correct: 1,
    explanation: 'Three huge red flags: personal @gmail.com sender, zero-interview "direct selection", and an upfront ₹1,999 fee. Real employers never charge students for internships or laptops.'
  },
  {
    title: 'National Scholarship WhatsApp Forward',
    category: 'Scholarship Scam',
    difficulty: 'Easy',
    xp: 100,
    channel: 'WhatsApp Forward',
    text: 'PM Student Laptop & ₹50,000 Scholarship Approved! Claim before midnight: http://pm-scholarship-claim.top/verify — enter OTP & ₹499 processing fee to disburse immediately.',
    hint: 'Look at the domain extension and the OTP/fee request.',
    options: ['Fake Scholarship Phish', 'Official Govt Scheme', 'Just skip the OTP', 'Ask a friend to pay first'],
    correct: 0,
    explanation: 'Government schemes live on .gov.in / .nic.in (like scholarships.gov.in) — NEVER on .top domains — and never charge processing fees or ask for OTPs.'
  },
  {
    title: 'Canteen Refund QR Sticker',
    category: 'QR Code Trap',
    difficulty: 'Medium',
    xp: 130,
    channel: 'UPI QR Payload',
    text: 'A caller says they overcharged your hostel mess bill and sends this QR: upi://pay?pa=refunddesk99@ybl&pn=Mess%20Refund&am=3500&tn=Receive%20Refund — "Just scan and enter your UPI PIN to receive ₹3,500."',
    hint: 'What does a UPI QR with am=3500 and a UPI PIN actually do?',
    options: ['Credits ₹3,500 to you', 'Safe if merchant name says Refund', 'Scam — Debits ₹3,500 OUT', 'Only charges ₹1 test'],
    correct: 2,
    explanation: 'UPI QR codes ONLY send money out. Scanning a QR with am=3500 and entering your UPI PIN debits ₹3,500 from your bank account.'
  },
  {
    title: 'Urgent Exam Debarment Notice',
    category: 'Fake College Notice',
    difficulty: 'Medium',
    xp: 130,
    channel: 'Unknown WhatsApp Number',
    text: 'URGENT FROM EXAM CELL: Your hall ticket will be cancelled tonight due to ₹1,200 pending attendance fine. Do NOT contact HOD. Pay immediately to examcell.ramesh@okaxis or be debarred.',
    hint: 'Notice the personal UPI ID and secrecy order.',
    options: ['Pay to save your exam', 'Forged College Notice', 'Ask Ramesh for a receipt', 'Share your password instead'],
    correct: 1,
    explanation: 'Official notices appear on your college ERP/noticeboard and collect fees through institutional portals — never via personal UPI handles with "do not contact HOD" threats.'
  },
  {
    title: 'Official NSP Verification Check',
    category: 'Scholarship Safety',
    difficulty: 'Medium',
    xp: 120,
    channel: 'Browser Address Bar',
    text: 'Bookmark check before uploading documents for renewal: https://scholarships.gov.in/Students',
    hint: 'Inspect the protocol and root domain right before the first single "/".',
    options: ['Malicious spoofed site', 'Likely Official Portal', 'Fake APK download', 'Digital Arrest trap'],
    correct: 1,
    explanation: 'Uses HTTPS and lands directly on the genuine government domain scholarships.gov.in before the first "/". Still avoid clicking links from unknown forwards.'
  },
  {
    title: 'Library Free Wi-Fi QR Poster',
    category: 'QR Code Trap',
    difficulty: 'Hard',
    xp: 160,
    channel: 'Corridor Sticker QR',
    text: 'Decoded payload from a glossy sticker pasted near the exam hall: WIFI:T:nopass;S:Free-College-Exam-WiFi;;',
    hint: 'Look at the security type "T:nopass" and the fact it is a random sticker.',
    options: ['Connect for faster speeds', 'Safe if SSID has "College"', 'Rogue Open Wi-Fi Risk', 'Only unsafe on laptops'],
    correct: 2,
    explanation: 'T:nopass means an open, unencrypted network. Pasted "Free Campus Wi-Fi" QR stickers are used for evil-twin man-in-the-middle attacks to spy on logins.'
  },
  {
    title: 'Tech Fest Pass APK File',
    category: 'Malicious App',
    difficulty: 'Easy',
    xp: 100,
    channel: 'Student Group Chat',
    text: 'Hey guys! Download Fest_VIP_Pass_2026.apk to get free concert entry. Turn off Google Play Protect and allow Unknown Sources if your phone warns you.',
    hint: 'Why would a concert ticket need to be an .apk file?',
    options: ['Normal event app', 'Malicious APK Trojan', 'Safe if shared by a senior', 'Disable Wi-Fi and install'],
    correct: 1,
    explanation: 'Real event passes are PDFs, images, or wallet QR codes — never sideloaded .apk files that tell you to turn off Play Protect.'
  },
  {
    title: 'Off-Campus Task Internship',
    category: 'Internship Scam',
    difficulty: 'Hard',
    xp: 160,
    channel: 'Telegram DM',
    text: 'Part-time remote internship! Earn ₹4,500 daily just rating apps & liking videos. First deposit ₹1,000 into task wallet to unlock VIP level and withdraw ₹2,500 bonus.',
    hint: 'Think about why an employer would ask you to deposit money to earn money.',
    options: ['Legit micro-internship', 'Prepaid Task Job Scam', 'Safe if ₹1,000 is small', 'Worth trying once'],
    correct: 1,
    explanation: 'Prepaid "task scams" hook students with tiny payouts, then demand escalating deposits to "unlock" withdrawals before vanishing with everything.'
  },
  {
    title: 'Late-Night Registrar Email',
    category: 'Fake College Notice',
    difficulty: 'Hard',
    xp: 160,
    channel: 'Email Spoof Check',
    text: 'From: registrar@mycollege.ac.in.verify-login.xyz — "Your degree portal password expires in 2 hours. Sign in immediately to keep your semester grades."',
    hint: 'Read the domain from right to left before the first "/".',
    options: ['Official college IT email', 'Spoofed Subdomain Phish', 'Routine semester reset', 'Safe if logo looks real'],
    correct: 1,
    explanation: 'The "mycollege.ac.in" portion is just a fake subdomain. The real domain controlling the email/link is verify-login.xyz!'
  },
  {
    title: 'Cyber Cell Video Call Scare',
    category: 'Digital Arrest',
    difficulty: 'Medium',
    xp: 130,
    channel: 'Skype / Phone Call',
    text: '"This is Cyber Cell. A courier with drugs was booked using your college Aadhaar copy. Stay on camera — you are under digital arrest. Do not tell your warden or parents."',
    hint: 'Does "digital arrest" exist under any law?',
    options: ['Cooperate silently', 'Pay bail to officer', 'Digital Arrest Scam — Hang Up', 'Share bank statement'],
    correct: 2,
    explanation: 'Digital arrest does NOT exist. Hang up immediately, tell your parents/warden/campus security, and report to 1930 or cybercrime.gov.in.'
  }
];

const SEED_LEADERBOARD = [
  ['Monisha', 'CSE', 10, 10, 100, 1480, 10, 62, 'Threat Hunter'],
  ['Navadurga', 'CSE', 9, 10, 90, 1340, 7, 74, 'SOC Analyst'],
  ['Manoj', 'CSE', 9, 10, 90, 1260, 6, 80, 'SOC Analyst'],
  ['Mayura Vamshi', 'CSE', 8, 10, 80, 1140, 5, 90, 'Campus Defender']
];

const SEED_QUIZ = [
  {
    channel: 'WhatsApp Message',
    sample: 'Hi! Sending you our wedding invite. Kindly open the attached file to check the venue map and timings: Marriage_Card_Final.apk',
    options: ['Safe Message', 'Malicious App Scam', 'Phishing Refund', 'Legitimate Invite'],
    correct: 1,
    explanation: 'A real wedding invitation is a photo (JPG/PNG) or PDF — NEVER an .apk file. Installing an APK from WhatsApp can silently install a banking trojan that steals OTPs and spreads to your contacts.'
  },
  {
    channel: 'Phone Call Transcript',
    sample: '"This is Inspector Verma from Mumbai Cyber Cell. Your Aadhaar is linked to a money laundering account. Stay on this Skype video call — you are under digital arrest. Do not tell your family until you transfer ₹2 lakh to the RBI verification account."',
    options: ['Routine Police Check', 'Bank Fraud Alert', 'Digital Arrest Scam', 'Legitimate Court Order'],
    correct: 2,
    explanation: 'Law enforcement never conducts "digital arrests" over video calls, never forbids talking to family, and never asks you to transfer money to a "verification account". Hang up immediately.'
  },
  {
    channel: 'SMS Link Check',
    sample: 'Dear User, your electricity connection will be cut tonight at 9:30 PM due to unpaid bill. Pay now: http://bill-update-power.xyz/pay',
    options: ['Official Utility Notice', 'Phishing / Smishing', 'Safe Reminder', 'Software Update'],
    correct: 1,
    explanation: 'It combines urgency ("cut tonight at 9:30 PM"), an unencrypted http:// link, and a high-risk .xyz domain unrelated to any real electricity provider.'
  },
  {
    channel: 'Email URL Check',
    sample: 'Verify your account security settings at: https://www.onlinesbi.sbi/personal/home.html',
    options: ['Fake Lookalike URL', 'Malicious APK Link', 'Digital Arrest Trap', 'Likely Legitimate Official Domain'],
    correct: 3,
    explanation: 'Uses HTTPS and ends directly at the official root domain onlinesbi.sbi before the first single "/". Still, typing the address manually is always the safest habit.'
  },
  {
    channel: 'Support Call Script',
    sample: '"Sir, to process your ₹4,500 cashback refund, please download QuickSupport from the Play Store, read me the 9-digit ID, and type your UPI PIN to receive the amount."',
    options: ['Normal Refund Process', 'Remote Access + UPI Scam', 'Safe Bank Helpdesk', 'KYC Renewal'],
    correct: 1,
    explanation: 'Two huge red flags: (1) asking for remote screen-sharing access (QuickSupport/AnyDesk), and (2) asking for your UPI PIN — you NEVER enter your PIN to receive money.'
  },
  {
    channel: 'Browser Address Bar',
    sample: 'https://www.google.com.security-check@g00gle-verify.top/account/login',
    options: ['Official Google Page', 'Safe Cloud Redirect', 'Deceptive Spoofed URL', 'Government Portal'],
    correct: 2,
    explanation: 'Everything before "@" is ignored as a fake username, and the real host uses zeros ("g00gle") on a .top domain. Never enter credentials on such a page.'
  }
];

function createDatabase(dbPath = process.env.DB_PATH || DEFAULT_DB_PATH) {
  const dir = path.dirname(dbPath);
  if (dbPath !== ':memory:' && !fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  const schema = fs.readFileSync(SCHEMA_PATH, 'utf8');

  // Safely migrate v1 database (if exists) to v2 schema with expanded campus categories & columns
  const hasRules = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='threat_rules'").get();
  if (hasRules) {
    const scanCols = db.prepare('PRAGMA table_info(scans)').all().map(c => c.name);
    if (!scanCols.includes('internship_score')) {
      const oldUsers = db.prepare('SELECT * FROM users').all();
      const oldScans = db.prepare('SELECT * FROM scans').all();
      const oldFindings = db.prepare('SELECT * FROM scan_findings').all();
      const oldReports = db.prepare('SELECT * FROM scam_reports').all();
      const oldRules = db.prepare('SELECT * FROM threat_rules').all();
      const oldIndicators = db.prepare('SELECT * FROM known_indicators').all();
      const oldAttempts = db.prepare('SELECT * FROM quiz_attempts').all();

      db.exec('PRAGMA foreign_keys = OFF;');
      db.exec('DROP TABLE IF EXISTS scan_findings; DROP TABLE IF EXISTS scam_reports; DROP TABLE IF EXISTS scans; DROP TABLE IF EXISTS threat_rules; DROP TABLE IF EXISTS known_indicators; DROP TABLE IF EXISTS sessions; DROP TABLE IF EXISTS quiz_attempts; DROP TABLE IF EXISTS quiz_questions; DROP TABLE IF EXISTS users;');
      db.exec(schema);

      const insU = db.prepare('INSERT INTO users (id, name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)');
      for (const u of oldUsers) insU.run(u.id, u.name, u.email, u.password_hash, u.role, u.created_at);

      const insR = db.prepare('INSERT INTO threat_rules (id, rule_key, category, severity, weight, title, explanation, pattern, is_active, is_system, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const r of oldRules) insR.run(r.id, r.rule_key, r.category, r.severity, r.weight, r.title, r.explanation, r.pattern, r.is_active, r.is_system, r.created_by, r.created_at, r.updated_at);

      const insI = db.prepare('INSERT INTO known_indicators (id, indicator_type, value, reputation, category, notes, source, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const i of oldIndicators) insI.run(i.id, i.indicator_type, i.value, i.reputation, i.category, i.notes, i.source, i.created_by, i.created_at);

      const insS = db.prepare('INSERT INTO scans (id, user_id, client_id, content_text, score, level, verdict, summary, phishing_score, url_score, arrest_score, malware_score, findings_json, highlights_json, urls_json, actions_json, source, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const s of oldScans) insS.run(s.id, s.user_id, s.client_id, s.content_text, s.score, s.level, s.verdict, s.summary, s.phishing_score, s.url_score, s.arrest_score, s.malware_score, s.findings_json, s.highlights_json, s.urls_json, s.actions_json, s.source, s.created_at);

      const insF = db.prepare('INSERT INTO scan_findings (id, scan_id, category, severity, weight, title, matched_text) VALUES (?, ?, ?, ?, ?, ?, ?)');
      for (const f of oldFindings) insF.run(f.id, f.scan_id, f.category, f.severity, f.weight, f.title, f.matched_text);

      const insRep = db.prepare('INSERT INTO scam_reports (id, user_id, client_id, scan_id, category, channel, suspected_sender, suspected_url, description, risk_score, status, reviewer_notes, reviewed_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const rep of oldReports) insRep.run(rep.id, rep.user_id, rep.client_id, rep.scan_id, rep.category, rep.channel, rep.suspected_sender, rep.suspected_url, rep.description, rep.risk_score, rep.status, rep.reviewer_notes, rep.reviewed_by, rep.created_at, rep.updated_at);

      const insA = db.prepare('INSERT INTO quiz_attempts (id, user_id, client_id, score, total_questions, percentage, answers_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const a of oldAttempts) insA.run(a.id, a.user_id, a.client_id, a.score, a.total_questions, a.percentage, a.answers_json, a.created_at);
      db.exec('PRAGMA foreign_keys = ON;');
    } else {
      db.exec(schema);
    }
  } else {
    db.exec(schema);
  }

  // Safely add image_id columns for v3 screenshot/evidence uploads on existing DBs
  const curScanCols = db.prepare('PRAGMA table_info(scans)').all().map(c => c.name);
  if (!curScanCols.includes('image_id')) {
    db.exec('ALTER TABLE scans ADD COLUMN image_id INTEGER REFERENCES uploads(id) ON DELETE SET NULL;');
  }
  const curRepCols = db.prepare('PRAGMA table_info(scam_reports)').all().map(c => c.name);
  if (!curRepCols.includes('image_id')) {
    db.exec('ALTER TABLE scam_reports ADD COLUMN image_id INTEGER REFERENCES uploads(id) ON DELETE SET NULL;');
  }

  db.exec('PRAGMA user_version = 3;');

  // Seed default admin account (demo credentials clearly documented)
  const adminEmail = process.env.ADMIN_EMAIL || 'admin@shieldcheck.local';
  const adminPassword = process.env.ADMIN_PASSWORD || 'Admin@12345';
  const existingAdmin = db.prepare('SELECT id FROM users WHERE email = ?').get(adminEmail);
  let adminId;
  if (!existingAdmin) {
    const info = db.prepare(
      'INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)'
    ).run('Security Admin', adminEmail, hashPassword(adminPassword), 'admin');
    adminId = Number(info.lastInsertRowid);
  } else {
    adminId = existingAdmin.id;
  }

  // Seed threat rules idempotently (ensures new campus rules get added even on migrated DBs)
  const insRule = db.prepare(`
    INSERT OR IGNORE INTO threat_rules (rule_key, category, severity, weight, title, explanation, pattern, is_active, is_system, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
  `);
  for (const [key, cat, sev, weight, title, expl, pat] of SEED_RULES) {
    insRule.run(key, cat, sev, weight, title, expl, pat, adminId);
  }

  // Seed known indicators idempotently
  const insInd = db.prepare(`
    INSERT OR IGNORE INTO known_indicators (indicator_type, value, reputation, category, notes, source, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const [type, val, rep, cat, notes, src] of SEED_INDICATORS) {
    insInd.run(type, val, rep, cat, notes, src, adminId);
  }

  // Seed College Cybersecurity Challenge scenarios
  const chalCount = db.prepare('SELECT COUNT(*) AS c FROM challenge_scenarios').get().c;
  if (chalCount === 0) {
    const insC = db.prepare(`
      INSERT INTO challenge_scenarios (title, category, difficulty, xp_points, channel, scenario_text, hint, options_json, correct_index, explanation, sort_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    SEED_CHALLENGE.forEach((c, idx) => {
      insC.run(c.title, c.category, c.difficulty, c.xp, c.channel, c.text, c.hint, JSON.stringify(c.options), c.correct, c.explanation, idx);
    });
  }

  // Ensure Campus Leaderboard has the current CSE demo roster (replace legacy seed rows)
  db.prepare(`
    DELETE FROM challenge_attempts
    WHERE client_id = 'seed-demo'
      AND player_name IN ('Rohan K.', 'Ananya S.', 'Kabir M.', 'Diya P.', 'Monisha Navadurga')
  `).run();

  const existingLbNames = new Set(
    db.prepare("SELECT player_name FROM challenge_attempts WHERE client_id = 'seed-demo'").all().map(r => r.player_name)
  );
  const insLb = db.prepare(`
    INSERT INTO challenge_attempts (client_id, player_name, department, score, total_missions, percentage, total_xp, best_streak, elapsed_sec, badge)
    VALUES ('seed-demo', ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const [name, dept, score, total, pct, xp, streak, sec, badge] of SEED_LEADERBOARD) {
    if (!existingLbNames.has(name)) {
      insLb.run(name, dept, score, total, pct, xp, streak, sec, badge);
    }
  }

  // Seed quiz questions if empty
  const quizCount = db.prepare('SELECT COUNT(*) AS c FROM quiz_questions').get().c;
  if (quizCount === 0) {
    const insQ = db.prepare(`
      INSERT INTO quiz_questions (channel, sample_text, options_json, correct_index, explanation, sort_order)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    SEED_QUIZ.forEach((q, idx) => {
      insQ.run(q.channel, q.sample, JSON.stringify(q.options), q.correct, q.explanation, idx);
    });
  }

  // Seed initial sample scans & verified reports so Dashboard/Community Feed feel alive immediately
  const scanCount = db.prepare('SELECT COUNT(*) AS c FROM scans').get().c;
  if (scanCount === 0) {
    const rules = db.prepare('SELECT * FROM threat_rules WHERE is_active = 1').all();
    const indicators = db.prepare('SELECT * FROM known_indicators').all();

    const seedSamples = [
      { daysAgo: 4, text: 'URGENT NOTICE — Narcotics Control Bureau & CBI Cyber Cell. A FedEx parcel linked to your Aadhaar card has been seized with illegal drugs. You are under DIGITAL ARREST. Join Skype video call, do not tell family, and transfer to the RBI safe account within 2 hours.' },
      { daysAgo: 3, text: 'Dear Valued Customer, your SBI bank account will be BLOCKED tonight because your KYC update is expired. Verify OTP at hxxp://sbi-kyc-update-secure[.]xyz/login/verify' },
      { daysAgo: 2, text: 'Download Wedding_Invite_2026.apk to view venue map. Enable Unknown Sources and disable Play Protect. Install AnyDesk for help.' },
      { daysAgo: 1, text: 'Hi Priya, thanks for sending the meeting notes! Uploaded the revised project timeline to the shared folder for tomorrow at 10:30 AM.' },
      { daysAgo: 0, text: 'Dear User, electricity connection will be disconnected tonight at 9:30 PM. Pay immediately at http://bill-update-power.xyz/pay' }
    ];

    const insScan = db.prepare(`
      INSERT INTO scans (user_id, client_id, content_text, score, level, verdict, summary,
        phishing_score, url_score, arrest_score, malware_score,
        findings_json, highlights_json, urls_json, actions_json, source, created_at)
      VALUES (?, 'seed-demo', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seed', ?)
    `);
    const insFinding = db.prepare(`
      INSERT INTO scan_findings (scan_id, category, severity, weight, title, matched_text)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    for (const s of seedSamples) {
      const res = analyzeText(s.text, { rules, indicators });
      const ts = new Date(Date.now() - s.daysAgo * 86400_000).toISOString();
      const info = insScan.run(
        adminId, res.text, res.score, res.level, res.verdict, res.summary,
        res.categoryScores.phishing, res.categoryScores.url, res.categoryScores.arrest, res.categoryScores.malware,
        JSON.stringify(res.findings), JSON.stringify(res.highlights), JSON.stringify(res.urls), JSON.stringify(res.actions), ts
      );
      const scanId = Number(info.lastInsertRowid);
      for (const f of res.findings) {
        insFinding.run(scanId, f.category, f.severity, f.weight, f.title, f.match || '');
      }
    }
  }

  const reportCount = db.prepare('SELECT COUNT(*) AS c FROM scam_reports').get().c;
  if (reportCount === 0) {
    const insRep = db.prepare(`
      INSERT INTO scam_reports (user_id, client_id, category, channel, suspected_sender, suspected_url, description, risk_score, status, reviewer_notes, reviewed_by)
      VALUES (?, 'seed-demo', ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insRep.run(
      adminId, 'arrest', 'WhatsApp / Skype Call', '+91-9876500112', '',
      'Caller posed as CBI officer claiming a parcel with illegal drugs was linked to my Aadhaar and demanded a "safe account" transfer over video call.',
      96, 'verified', 'Confirmed active digital arrest extortion script.', adminId
    );
    insRep.run(
      adminId, 'phishing', 'SMS', 'VK-SBIALR', 'http://sbi-kyc-update-secure.xyz/login',
      'Fake bank KYC expiration alert pushing victims to enter net banking password and OTP.',
      100, 'verified', 'Domain added to malicious threat intelligence blocklist.', adminId
    );
    insRep.run(
      adminId, 'malware', 'WhatsApp Group', 'Unknown number', '',
      'Forwarded Wedding_Invite_2026.apk file instructing recipients to enable Unknown Sources and turn off Play Protect.',
      84, 'verified', 'Matches known Android banking trojan campaign.', adminId
    );
  }

  return { db, dbPath, adminEmail };
}

module.exports = {
  createDatabase,
  hashPassword,
  verifyPassword,
  hashToken,
  generateToken
};
