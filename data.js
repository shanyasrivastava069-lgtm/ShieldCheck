/**
 * Sample messages, Cybersecurity Awareness Library content, and Spot the Scam quiz.
 */
window.ShieldData = {
  samples: {
    digitalArrest: `URGENT NOTICE — Narcotics Control Bureau & CBI Cyber Cell.
A FedEx parcel linked to your Aadhaar card has been seized by Customs containing illegal MDMA drugs and 3 fake passports. A non-bailable arrest warrant and FIR have been registered for money laundering.
You are now under DIGITAL ARREST. Join the Skype video call immediately to record your statement. Keep your camera on, do not disconnect the call, and DO NOT inform family members as this is a strictly confidential investigation.
To clear your name, transfer the refundable asset verification fee to the RBI safe account within 2 hours.`,

    phishingSms: `Dear Valued Customer, your SBI bank account & UPI will be BLOCKED tonight at 11:59 PM because your KYC update is expired.
Act immediately to avoid suspension. Update PAN and verify your OTP at: hxxp://sbi-kyc-update-secure[.]xyz/login/verify`,

    maliciousApk: `Congratulations! You have received an exclusive Wedding Invitation card on WhatsApp. Please download and install Wedding_Invite_2026.apk to view venue details.
Note: Enable "Unknown Sources" in Settings and disable Play Protect if prompted. For help opening the file, install AnyDesk and share your 9-digit code with our support agent.`,

    deceptiveUrl: `Security Alert: Unusual sign-in detected on your PayPal account. Verify your password immediately to prevent closure: https://www.paypal.com.account-verify@paypa1-secure.top/signin?refund=claim`,

    safeMessage: `Hi Priya, thanks for sending over the meeting notes! I've uploaded the revised project timeline to the shared folder. Let's catch up tomorrow at 10:30 AM in Conference Room B to finalize the slides. Have a great evening!`,

    // Campus Hub samples
    internshipScam: `Congratulations! You are selected directly (no interview!) for a 2-month WFH Software Internship at Google Partner India with ₹65,000/month stipend.
Contact HR on Telegram or hr.placement2026@gmail.com immediately. Pay ₹1,999 refundable registration & laptop fee within 4 hours to lock your slot and submit your Aadhaar and bank details before joining: hxxp://internship-offer-india[.]xyz/confirm`,

    scholarshipScam: `NATIONAL SCHOLARSHIP ALERT: You are pre-approved for the PM Student Laptop & ₹50,000 Scholarship! Limited quota — claim within 2 hours before midnight.
Pay ₹499 processing fee & verify your OTP to credit the scholarship amount to your bank account: http://pm-scholarship-claim.top/verify`,

    collegeNoticeScam: `URGENT NOTICE FROM EXAM CELL — Controller of Examinations:
Your semester hall ticket will be CANCELLED and you will be debarred from exams tonight due to an unpaid ₹1,200 attendance fine. Do not call the HOD.
Pay immediately via personal UPI ID examcell.ramesh@okaxis or fill the grace marks form at bit.ly/exam-fine-2026`,

    qrUpiTrap: `upi://pay?pa=refunddesk99@ybl&pn=Hostel%20Mess%20Refund&am=3500&cu=INR&tn=Scan%20to%20Receive%20Refund`,
    qrWifiTrap: `WIFI:T:nopass;S:Free-College-Exam-WiFi;;`,
    qrFakePortal: `http://mycollege.ac.in.verify-student.xyz/login/attendance`,
    qrSafePortal: `https://scholarships.gov.in/Students`
  },

  guides: {
    phishing: {
      title: 'Phishing, Smishing & Deceptive URLs',
      intro: 'Phishing tricks you into handing over passwords, OTPs, card details, or money by pretending to be a trusted bank, delivery company, or brand — usually paired with panic and a lookalike web link.',
      redFlags: [
        '<strong>Manufactured urgency:</strong> "Account blocked tonight", "final warning", or "claim refund within 2 hours".',
        '<strong>Generic greetings:</strong> "Dear Customer" or awkward grammar/spelling from an official-sounding brand.',
        '<strong>Lookalike domains:</strong> Swapping <code>l</code> with <code>1</code>, <code>o</code> with <code>0</code>, or stuffing the brand name before the real domain.',
        '<strong>Unexpected link shorteners:</strong> <code>bit.ly</code> or <code>tinyurl</code> sent from unknown mobile numbers for banking alerts.',
        '<strong>Secret requests:</strong> Asking for OTP, CVV, UPI PIN, ATM PIN, or password to "cancel" a transaction.'
      ],
      defenses: [
        '<strong>Read the domain right-to-left:</strong> Stop at the first single <code>/</code>. The real owner is the last two words before that slash.',
        '<strong>Never log in from SMS links:</strong> Open your bank app or type the official address manually in a fresh browser tab.',
        '<strong>Enable 2FA / passkeys:</strong> Even if a password leaks, strong multi-factor authentication blocks most takeovers.',
        '<strong>Verify out-of-band:</strong> Call the customer care number printed on the back of your bank card — never the number in the SMS.'
      ],
      extraTitle: 'How to Read a Deceptive URL',
      extraHtml: `
        <p class="section-sub" style="margin-bottom:8px;">Attackers rely on people scanning left-to-right and trusting the brand name at the start:</p>
        <div class="anatomy-box">
          https://<span class="good">www.hdfcbank.com</span>.<span class="bad">kyc-verify-now.xyz</span>/login
        </div>
        <p style="font-size:0.86rem;color:var(--text-muted);margin:10px 0 12px;">
          The green part is just a fake <strong>subdomain</strong>. The browser actually connects to <strong style="color:var(--crit);">kyc-verify-now.xyz</strong>!
        </p>
        <div class="anatomy-box">
          https://www.paypal.com@<span class="bad">evil-portal.top</span>/signin
        </div>
        <p style="font-size:0.86rem;color:var(--text-muted);margin:10px 0 0;">
          Everything before the <code>@</code> symbol is ignored as a fake username. You land on <strong style="color:var(--crit);">evil-portal.top</strong>.
        </p>
      `
    },

    arrest: {
      title: 'Digital Arrest Scams',
      intro: 'Digital arrest is a high-pressure extortion scam where criminals impersonate Police, CBI, ED, Narcotics, Customs, or Judges on a video call — falsely accusing you of a crime and demanding money to "clear your name".',
      redFlags: [
        '<strong>Claims of "Digital Arrest":</strong> There is NO such legal concept under law. Real arrests happen in person with proper warrants.',
        '<strong>Fake seized parcels:</strong> Callers claim a courier in your name contained drugs, fake passports, or contraband linked to your Aadhaar.',
        '<strong>Studio-staged video calls:</strong> Scammers wear uniforms in front of printed agency logos on Skype, Zoom, or WhatsApp Video.',
        '<strong>Forced isolation:</strong> Ordering you not to hang up, keep your camera on, and tell zero family members ("national secret case").',
        '<strong>"Safe / RBI Verification Account":</strong> Telling you to move life savings temporarily for "asset verification" — the money is stolen instantly.'
      ],
      defenses: [
        '<strong>Just hang up immediately:</strong> No genuine officer will ask you to stay on a video call for hours or pay money to stop an arrest.',
        '<strong>Talk to someone in the room:</strong> Isolation is their strongest weapon. Tell a family member or friend what just happened.',
        '<strong>Verify independently:</strong> Visit or call your nearest local police station directly using an official directory.',
        '<strong>Report fast:</strong> In India, dial <code>1930</code> or report suspicious calls/messages via <code>cybercrime.gov.in</code> or <code>sancharsaathi.gov.in</code>.'
      ],
      extraTitle: 'The 5-Stage Digital Arrest Playbook',
      extraHtml: `
        <div class="stage-grid">
          <div class="stage-card"><span class="stage-num">1</span><strong>The Hook</strong><span>Automated call says a parcel or SIM in your name is blocked for illegal activity.</span></div>
          <div class="stage-card"><span class="stage-num">2</span><strong>The Transfer</strong><span>You are "connected" to a fake Police/CBI/Customs officer who quotes your name or ID.</span></div>
          <div class="stage-card"><span class="stage-num">3</span><strong>Fake Evidence</strong><span>Scammers send forged FIRs, arrest warrants, or court orders over WhatsApp.</span></div>
          <div class="stage-card"><span class="stage-num">4</span><strong>Isolation</strong><span>Video call interrogation begins; you are ordered to stay silent and tell no one.</span></div>
          <div class="stage-card"><span class="stage-num">5</span><strong>The Extortion</strong><span>Demands to transfer funds into a "safe/verification account" for "clearance".</span></div>
        </div>
      `
    },

    malware: {
      title: 'Malicious Applications & APK Traps',
      intro: 'Instead of stealing a password directly, attackers trick you into installing rogue Android apps (.apk), fake desktop installers, or legitimate remote-control apps — giving them access to your SMS OTPs, contacts, screen, and banking apps.',
      redFlags: [
        '<strong>WhatsApp APK files:</strong> Files named <code>Wedding_Invite.apk</code>, <code>Traffic_eChallan.apk</code>, <code>Electricity_Bill.apk</code>, or <code>Bank_Rewards.apk</code>.',
        '<strong>"Enable Unknown Sources":</strong> Being coached to override Android security warnings or turn off Google Play Protect.',
        '<strong>Remote-control apps on request:</strong> Strangers asking you to install AnyDesk, TeamViewer, QuickSupport, or RustDesk for "refunds" or "KYC help".',
        '<strong>Excessive permissions:</strong> A simple invitation card or PDF viewer asking for SMS, Call Logs, Contacts, or Accessibility Service access.',
        '<strong>Predatory fake loan/trading apps:</strong> Promising instant approval or guaranteed daily returns outside official app stores.'
      ],
      defenses: [
        '<strong>Never install APKs from chats:</strong> A real wedding invite or bill is an image or PDF — never an installable <code>.apk</code> file.',
        '<strong>Keep Play Protect turned ON:</strong> Check Google Play Store → Profile → Play Protect to scan for harmful apps.',
        '<strong>Guard Accessibility &amp; SMS permissions:</strong> Regularly review Settings → Apps → Special Access to spot unexpected apps.',
        '<strong>Never share screen-share codes:</strong> Sharing an AnyDesk/TeamViewer ID with a stranger lets them read every OTP arriving on your phone.'
      ],
      extraTitle: 'Dangerous Android Permissions to Watch Out For',
      extraHtml: `
        <div class="stage-grid">
          <div class="stage-card"><span class="stage-num">!</span><strong>SMS &amp; Notifications</strong><span>Allows malware to silently read and forward bank OTPs and verification codes.</span></div>
          <div class="stage-card"><span class="stage-num">!</span><strong>Accessibility Service</strong><span>Lets attackers read your screen, tap buttons, and steal banking PINs automatically.</span></div>
          <div class="stage-card"><span class="stage-num">!</span><strong>Display Over Apps</strong><span>Draws fake login screens directly on top of your real banking app to capture passwords.</span></div>
          <div class="stage-card"><span class="stage-num">!</span><strong>Device Admin</strong><span>Makes the malicious app very hard to uninstall through normal menus.</span></div>
        </div>
      `
    }
  },

  quiz: [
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
  ]
};
