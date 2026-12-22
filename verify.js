/**
 * ShieldCheck Full-Stack End-to-End Verification Script
 * Spins up the server with an in-memory SQLite DB and tests all routes, auth, RBAC, and DB persistence.
 */
'use strict';

const assert = require('node:assert/strict');
const { createServer } = require('./server');

async function req(base, path, { method = 'GET', body, cookie } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (cookie) headers['Cookie'] = cookie;
  const res = await fetch(base + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* CSV/HTML */ }
  const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  return { status: res.status, headers: res.headers, text, json, setCookies };
}

function mergeCookies(prev, setCookies) {
  const map = new Map();
  if (prev) {
    for (const p of prev.split(';')) {
      const i = p.indexOf('=');
      if (i > -1) map.set(p.slice(0, i).trim(), p.slice(i + 1).trim());
    }
  }
  for (const sc of setCookies) {
    const first = sc.split(';')[0];
    const i = first.indexOf('=');
    if (i > -1) map.set(first.slice(0, i).trim(), first.slice(i + 1).trim());
  }
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

async function run() {
  const { server, db } = createServer({ dbPath: ':memory:' });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const base = `http://127.0.0.1:${addr.port}`;

  let passed = 0;
  const ok = (name) => { passed += 1; console.log(`  PASS  ${name}`); };

  try {
    // 1. Static files & path isolation
    const home = await req(base, '/');
    assert.equal(home.status, 200);
    assert.ok(home.text.includes('ShieldCheck'));
    assert.equal(home.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    ok('Static index.html served with security headers');

    const secretLeak = await req(base, '/server.js');
    assert.equal(secretLeak.status, 404);
    const schemaLeak = await req(base, '/schema.sql');
    assert.equal(schemaLeak.status, 404);
    const dbLeak = await req(base, '/database.js');
    assert.equal(dbLeak.status, 404);
    const verifyLeak = await req(base, '/verify.js');
    assert.equal(verifyLeak.status, 404);
    ok('Private backend/schema files blocked (404)');

    // 2. Health check
    const health = await req(base, '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.engine, 'node:sqlite');
    assert.ok(health.json.counts.rules >= 20);
    assert.ok(health.json.counts.scans >= 5);
    ok(`Health check OK (${health.json.counts.rules} rules, ${health.json.counts.scans} seed scans)`);

    // 3. Anonymous scan + persistence
    let guestCookie = mergeCookies('', health.setCookies);
    const scan1 = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { text: 'URGENT: You are under DIGITAL ARREST by CBI. Stay on Skype video call and transfer to RBI safe account.' }
    });
    guestCookie = mergeCookies(guestCookie, scan1.setCookies);
    assert.equal(scan1.status, 200);
    assert.equal(scan1.json.saved, true);
    assert.ok(scan1.json.score >= 88, `Expected >= 88, got ${scan1.json.score}`);
    ok(`Analyze digital arrest saved scan #${scan1.json.id} (${scan1.json.score}/100)`);

    const scanSafe = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { text: '=cmd|calc!A0 Hi team, please check the official portal https://www.onlinesbi.sbi/personal/home.html' }
    });
    assert.equal(scanSafe.status, 200);
    assert.equal(scanSafe.json.score, 0);
    ok('Official allowlisted URL scored 0/100');

    // 4. Scans list, detail & CSV formula neutralization
    const list = await req(base, '/api/scans?limit=10', { cookie: guestCookie });
    assert.equal(list.status, 200);
    assert.ok(list.json.items.length >= 2);
    const detail = await req(base, `/api/scans/${scan1.json.id}`, { cookie: guestCookie });
    assert.equal(detail.status, 200);
    assert.equal(detail.json.id, scan1.json.id);

    const csv = await req(base, '/api/scans/export?format=csv', { cookie: guestCookie });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes(`"'=cmd|calc!A0`), 'CSV formula injection must be neutralized!');
    ok('Scans CRUD + CSV export formula-injection protection');

    // 5. Stats aggregations
    const stats = await req(base, '/api/stats', { cookie: guestCookie });
    assert.equal(stats.status, 200);
    assert.ok(stats.json.totalScans >= 7);
    assert.equal(stats.json.dailyActivity.length, 7);
    assert.ok(stats.json.topRules.length > 0);
    ok(`Stats SQL aggregations verified (avg=${stats.json.avgScore}, total=${stats.json.totalScans})`);

    // 6. Quiz (server-side grading, no leaked answers)
    const qs = await req(base, '/api/quiz/questions', { cookie: guestCookie });
    assert.equal(qs.status, 200);
    assert.equal(qs.json.items.length, 6);
    assert.equal(qs.json.items[0].correct_index, undefined);
    const attempt = await req(base, '/api/quiz/attempts', {
      method: 'POST',
      cookie: guestCookie,
      body: { answers: [{ questionId: qs.json.items[0].id, selectedIndex: 1 }] }
    });
    assert.equal(attempt.status, 201);
    assert.equal(attempt.json.score, 1);
    ok('Quiz served without answer leak & graded/persisted server-side');

    // 7. Register regular user + RBAC enforcement
    const reg = await req(base, '/api/auth/register', {
      method: 'POST',
      body: { name: 'Alice Test', email: 'alice@example.com', password: 'StrongPassword123' }
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.user.role, 'user');
    const userCookie = mergeCookies('', reg.setCookies);

    const forbidden = await req(base, '/api/indicators', {
      method: 'POST',
      cookie: userCookie,
      body: { indicatorType: 'domain', value: 'bad.example', reputation: 'malicious', category: 'url' }
    });
    assert.equal(forbidden.status, 403);
    ok('RBAC blocked non-admin from creating threat indicator (403)');

    // 8. Community report -> Admin verify -> auto-promote to Threat Intel -> live scan boost
    const report = await req(base, '/api/reports', {
      method: 'POST',
      cookie: userCookie,
      body: {
        category: 'phishing',
        channel: 'SMS',
        suspectedUrl: 'http://brand-new-trap.click/verify',
        description: 'Received SMS claiming my parcel is stuck and demanding card details.'
      }
    });
    assert.equal(report.status, 201);
    const repId = report.json.item.id;

    // Login as seeded admin
    const adminLogin = await req(base, '/api/auth/login', {
      method: 'POST',
      body: { email: 'admin@shieldcheck.local', password: process.env.ADMIN_PASSWORD || 'Admin@12345' }
    });
    assert.equal(adminLogin.status, 200);
    assert.equal(adminLogin.json.user.role, 'admin');
    const adminCookie = mergeCookies('', adminLogin.setCookies);

    const verify = await req(base, `/api/reports/${repId}`, {
      method: 'PATCH',
      cookie: adminCookie,
      body: { status: 'verified', promoteToIntel: true, reviewerNotes: 'Confirmed phish.' }
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.promotedDomain, 'brand-new-trap.click');

    const intelScan = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: adminCookie,
      body: { text: 'Check http://brand-new-trap.click/info' }
    });
    assert.ok(intelScan.json.findings.some(f => f.title.includes('Threat Intel Match: malicious domain')));
    assert.ok(intelScan.json.score >= 72);
    ok('Verified report auto-promoted domain to Threat Intel & boosted live scan');

    // 9. Dynamic detection rule create -> live match -> toggle OFF -> delete
    const customRule = await req(base, '/api/rules', {
      method: 'POST',
      cookie: adminCookie,
      body: {
        title: 'Fake customs release code',
        category: 'arrest',
        severity: 'high',
        weight: 25,
        pattern: '\\bcustoms\\s+release\\s+code\\b',
        explanation: 'Scammers invent fake release codes to demand upfront fees.'
      }
    });
    assert.equal(customRule.status, 201);
    const ruleId = customRule.json.item.id;

    const rHit = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: adminCookie,
      body: { text: 'Pay now for your customs release code.' }
    });
    assert.ok(rHit.json.findings.some(f => f.title === 'Fake customs release code'));

    await req(base, `/api/rules/${ruleId}`, {
      method: 'PATCH',
      cookie: adminCookie,
      body: { isActive: false }
    });
    const rMiss = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: adminCookie,
      body: { text: 'Pay now for your customs release code.' }
    });
    assert.ok(!rMiss.json.findings.some(f => f.title === 'Fake customs release code'));

    const delRule = await req(base, `/api/rules/${ruleId}`, { method: 'DELETE', cookie: adminCookie });
    assert.equal(delRule.status, 200);
    ok('Dynamic DB detection rule create -> match -> toggle OFF -> delete');

    // 10. Logout invalidates session
    await req(base, '/api/auth/logout', { method: 'POST', cookie: adminCookie });
    const meAfter = await req(base, '/api/auth/me', { cookie: adminCookie });
    assert.equal(meAfter.json.user, null);
    ok('Logout invalidated DB session');

    // 11. Fake Internship & Placement Detector
    const intScan = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: {
        mode: 'internship',
        meta: { hrEmail: 'hr.careers@gmail.com', feeAmount: '1999' },
        text: 'Direct selection with no interview! Pay ₹1,999 registration fee for WFH internship: http://internship-offer-india.xyz/pay'
      }
    });
    assert.equal(intScan.status, 200);
    assert.ok(intScan.json.score >= 85, `Expected internship score >= 85, got ${intScan.json.score}`);
    assert.ok(intScan.json.categoryScores.internship >= 50);
    ok(`Fake Internship Detector scored ${intScan.json.score}/100 (internship=${intScan.json.categoryScores.internship})`);

    // 12. Fake Scholarship Detector
    const schScan = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: {
        mode: 'scholarship',
        meta: { feeAmount: '499' },
        text: 'National Scholarship approved! Pay ₹499 processing fee & share OTP at http://pm-scholarship-claim.top/verify'
      }
    });
    assert.equal(schScan.status, 200);
    assert.ok(schScan.json.score >= 85, `Expected scholarship score >= 85, got ${schScan.json.score}`);
    assert.ok(schScan.json.categoryScores.scholarship >= 50);
    ok(`Fake Scholarship Detector scored ${schScan.json.score}/100 (scholarship=${schScan.json.categoryScores.scholarship})`);

    // 13. College QR Code Safety Checker (UPI refund trap, rogue Wi-Fi, safe NSP)
    const qrUpi = await req(base, '/api/qr/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: {
        payload: 'upi://pay?pa=refunddesk99@ybl&pn=Hostel%20Refund&am=3500&tn=Receive%20Refund',
        claimedPurpose: 'Hostel mess refund'
      }
    });
    assert.equal(qrUpi.status, 200);
    assert.equal(qrUpi.json.qrDetails.type, 'upi');
    assert.ok(qrUpi.json.score >= 75, `Expected UPI trap >= 75, got ${qrUpi.json.score}`);

    const qrWifi = await req(base, '/api/qr/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { payload: 'WIFI:T:nopass;S:Free-College-Exam-WiFi;;' }
    });
    assert.equal(qrWifi.status, 200);
    assert.equal(qrWifi.json.qrDetails.type, 'wifi');
    assert.ok(qrWifi.json.score >= 45);

    const qrScript = await req(base, '/api/qr/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { payload: 'javascript:alert(document.cookie)' }
    });
    assert.equal(qrScript.status, 200);
    assert.equal(qrScript.json.qrDetails.type, 'script');
    assert.ok(qrScript.json.score >= 75);

    const qrSafe = await req(base, '/api/qr/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { payload: 'https://scholarships.gov.in/Students' }
    });
    assert.equal(qrSafe.status, 200);
    assert.equal(qrSafe.json.score, 0);
    ok('QR Code Safety Checker (UPI trap, Rogue Wi-Fi, JS URI, Safe NSP)');

    // 14. Fake College Notice Detector
    const notScan = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: {
        mode: 'notice',
        meta: { collegeDomain: 'mycollege.ac.in', hrEmail: 'examcell.notice@gmail.com' },
        text: 'Hall ticket will be cancelled tonight! Pay attendance fine to examcell.ramesh@okaxis or click http://fake-exam.xyz/pay'
      }
    });
    assert.equal(notScan.status, 200);
    assert.ok(notScan.json.score >= 75);
    assert.ok(notScan.json.findings.some(f => f.title.includes('official college domain')));
    ok(`Fake College Notice Detector scored ${notScan.json.score}/100 with domain mismatch check`);

    // 15. College Cybersecurity Challenge + Leaderboard
    const chalScenarios = await req(base, '/api/challenge/scenarios', { cookie: guestCookie });
    assert.equal(chalScenarios.status, 200);
    assert.equal(chalScenarios.json.items.length, 10);
    assert.equal(chalScenarios.json.items[0].correct_index, undefined);

    const chalSubmit = await req(base, '/api/challenge/submit', {
      method: 'POST',
      cookie: guestCookie,
      body: {
        playerName: 'Test Defender',
        department: 'CSE',
        elapsedSec: 60,
        answers: chalScenarios.json.items.map(s => ({ scenarioId: s.id, selectedIndex: 1, usedHint: false }))
      }
    });
    assert.equal(chalSubmit.status, 201);
    assert.ok(chalSubmit.json.totalXp > 0);
    assert.ok(chalSubmit.json.rank >= 1);

    const lb = await req(base, '/api/challenge/leaderboard?department=CSE', { cookie: guestCookie });
    assert.equal(lb.status, 200);
    assert.ok(lb.json.items.some(p => p.player_name === 'Test Defender'));
    ok(`College Challenge graded server-side (${chalSubmit.json.score}/10, ${chalSubmit.json.totalXp} XP, ${chalSubmit.json.badge}) & Leaderboard OK`);

    // 16. Image upload: reject spoofed PNG (HTML bytes), accept valid PNG, link to scan & report, fetch & delete
    const fakePng = 'data:image/png;base64,' + Buffer.from('<script>alert(1)</script>').toString('base64');
    const badUpload = await req(base, '/api/uploads', {
      method: 'POST',
      cookie: guestCookie,
      body: { filename: 'evil.png', dataUrl: fakePng, purpose: 'scan' }
    });
    assert.equal(badUpload.status, 400);

    // Minimal valid 1x1 PNG buffer
    const validPngBuf = Buffer.from(
      '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
      'hex'
    );
    const up = await req(base, '/api/uploads', {
      method: 'POST',
      cookie: guestCookie,
      body: { filename: 'screenshot.png', dataUrl: `data:image/png;base64,${validPngBuf.toString('base64')}`, purpose: 'scan' }
    });
    assert.equal(up.status, 201);
    assert.equal(up.json.mimeType, 'image/png');
    const imgGet = await req(base, up.json.url, { cookie: guestCookie });
    assert.equal(imgGet.status, 200);
    assert.equal(imgGet.headers.get('content-type'), 'image/png');
    assert.equal(imgGet.headers.get('x-content-type-options'), 'nosniff');

    const imgScan = await req(base, '/api/analyze', {
      method: 'POST',
      cookie: guestCookie,
      body: { text: 'Suspicious screenshot message with urgent otp request', imageId: up.json.id }
    });
    assert.equal(imgScan.status, 200);
    assert.equal(imgScan.json.imageId, up.json.id);
    assert.equal(imgScan.json.imageUrl, up.json.url);

    const imgRep = await req(base, '/api/reports', {
      method: 'POST',
      cookie: guestCookie,
      body: { category: 'notice', channel: 'WhatsApp', description: 'Forged exam notice screenshot attached.', imageId: up.json.id }
    });
    assert.equal(imgRep.status, 201);
    assert.equal(imgRep.json.item.image_url, up.json.url);

    const imgDel = await req(base, up.json.url, { method: 'DELETE', cookie: guestCookie });
    assert.equal(imgDel.status, 200);
    ok('Image upload (magic-byte check, PNG persist, link to scan & report, GET, DELETE)');

    console.log(`\nALL ${passed} END-TO-END CHECKS PASSED!`);
  } finally {
    server.close();
    db.close();
  }
}

run().catch(err => {
  console.error('VERIFICATION FAILED:', err);
  process.exit(1);
});
