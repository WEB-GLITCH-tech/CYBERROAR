// db/database.js — CyberRoar complete database layer
const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');
const DB_PATH = path.join(__dirname, '..', 'cyberroar.db');
let db = null;

async function initDb() {
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    db = new SQL.Database(fs.readFileSync(DB_PATH));
  } else {
    db = new SQL.Database();
  }
  createSchema();
  seedInitialData();
  console.log('  💾  Database ready:', DB_PATH);
}

function saveDb() {
  if (!db) return;
  try { fs.writeFileSync(DB_PATH, Buffer.from(db.export())); } catch(e) { console.error('DB save error:', e.message); }
}

function createSchema() {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      password TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'free',
      failed_logins INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')), last_login TEXT
    );
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY, user_id TEXT, type TEXT NOT NULL,
      input_text TEXT NOT NULL, input_url TEXT, score INTEGER NOT NULL,
      verdict TEXT NOT NULL, category TEXT, confidence INTEGER,
      signals TEXT, recommendation TEXT, ioc TEXT,
      reported_to_gov INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS community_reports (
      id TEXT PRIMARY KEY, user_id TEXT, identifier TEXT NOT NULL,
      scam_type TEXT NOT NULL, description TEXT,
      upvotes INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      admin_note TEXT,
      forwarded_to_gov INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS report_votes (
      report_id TEXT NOT NULL, user_id TEXT NOT NULL,
      PRIMARY KEY (report_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS intel_feed (
      id TEXT PRIMARY KEY, severity TEXT NOT NULL, icon TEXT NOT NULL,
      title TEXT NOT NULL, description TEXT NOT NULL, source TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS platform_stats (
      key TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS admin_sessions (
      token TEXT PRIMARY KEY,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS gov_forward_log (
      id TEXT PRIMARY KEY,
      report_id TEXT,
      scan_id TEXT,
      agency TEXT NOT NULL,
      payload TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'sent',
      sent_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS login_attempts (
      id TEXT PRIMARY KEY,
      ip TEXT NOT NULL,
      email TEXT,
      success INTEGER NOT NULL DEFAULT 0,
      attempted_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
    CREATE INDEX IF NOT EXISTS idx_scans_date ON scans(created_at);
    CREATE INDEX IF NOT EXISTS idx_reports_votes ON community_reports(upvotes);
    CREATE INDEX IF NOT EXISTS idx_login_ip ON login_attempts(ip, attempted_at);
  `);
  saveDb();
}

function seedInitialData() {
  const sc = queryOne('SELECT COUNT(*) as c FROM platform_stats');
  if (sc.c === 0) {
    run(`INSERT INTO platform_stats (key,value) VALUES ('threats_detected',1284)`);
    run(`INSERT INTO platform_stats (key,value) VALUES ('suspicious_today',342)`);
    run(`INSERT INTO platform_stats (key,value) VALUES ('community_reports',47000)`);
    run(`INSERT INTO platform_stats (key,value) VALUES ('total_scans',8900)`);
  }
  const ic = queryOne('SELECT COUNT(*) as c FROM intel_feed');
  if (ic.c === 0) {
    const items = [
      ['intel_1','critical','⚠️','Mass KYC Phishing Campaign Detected','Coordinated campaign targeting SBI, HDFC, and Paytm customers via SMS. 12,000+ reports in 24h.','CyberRoar Intel',new Date(Date.now()-2*3600000).toISOString()],
      ['intel_2','high','📞','IVR Robocall Scam — TRAI Impersonation','Automated calls claiming SIM disconnection. Victims directed to call back numbers from call centers.','Community Reports',new Date(Date.now()-5*3600000).toISOString()],
      ['intel_3','critical','💸','Fake Loan App Wave — Google Play','7 fraudulent loan apps removed from Play Store. Collected contacts and photos for extortion.','CyberRoar Intel',new Date(Date.now()-8*3600000).toISOString()],
      ['intel_4','med','🔗','New Phishing Kit Targeting UPI Users','Sophisticated pages mimicking PhonePe and GPay. Valid SSL certs. Spread via WhatsApp.','Threat Research',new Date(Date.now()-12*3600000).toISOString()],
      ['intel_5','high','💼','Fake Job Offer Campaign — IT Sector','Fraudulent offers from fake Infosys/TCS HRs. Victims asked to pay processing fee.','Community Reports',new Date(Date.now()-24*3600000).toISOString()],
    ];
    for (const i of items) run(`INSERT INTO intel_feed (id,severity,icon,title,description,source,created_at) VALUES (?,?,?,?,?,?,?)`, i);
  }
  const rc = queryOne('SELECT COUNT(*) as c FROM community_reports');
  if (rc.c === 0) {
    const reps = [
      ['rep_1','+91 9988776655','Phone Scam (KYC/Bank)','Calls claiming to be from SBI KYC, asks for OTP',428,'verified'],
      ['rep_2','+91 8877665544','Lottery / Prize Fraud','Calls about winning a lottery prize, asks for fee',312,'verified'],
      ['rep_3','loan-offer-fast.in','Loan App Fraud','Fake instant loan site, collects Aadhaar then extorts',287,'verified'],
      ['rep_4','+91 7766554433','Phone Scam (KYC/Bank)','Pretends to be TRAI, threatens SIM disconnection',198,'verified'],
      ['rep_5','sbi-kyc-verify.net','Phishing Email','Fake SBI site asking for net banking credentials',156,'pending'],
    ];
    for (const r of reps) run(`INSERT INTO community_reports (id,identifier,scam_type,description,upvotes,status) VALUES (?,?,?,?,?,?)`, r);
  }
  saveDb();
}

function run(sql, params = []) { db.run(sql, params); saveDb(); }
function query(sql, params = []) {
  const stmt = db.prepare(sql);
  if (params.length) stmt.bind(params);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}
function queryOne(sql, params = []) { return query(sql, params)[0] || null; }

module.exports = { initDb, run, query, queryOne, saveDb };
