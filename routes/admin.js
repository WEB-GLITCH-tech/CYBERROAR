// routes/admin.js — Complete admin panel API
// POST /api/admin/login              — admin login
// GET  /api/admin/dashboard          — overview stats
// GET  /api/admin/reports            — all community reports (paginated)
// PUT  /api/admin/reports/:id/status — verify / reject a report
// GET  /api/admin/scans              — all scans
// GET  /api/admin/users              — all users
// POST /api/admin/forward/:reportId  — forward report to government agency
// GET  /api/admin/forward-log        — see all forwarded reports

const express = require('express');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { run, query, queryOne } = require('../db/database');
const { requireAdmin } = require('../middleware/auth');
const router = express.Router();

// ─── ADMIN LOGIN ──────────────────────────────────────────────────────────────
// Credentials set in .env: ADMIN_EMAIL + ADMIN_PASSWORD
router.post('/login', (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required.' });

    const adminEmail    = process.env.ADMIN_EMAIL;
    const adminPassword = process.env.ADMIN_PASSWORD;

    if (!adminEmail || !adminPassword) {
      return res.status(500).json({ error: 'Admin credentials not configured. Add ADMIN_EMAIL and ADMIN_PASSWORD to your .env file.' });
    }
    if (email !== adminEmail || password !== adminPassword) {
      return res.status(401).json({ error: 'Invalid admin credentials.' });
    }

    const token = jwt.sign(
      { email, role: 'admin', name: 'Admin' },
      process.env.JWT_SECRET,
      { expiresIn: '8h' }
    );
    res.json({ message: 'Admin login successful.', token });
  } catch(err) {
    console.error('Admin login error:', err);
    res.status(500).json({ error: 'Login failed.' });
  }
});

// ─── DASHBOARD OVERVIEW ───────────────────────────────────────────────────────
router.get('/dashboard', requireAdmin, (req, res) => {
  try {
    const totalUsers    = queryOne('SELECT COUNT(*) as c FROM users');
    const totalScans    = queryOne('SELECT COUNT(*) as c FROM scans');
    const totalReports  = queryOne('SELECT COUNT(*) as c FROM community_reports');
    const pendingReports= queryOne(`SELECT COUNT(*) as c FROM community_reports WHERE status='pending'`);
    const scamScans     = queryOne(`SELECT COUNT(*) as c FROM scans WHERE verdict IN ('SCAM','PHISHING')`);
    const forwarded     = queryOne('SELECT COUNT(*) as c FROM gov_forward_log');
    const todayScans    = queryOne(`SELECT COUNT(*) as c FROM scans WHERE date(created_at)=date('now')`);
    const todayReports  = queryOne(`SELECT COUNT(*) as c FROM community_reports WHERE date(created_at)=date('now')`);

    // Recent activity
    const recentScans = query(`SELECT type, verdict, score, input_text, created_at FROM scans ORDER BY created_at DESC LIMIT 8`);
    const recentReports = query(`SELECT identifier, scam_type, upvotes, status, created_at FROM community_reports ORDER BY created_at DESC LIMIT 8`);

    // Verdict breakdown
    const verdictBreakdown = query(`SELECT verdict, COUNT(*) as count FROM scans GROUP BY verdict ORDER BY count DESC`);

    // Top reported identifiers
    const topReported = query(`SELECT identifier, scam_type, upvotes, status FROM community_reports ORDER BY upvotes DESC LIMIT 5`);

    // Scans per day last 7 days
    const scansPerDay = query(`
      SELECT date(created_at) as day, COUNT(*) as total,
        SUM(CASE WHEN verdict IN ('SCAM','PHISHING') THEN 1 ELSE 0 END) as threats
      FROM scans WHERE created_at >= datetime('now','-7 days')
      GROUP BY date(created_at) ORDER BY day ASC`);

    res.json({
      stats: {
        total_users: totalUsers.c,
        total_scans: totalScans.c,
        total_reports: totalReports.c,
        pending_reviews: pendingReports.c,
        scam_detections: scamScans.c,
        forwarded_to_gov: forwarded.c,
        today_scans: todayScans.c,
        today_reports: todayReports.c,
      },
      recent_scans: recentScans.map(s => ({...s, preview: (s.input_text||'').slice(0,60)+'...'})),
      recent_reports: recentReports,
      verdict_breakdown: verdictBreakdown,
      top_reported: topReported,
      scans_per_day: scansPerDay,
    });
  } catch(err) {
    console.error('Admin dashboard error:', err);
    res.status(500).json({ error: 'Failed to load dashboard.' });
  }
});

// ─── ALL COMMUNITY REPORTS ────────────────────────────────────────────────────
router.get('/reports', requireAdmin, (req, res) => {
  try {
    const limit  = Math.min(parseInt(req.query.limit)||50, 200);
    const offset = parseInt(req.query.offset)||0;
    const status = req.query.status; // filter: pending | verified | rejected
    const search = req.query.search;

    let sql = `SELECT cr.*, u.name as reporter_name, u.email as reporter_email
               FROM community_reports cr
               LEFT JOIN users u ON cr.user_id = u.id WHERE 1=1`;
    const params = [];

    if (status && ['pending','verified','rejected'].includes(status)) {
      sql += ' AND cr.status = ?'; params.push(status);
    }
    if (search) {
      sql += ' AND (cr.identifier LIKE ? OR cr.description LIKE ?)';
      params.push(`%${search}%`, `%${search}%`);
    }
    sql += ' ORDER BY cr.created_at DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);

    const reports = query(sql, params);
    const total = queryOne('SELECT COUNT(*) as c FROM community_reports');
    res.json({ reports, total: total.c, limit, offset });
  } catch(err) {
    console.error('Admin get reports error:', err);
    res.status(500).json({ error: 'Failed to get reports.' });
  }
});

// ─── UPDATE REPORT STATUS ─────────────────────────────────────────────────────
router.put('/reports/:id/status', requireAdmin, (req, res) => {
  try {
    const { status, admin_note } = req.body;
    if (!['pending','verified','rejected'].includes(status)) {
      return res.status(400).json({ error: 'Status must be: pending, verified, or rejected.' });
    }
    const report = queryOne('SELECT id FROM community_reports WHERE id=?', [req.params.id]);
    if (!report) return res.status(404).json({ error: 'Report not found.' });

    run('UPDATE community_reports SET status=?, admin_note=? WHERE id=?',
      [status, admin_note||null, req.params.id]);

    res.json({ message: `Report marked as ${status}.` });
  } catch(err) {
    console.error('Update report status error:', err);
    res.status(500).json({ error: 'Failed to update report.' });
  }
});

// ─── ALL SCANS ────────────────────────────────────────────────────────────────
router.get('/scans', requireAdmin, (req, res) => {
  try {
    const limit  = Math.min(parseInt(req.query.limit)||50, 200);
    const offset = parseInt(req.query.offset)||0;
    const verdict = req.query.verdict;

    let sql = `SELECT s.id, s.type, s.verdict, s.score, s.category, s.ioc,
                 s.input_text, s.created_at, u.name as user_name, u.email as user_email
               FROM scans s LEFT JOIN users u ON s.user_id = u.id WHERE 1=1`;
    const params = [];
    if (verdict && ['SCAM','PHISHING','SUSPICIOUS','SAFE'].includes(verdict)) {
      sql += ' AND s.verdict=?'; params.push(verdict);
    }
    sql += ' ORDER BY s.created_at DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);

    const scans = query(sql, params);
    const total = queryOne('SELECT COUNT(*) as c FROM scans');
    res.json({ scans: scans.map(s => ({...s, preview: (s.input_text||'').slice(0,80)+'...'})), total: total.c });
  } catch(err) {
    console.error('Admin get scans error:', err);
    res.status(500).json({ error: 'Failed to get scans.' });
  }
});

// ─── ALL USERS ────────────────────────────────────────────────────────────────
router.get('/users', requireAdmin, (req, res) => {
  try {
    const limit  = Math.min(parseInt(req.query.limit)||50, 200);
    const offset = parseInt(req.query.offset)||0;
    const users = query(`
      SELECT u.id, u.email, u.name, u.plan, u.created_at, u.last_login, u.failed_logins, u.locked_until,
        (SELECT COUNT(*) FROM scans WHERE user_id=u.id) as scan_count,
        (SELECT COUNT(*) FROM community_reports WHERE user_id=u.id) as report_count
      FROM users u ORDER BY u.created_at DESC LIMIT ? OFFSET ?`, [limit, offset]);
    const total = queryOne('SELECT COUNT(*) as c FROM users');
    res.json({ users, total: total.c });
  } catch(err) {
    console.error('Admin get users error:', err);
    res.status(500).json({ error: 'Failed to get users.' });
  }
});

// ─── FORWARD REPORT TO GOV ───────────────────────────────────────────────────
// This prepares a formatted report you can send to Indian cybercrime agencies.
// It does NOT auto-submit (you need to be registered with each agency's API).
// Instead it logs the intent and gives you the formatted data to copy/paste.
router.post('/forward/:reportId', requireAdmin, (req, res) => {
  try {
    const { agency } = req.body; // 'cybercrime_gov' | 'trai' | 'cert_in' | 'rbi'
    const report = queryOne('SELECT * FROM community_reports WHERE id=?', [req.params.reportId]);
    if (!report) return res.status(404).json({ error: 'Report not found.' });

    const agencyNames = {
      cybercrime_gov: 'National Cybercrime Reporting Portal (cybercrime.gov.in)',
      trai: 'TRAI — Telecom Regulatory Authority of India',
      cert_in: 'CERT-In — Indian Computer Emergency Response Team',
      rbi: 'RBI SACHET — Reserve Bank of India',
    };
    if (!agencyNames[agency]) return res.status(400).json({ error: 'Unknown agency.' });

    // Build formatted report payload
    const payload = {
      agency: agencyNames[agency],
      report_date: new Date().toISOString(),
      identifier: report.identifier,
      scam_type: report.scam_type,
      description: report.description,
      community_votes: report.upvotes,
      status: report.status,
      platform: 'CyberRoar Threat Intelligence Platform',
      submission_urls: {
        cybercrime_gov: 'https://cybercrime.gov.in/Webform/Accept.aspx',
        trai: 'https://www.trai.gov.in/complaints',
        cert_in: 'https://www.cert-in.org.in/CIRT/reportIncident',
        rbi: 'https://sachet.rbi.org.in',
      }
    };

    const logId = uuidv4();
    run('INSERT INTO gov_forward_log (id,report_id,agency,payload,status) VALUES (?,?,?,?,?)',
      [logId, report.id, agency, JSON.stringify(payload), 'prepared']);
    run('UPDATE community_reports SET forwarded_to_gov=1 WHERE id=?', [report.id]);

    res.json({
      message: `Report prepared for ${agencyNames[agency]}`,
      log_id: logId,
      payload,
      next_steps: [
        `1. Visit: ${payload.submission_urls[agency]}`,
        '2. Use the formatted data below to fill the report form.',
        '3. Screenshot the confirmation and keep for records.',
        '4. Mark this report as verified in your admin panel.'
      ]
    });
  } catch(err) {
    console.error('Forward error:', err);
    res.status(500).json({ error: 'Failed to prepare forward.' });
  }
});

// ─── FORWARD LOG ─────────────────────────────────────────────────────────────
router.get('/forward-log', requireAdmin, (req, res) => {
  try {
    const log = query('SELECT * FROM gov_forward_log ORDER BY sent_at DESC LIMIT 50');
    res.json({ log });
  } catch(err) { res.status(500).json({ error: 'Failed to get forward log.' }); }
});

// ─── UNLOCK A USER ACCOUNT ───────────────────────────────────────────────────
router.post('/users/:id/unlock', requireAdmin, (req, res) => {
  try {
    run('UPDATE users SET locked_until=NULL, failed_logins=0 WHERE id=?', [req.params.id]);
    res.json({ message: 'Account unlocked.' });
  } catch(err) { res.status(500).json({ error: 'Failed to unlock account.' }); }
});

module.exports = router;
