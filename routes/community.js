// routes/community.js — community reports + "Report This" from scan result
const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { run, query, queryOne } = require('../db/database');
const { optionalAuth, requireAuth } = require('../middleware/auth');
const router = express.Router();

const SCAM_TYPES = ['Phone Scam (KYC/Bank)','Lottery / Prize Fraud','Job Offer Scam','Loan App Fraud','UPI / Payment Scam','Phishing Email','Romance Scam','Crypto Fraud','Other'];

router.post('/report', optionalAuth, (req, res) => {
  try {
    const { identifier, scam_type, description } = req.body;
    if (!identifier || !scam_type) return res.status(400).json({ error: 'Identifier and scam type are required.' });
    if (identifier.trim().length < 3) return res.status(400).json({ error: 'Please provide a valid phone number, email, or URL.' });
    // Check if already reported and just upvote
    const existing = queryOne('SELECT id FROM community_reports WHERE identifier = ?', [identifier.trim()]);
    if (existing) {
      run('UPDATE community_reports SET upvotes = upvotes + 1 WHERE identifier = ?', [identifier.trim()]);
      return res.status(200).json({ message: 'This has already been reported. Your vote has been added! 🛡️', report_id: existing.id, already_existed: true });
    }
    const id = uuidv4();
    run('INSERT INTO community_reports (id,user_id,identifier,scam_type,description) VALUES (?,?,?,?,?)',
      [id, req.user?.id||null, identifier.trim(), scam_type, (description||'').trim().slice(0,500)]);
    run(`UPDATE platform_stats SET value=value+1 WHERE key='community_reports'`);
    res.status(201).json({ message: 'Report submitted! Thank you for keeping the community safe. 🛡️', report_id: id });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to submit report.' }); }
});

// "Report This" — quick report directly from a scan result
router.post('/report-scan/:scanId', optionalAuth, (req, res) => {
  try {
    const scan = queryOne('SELECT * FROM scans WHERE id = ?', [req.params.scanId]);
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    if (!scan.ioc || scan.ioc === 'N/A') return res.status(400).json({ error: 'No specific indicator to report from this scan.' });
    const existing = queryOne('SELECT id FROM community_reports WHERE identifier = ?', [scan.ioc]);
    if (existing) {
      run('UPDATE community_reports SET upvotes = upvotes + 1 WHERE id = ?', [existing.id]);
      return res.json({ message: 'Already reported — your vote added!', report_id: existing.id });
    }
    const id = uuidv4();
    run('INSERT INTO community_reports (id,user_id,identifier,scam_type,description,status) VALUES (?,?,?,?,?,?)',
      [id, req.user?.id||null, scan.ioc, scan.category||'Other', `Reported from scan result. Original: ${scan.input_text.slice(0,200)}`, 'pending']);
    run(`UPDATE platform_stats SET value=value+1 WHERE key='community_reports'`);
    res.status(201).json({ message: 'Reported to community! 🛡️', report_id: id });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to report scan.' }); }
});

router.get('/reports', (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit)||20, 100);
    const reports = query('SELECT id,identifier,scam_type,description,upvotes,status,created_at FROM community_reports ORDER BY created_at DESC LIMIT ?', [limit]);
    res.json({ reports });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to get reports.' }); }
});

router.get('/top-reported', (req, res) => {
  try {
    const top = query(`SELECT identifier, scam_type, upvotes, CASE WHEN upvotes>=300 THEN 'CRITICAL' ELSE 'HIGH' END as risk FROM community_reports WHERE status IN ('verified','pending') ORDER BY upvotes DESC LIMIT 10`);
    res.json({ top_reported: top });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to get top reported.' }); }
});

router.post('/reports/:id/vote', requireAuth, (req, res) => {
  try {
    const { id } = req.params;
    if (!queryOne('SELECT id FROM community_reports WHERE id=?', [id])) return res.status(404).json({ error: 'Report not found.' });
    if (queryOne('SELECT 1 as x FROM report_votes WHERE report_id=? AND user_id=?', [id, req.user.id])) return res.status(409).json({ error: 'You have already voted on this report.' });
    run('INSERT INTO report_votes (report_id,user_id) VALUES (?,?)', [id, req.user.id]);
    run('UPDATE community_reports SET upvotes=upvotes+1 WHERE id=?', [id]);
    const updated = queryOne('SELECT upvotes FROM community_reports WHERE id=?', [id]);
    res.json({ message: 'Vote recorded.', upvotes: updated.upvotes });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to record vote.' }); }
});

router.get('/scam-types', (req, res) => { res.json({ scam_types: SCAM_TYPES }); });

module.exports = router;
