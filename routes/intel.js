// routes/intel.js
const express = require('express');
const { query, queryOne } = require('../db/database');
const router = express.Router();

function relDate(iso) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return 'Just now'; if (m < 60) return `${m}m ago`;
  const h = Math.floor(m/60); if (h < 24) return `${h}h ago`;
  return `${Math.floor(h/24)}d ago`;
}

router.get('/', (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit) || 20, 50);
    const sev = req.query.severity;
    let sql = 'SELECT * FROM intel_feed';
    const params = [];
    if (sev && ['critical','high','med'].includes(sev)) { sql += ' WHERE severity = ?'; params.push(sev); }
    sql += ' ORDER BY created_at DESC LIMIT ?'; params.push(limit);
    const items = query(sql, params).map(i => ({ ...i, time: relDate(i.created_at) }));
    res.json({ intel: items });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to get intel feed.' }); }
});

router.get('/stats', (req, res) => {
  try {
    const rows = query('SELECT key, value FROM platform_stats');
    const stats = {};
    rows.forEach(r => { stats[r.key] = r.value; });
    const today = queryOne(`SELECT COUNT(*) as c FROM scans WHERE verdict IN ('SCAM','PHISHING','SUSPICIOUS') AND date(created_at) = date('now')`);
    res.json({
      threats_detected: stats.threats_detected || 0,
      suspicious_today: Math.max(stats.suspicious_today || 0, today.c || 0),
      community_reports: stats.community_reports || 0,
      total_scans: stats.total_scans || 0,
      accuracy_rate: 98.7
    });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to get stats.' }); }
});

router.get('/dashboard', (req, res) => {
  try {
    const last7days = query(`
      SELECT date(created_at) as day,
        SUM(CASE WHEN verdict IN ('SCAM','PHISHING') THEN 1 ELSE 0 END) as scams,
        SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious,
        SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END) as safe
      FROM scans WHERE created_at >= datetime('now', '-7 days')
      GROUP BY date(created_at) ORDER BY day ASC`);
    const recent = query('SELECT type, verdict, input_text, score, created_at FROM scans ORDER BY created_at DESC LIMIT 7');
    const breakdown = query(`SELECT type, COUNT(*) as count FROM scans WHERE verdict IN ('SCAM','PHISHING','SUSPICIOUS') GROUP BY type ORDER BY count DESC`);
    res.json({ last7days, recent_activity: recent, threat_breakdown: breakdown });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to get dashboard data.' }); }
});

module.exports = router;
