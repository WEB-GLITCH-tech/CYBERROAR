// routes/history.js
const express = require('express');
const { query, queryOne, run } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const router = express.Router();

function relDate(iso) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return 'Just now';
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m/60); if (h < 24) return `${h} hr ago`;
  const d = Math.floor(h/24); if (d < 7) return `${d}d ago`;
  return new Date(iso).toLocaleDateString('en-IN', {day:'numeric',month:'short'});
}

router.get('/', requireAuth, (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit) || 50, 200);
    const offset = parseInt(req.query.offset) || 0;
    const type = req.query.type;
    let sql = `SELECT id, type, input_text, score, verdict, category, confidence, ioc, created_at FROM scans WHERE user_id = ?`;
    const params = [req.user.id];
    if (type && ['sms','call','url','email','voice','social'].includes(type)) { sql += ' AND type = ?'; params.push(type); }
    sql += ` ORDER BY created_at DESC LIMIT ? OFFSET ?`;
    params.push(limit, offset);
    const scans = query(sql, params);
    const total = queryOne('SELECT COUNT(*) as c FROM scans WHERE user_id = ?', [req.user.id]);
    const formatted = scans.map(s => ({ ...s, date: relDate(s.created_at), input: (s.input_text||'').slice(0,80) + ((s.input_text||'').length > 80 ? '...' : '') }));
    res.json({ scans: formatted, total: total.c, limit, offset });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to retrieve history.' }); }
});

router.get('/:id', requireAuth, (req, res) => {
  try {
    const scan = queryOne('SELECT * FROM scans WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
    if (!scan) return res.status(404).json({ error: 'Scan not found.' });
    let signals = []; try { signals = JSON.parse(scan.signals || '[]'); } catch(_) {}
    res.json({ ...scan, signals, date: relDate(scan.created_at) });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to retrieve scan.' }); }
});

router.delete('/:id', requireAuth, (req, res) => {
  try {
    const exists = queryOne('SELECT id FROM scans WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
    if (!exists) return res.status(404).json({ error: 'Scan not found.' });
    run('DELETE FROM scans WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
    res.json({ message: 'Scan deleted successfully.' });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to delete scan.' }); }
});

router.delete('/', requireAuth, (req, res) => {
  try {
    const before = queryOne('SELECT COUNT(*) as c FROM scans WHERE user_id = ?', [req.user.id]);
    run('DELETE FROM scans WHERE user_id = ?', [req.user.id]);
    res.json({ message: `${before.c} scan(s) deleted.` });
  } catch(err) { console.error(err); res.status(500).json({ error: 'Failed to clear history.' }); }
});

module.exports = router;
