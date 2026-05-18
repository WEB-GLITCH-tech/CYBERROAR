// routes/auth.js — secure auth with brute force protection + account lockout
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { run, query, queryOne } = require('../db/database');
const { requireAuth, checkBruteForce, recordAttempt, isAccountLocked, lockAccount, resetFailedLogins } = require('../middleware/auth');
const router = express.Router();

router.post('/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || !name) return res.status(400).json({ error: 'Email, password, and name are required.' });
    if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
    // Password strength check
    if (!/(?=.*[a-z])(?=.*[A-Z])|(?=.*[0-9])/.test(password)) {
      return res.status(400).json({ error: 'Password must contain a mix of letters and numbers.' });
    }
    if (queryOne('SELECT id FROM users WHERE email = ?', [email.toLowerCase()])) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    const hashedPassword = await bcrypt.hash(password, 12);
    const userId = uuidv4();
    run('INSERT INTO users (id, email, name, password) VALUES (?, ?, ?, ?)',
      [userId, email.toLowerCase(), name.trim(), hashedPassword]);
    run(`UPDATE platform_stats SET value = value + 1 WHERE key = 'community_reports'`);
    const token = generateToken(userId, email.toLowerCase(), name.trim(), 'user');
    res.status(201).json({ message: 'Account created successfully!', token, user: { id: userId, email: email.toLowerCase(), name: name.trim(), plan: 'free' } });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

router.post('/login', checkBruteForce, async (req, res) => {
  const ip = req.ip || 'unknown';
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });
    const user = queryOne('SELECT * FROM users WHERE email = ?', [email.toLowerCase()]);
    if (!user) {
      recordAttempt(ip, email, false);
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    // Check account lockout
    if (isAccountLocked(user)) {
      const until = new Date(user.locked_until);
      return res.status(423).json({ error: `Account temporarily locked due to too many failed attempts. Try again after ${until.toLocaleTimeString()}.` });
    }
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) {
      recordAttempt(ip, email, false);
      // Lock account after 5 bad passwords
      if ((user.failed_logins || 0) >= 4) {
        lockAccount(user.id);
        return res.status(423).json({ error: 'Too many failed attempts. Account locked for 30 minutes.' });
      }
      run(`UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?`, [user.id]);
      const remaining = 4 - (user.failed_logins || 0);
      return res.status(401).json({ error: `Invalid email or password. ${remaining} attempt(s) remaining before lockout.` });
    }
    recordAttempt(ip, email, true);
    resetFailedLogins(user.id);
    run(`UPDATE users SET last_login = datetime('now') WHERE id = ?`, [user.id]);
    const token = generateToken(user.id, user.email, user.name, 'user');
    res.json({ message: `Welcome back, ${user.name}!`, token, user: { id: user.id, email: user.email, name: user.name, plan: user.plan } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

router.get('/me', requireAuth, (req, res) => {
  try {
    const user = queryOne('SELECT id, email, name, plan, created_at, last_login FROM users WHERE id = ?', [req.user.id]);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    const scanCount = queryOne('SELECT COUNT(*) as c FROM scans WHERE user_id = ?', [req.user.id]);
    res.json({ ...user, scan_count: scanCount.c });
  } catch (err) {
    console.error('Get user error:', err);
    res.status(500).json({ error: 'Failed to get user profile.' });
  }
});

function generateToken(id, email, name, role) {
  return jwt.sign({ id, email, name, role }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '7d' });
}

module.exports = router;
