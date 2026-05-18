// middleware/auth.js — JWT auth + brute force protection
const jwt = require('jsonwebtoken');
const { query, queryOne, run } = require('../db/database');
const { v4: uuidv4 } = require('uuid');

const MAX_ATTEMPTS = 5;       // max failed logins per IP per window
const WINDOW_MINUTES = 15;    // rolling window
const LOCKOUT_MINUTES = 30;   // account lockout duration

function requireAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) return res.status(401).json({ error: 'Authentication required. Please sign in.' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (_) {
    return res.status(401).json({ error: 'Invalid or expired token. Please sign in again.' });
  }
}

function optionalAuth(req, res, next) {
  const token = extractToken(req);
  if (token) {
    try { req.user = jwt.verify(token, process.env.JWT_SECRET); } catch (_) { req.user = null; }
  } else { req.user = null; }
  next();
}

// Admin-only middleware — checks separate admin JWT
function requireAdmin(req, res, next) {
  const token = extractToken(req);
  if (!token) return res.status(401).json({ error: 'Admin authentication required.' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Admin access only.' });
    req.admin = decoded;
    next();
  } catch (_) {
    return res.status(401).json({ error: 'Invalid or expired admin token.' });
  }
}

// Check if IP has too many failed login attempts
function checkBruteForce(req, res, next) {
  const ip = req.ip || req.connection.remoteAddress || 'unknown';
  const windowStart = new Date(Date.now() - WINDOW_MINUTES * 60000).toISOString();
  const attempts = queryOne(
    `SELECT COUNT(*) as c FROM login_attempts WHERE ip = ? AND success = 0 AND attempted_at > ?`,
    [ip, windowStart]
  );
  if (attempts && attempts.c >= MAX_ATTEMPTS) {
    return res.status(429).json({
      error: `Too many failed login attempts from your IP. Please wait ${WINDOW_MINUTES} minutes before trying again.`
    });
  }
  next();
}

// Record a login attempt
function recordAttempt(ip, email, success) {
  try {
    run(`INSERT INTO login_attempts (id, ip, email, success) VALUES (?, ?, ?, ?)`,
      [uuidv4(), ip || 'unknown', email || null, success ? 1 : 0]);
    // Clean up old attempts (keep last 24h only)
    run(`DELETE FROM login_attempts WHERE attempted_at < datetime('now', '-1 day')`);
  } catch(e) { /* non-critical */ }
}

// Check if a user account is locked
function isAccountLocked(user) {
  if (!user.locked_until) return false;
  return new Date(user.locked_until) > new Date();
}

// Lock a user account after too many bad passwords
function lockAccount(userId) {
  const lockedUntil = new Date(Date.now() + LOCKOUT_MINUTES * 60000).toISOString();
  run(`UPDATE users SET locked_until = ?, failed_logins = failed_logins + 1 WHERE id = ?`, [lockedUntil, userId]);
}

// Reset failed logins on successful login
function resetFailedLogins(userId) {
  run(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?`, [userId]);
}

function extractToken(req) {
  const h = req.headers.authorization;
  return h && h.startsWith('Bearer ') ? h.slice(7) : null;
}

module.exports = { requireAuth, optionalAuth, requireAdmin, checkBruteForce, recordAttempt, isAccountLocked, lockAccount, resetFailedLogins };
