// server.js — CyberRoar Backend (production-hardened)
require('dotenv').config();

// ─── STARTUP CHECKS ───────────────────────────────────────────────────────────
const missing = [];
if (!process.env.GEMINI_API_KEY || process.env.GEMINI_API_KEY.includes('your_')) missing.push('GEMINI_API_KEY');
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.includes('change_this')) missing.push('JWT_SECRET');
if (!process.env.ADMIN_EMAIL) missing.push('ADMIN_EMAIL');
if (!process.env.ADMIN_PASSWORD) missing.push('ADMIN_PASSWORD');
if (missing.length) {
  console.error('\n❌  MISSING REQUIRED CONFIG in .env file:');
  missing.forEach(k => console.error(`    • ${k}`));
  console.error('    Open your .env file and fill in these values.\n');
  process.exit(1);
}

const express   = require('express');
const cors      = require('cors');
const helmet    = require('helmet');
const morgan    = require('morgan');
const rateLimit = require('express-rate-limit');
const { initDb } = require('./db/database');

const app  = express();
const PORT = process.env.PORT || 3001;

// ─── SECURITY MIDDLEWARE ──────────────────────────────────────────────────────
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: false, // handled by frontend
}));

// Trust proxy (needed for accurate IP rate limiting if behind nginx/cloudflare)
app.set('trust proxy', 1);

// CORS
app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  methods: ['GET','POST','PUT','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization'],
}));

// Global rate limit
app.use(rateLimit({
  windowMs: 15*60*1000,
  max: parseInt(process.env.RATE_LIMIT_MAX)||100,
  message: { error: 'Too many requests. Please slow down.' },
  standardHeaders: true, legacyHeaders: false,
}));

// Body parsing (strict limits to prevent abuse)
app.use(express.json({ limit: '512kb' }));
app.use(express.urlencoded({ extended: true, limit: '512kb' }));

// Logging
if (process.env.NODE_ENV !== 'test') app.use(morgan('dev'));

// Remove server fingerprint
app.disable('x-powered-by');

// ─── SERVE HTML FILES ─────────────────────────────────────────────────────────
// Serves cyberroar_full_platform.html and admin.html through the server
// Open at http://localhost:3001 and http://localhost:3001/admin.html
const path = require('path');
app.use(express.static(path.join(__dirname)));

// Direct routes for the HTML files
app.get('/app', (req, res) => res.sendFile(path.join(__dirname, 'cyberroar_full_platform.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));

// Explicit UTF-8 for HTML files
app.get('/cyberroar_full_platform.html', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.sendFile(path.join(__dirname, 'cyberroar_full_platform.html'));
});
app.get('/admin.html', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// ─── ROUTES ───────────────────────────────────────────────────────────────────
app.use('/api/auth',      require('./routes/auth'));
app.use('/api/analyze',   require('./routes/analyze'));
app.use('/api/history',   require('./routes/history'));
app.use('/api/community', require('./routes/community'));
app.use('/api/intel',     require('./routes/intel'));
app.use('/api/admin',     require('./routes/admin'));

// ─── HEALTH CHECK ─────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => res.json({
  status: 'ok', service: 'CyberRoar API', version: '2.0.0', timestamp: new Date().toISOString()
}));

app.get('/', (req, res) => res.json({
  service: 'CyberRoar Threat Intelligence Platform — API v2',
  endpoints: {
    health: 'GET /api/health',
    register: 'POST /api/auth/register',
    login: 'POST /api/auth/login',
    me: 'GET /api/auth/me',
    analyze: 'POST /api/analyze',
    reportScan: 'POST /api/community/report-scan/:scanId',
    history: 'GET /api/history',
    intel: 'GET /api/intel',
    stats: 'GET /api/intel/stats',
    reports: 'GET /api/community/reports',
    adminLogin: 'POST /api/admin/login',
    adminDashboard: 'GET /api/admin/dashboard',
    adminReports: 'GET /api/admin/reports',
    adminScans: 'GET /api/admin/scans',
    adminUsers: 'GET /api/admin/users',
    adminForward: 'POST /api/admin/forward/:reportId',
  }
}));

// ─── ERROR HANDLERS ───────────────────────────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: `Not found: ${req.method} ${req.path}` }));
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

// ─── START ────────────────────────────────────────────────────────────────────
initDb().then(() => {
  app.listen(PORT, () => {
    console.log('\n╔══════════════════════════════════════════╗');
    console.log('║   🦁  CYBERROAR v2  — ONLINE             ║');
    console.log('╚══════════════════════════════════════════╝');
    console.log(`\n  API:        http://localhost:${PORT}`);
    console.log(`  Admin:      http://localhost:${PORT}/admin.html`);
    console.log(`  Health:     http://localhost:${PORT}/api/health`);
    console.log(`  Mode:       ${process.env.NODE_ENV||'development'}`);
    console.log('\n  ✅  All systems ready\n');
  });
}).catch(err => { console.error('Failed to start:', err); process.exit(1); });

module.exports = app;
