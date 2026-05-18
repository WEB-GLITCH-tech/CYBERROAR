# 🦁 CyberRoar v2 — Complete Setup Guide

## What's included

| File | What it does |
|---|---|
| `server.js` | Main backend — run this to start |
| `package.json` | All dependencies |
| `.env.example` | Config template → copy to `.env` |
| `cyberroar_full_platform.html` | Your main app (open in browser) |
| `admin.html` | Your admin panel (open in browser) |
| `db/database.js` | Database engine (auto-setup) |
| `middleware/auth.js` | Login security + brute-force protection |
| `routes/auth.js` | Register, login, account lockout |
| `routes/analyze.js` | AI threat scanning |
| `routes/history.js` | Scan history |
| `routes/community.js` | Community reports + Report-This button |
| `routes/intel.js` | Threat intel feed + stats |
| `routes/admin.js` | Full admin panel API |

---

## First-time setup (do this once)

### Step 1 — Install Node.js
Download from **https://nodejs.org** (click the green LTS button). Install it.

### Step 2 — Get your Anthropic API key
Go to **https://console.anthropic.com** → API Keys → Create Key. Copy it.

### Step 3 — Create your config file
Copy `.env.example` → rename the copy to `.env`

Open `.env` in Notepad and fill in:

```
ANTHROPIC_API_KEY=sk-ant-your-actual-key-here

JWT_SECRET=make-up-any-long-random-string-here-at-least-50-chars

ADMIN_EMAIL=your@email.com
ADMIN_PASSWORD=YourStrongPassword123!
```

Save the file.

### Step 4 — Install packages
Open terminal in this folder and run:
```
npm install
```

### Step 5 — Start the backend
```
node server.js
```

You'll see: **🦁 CYBERROAR v2 — ONLINE**

---

## Every day usage

1. Open terminal → go to this folder → `node server.js`
2. Open `cyberroar_full_platform.html` in browser → main app
3. Open `admin.html` in browser → your admin panel

---

## Admin Panel guide

Open `admin.html` in your browser. Log in with the email and password you set in `.env`.

**Dashboard** — see all stats: threats detected, pending reports, users, forwarded to government

**Reports tab** — every community report. You can:
- Click **Verify** → confirms the report, it shows prominently
- Click **Reject** → removes from public listing
- Click **View** → see full detail + forward to government agencies

**Forward to Government** — inside any report's detail view, you'll see 4 buttons:
- 🏛️ **Cybercrime.gov.in** — for any scam
- 📡 **TRAI** — specifically for phone number scams
- 🛡️ **CERT-In** — for phishing websites
- 🏦 **RBI SACHET** — for banking and UPI fraud

Clicking any button prepares the full report data and gives you the exact URL to submit it.

**Scans tab** — every AI analysis ever run. Filter by verdict.

**Users tab** — all registered users. If someone's account is locked (too many failed logins), you can unlock it here.

---

## Security features (all built-in)

| Feature | What it does |
|---|---|
| bcrypt password hashing | Passwords are never stored in plain text |
| JWT authentication | Secure login tokens, expire in 7 days |
| Brute force protection | Blocks IPs with too many failed logins |
| Account lockout | Locks accounts after 5 wrong passwords (30 min) |
| Rate limiting | Max 100 requests per 15 min per IP |
| AI rate limiting | Max 20 scans per hour per user |
| Helmet.js | Protects against XSS, clickjacking, etc. |
| Input validation | All data checked before saving |
| Admin role separation | Admin JWT is separate from user JWT |

---

## How reports flow

```
User scans suspicious message
         ↓
AI gives SCAM verdict
         ↓
"🚨 REPORT THIS" button appears
         ↓
User clicks → saved to community_reports table
         ↓
You see it in Admin Panel → Reports tab
         ↓
You click Verify → it shows in Top Reported
         ↓
You click Forward → prepare report for govt agency
         ↓
You submit manually at cybercrime.gov.in / TRAI / CERT-In / RBI
```

---

## Troubleshooting

**"Cannot reach backend"** → Make sure `node server.js` is running

**"MISSING REQUIRED CONFIG"** → Open `.env` and fill in all 4 required values

**Admin login fails** → Check `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env` match exactly what you type

**Port already in use** → Change `PORT=3001` to `PORT=3002` in `.env`, and change `API_BASE` in both HTML files

