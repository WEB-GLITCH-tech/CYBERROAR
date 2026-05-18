// routes/analyze.js
// CyberRoar — AI Threat Analysis Engine
// Powered by Google Gemini (free tier)
// All auth, admin, branding © Shatakshi Sharma — unchanged

const express  = require('express');
const { GoogleGenerativeAI } = require('@google/generative-ai');
const { v4: uuidv4 }        = require('uuid');
const rateLimit              = require('express-rate-limit');
const { run, queryOne }      = require('../db/database');
const { optionalAuth }       = require('../middleware/auth');

const router = express.Router();

// ─── Rate limiting (per user if logged in, else per IP) ───────────────────────
const analyzeRateLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: parseInt(process.env.ANALYZE_RATE_LIMIT_MAX) || 20,
  message: { error: 'Too many analysis requests. Please wait before scanning again.' },
  keyGenerator: (req) => req.user?.id || req.ip,
});

// ─── Scan type labels ─────────────────────────────────────────────────────────
const TYPE_LABELS = {
  sms:    'SMS / WhatsApp Message',
  call:   'Phone Call Transcript',
  url:    'Suspicious URL',
  email:  'Email Content',
  voice:  'Voice Note Transcript',
  social: 'Social Media Post',
};

// ─── The prompt — identical logic, just moved to Gemini ───────────────────────
function buildPrompt(typeLabel, inputContent) {
  return `You are CyberRoar's neural threat intelligence engine specializing in Indian cybercrime patterns. Analyze this ${typeLabel} for scams, phishing, fraud, or cyberthreats.

INPUT: ${inputContent}

Respond ONLY with valid JSON — no markdown, no code fences, no extra text, just the raw JSON object:
{"score":<0-100 threat score where 0=completely safe 100=definite scam>,"verdict":"<SCAM|PHISHING|SUSPICIOUS|SAFE>","category":"<brief category e.g. KYC Phishing or Lottery Scam or Legitimate>","confidence":<60-99>,"signals":[{"type":"<red|yellow|green>","text":"<specific finding about this exact content>"},{"type":"<red|yellow|green>","text":"<another finding>"},{"type":"<red|yellow|green>","text":"<another finding>"}],"recommendation":"<1-2 sentence clear action advice for the user>","ioc":"<extracted indicator of compromise — phone number, domain, sender ID, or N/A>"}`;
}

// ─── MAIN ANALYZE ROUTE ───────────────────────────────────────────────────────
router.post('/', optionalAuth, analyzeRateLimit, async (req, res) => {
  try {
    const { type, content, url } = req.body;

    // Validate input
    if (!content || content.trim().length < 5) {
      return res.status(400).json({ error: 'Please provide content to analyze (minimum 5 characters).' });
    }
    if (!TYPE_LABELS[type]) {
      return res.status(400).json({ error: 'Invalid analysis type. Must be: sms, call, url, email, voice, or social.' });
    }

    const inputContent = type === 'url' ? (url || content).trim() : content.trim();

    // ── Call Gemini API ────────────────────────────────────────────────────────
    const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

    // gemini-2.0-flash is free tier — falls back to 1.5-flash if unavailable
    const model = genAI.getGenerativeModel({
      model: 'gemini-2.5-flash',
      generationConfig: {
        temperature: 0.2,       // Low temp = consistent, factual responses
        maxOutputTokens: 1024,
      },
    });

    const geminiResult = await model.generateContent(buildPrompt(TYPE_LABELS[type], inputContent));
    const rawText = geminiResult.response.text();

    // ── Parse JSON response ────────────────────────────────────────────────────
    let result;
    try {
      // Strip markdown fences if Gemini wraps it anyway
      const cleaned = rawText.replace(/```json|```/g, '').trim();
      result = JSON.parse(cleaned);
    } catch (_) {
      // Safe fallback if parsing fails
      result = {
        score: 50,
        verdict: 'SUSPICIOUS',
        category: 'Unable to parse',
        confidence: 65,
        signals: [{ type: 'yellow', text: 'Analysis completed but response could not be fully parsed. Exercise caution.' }],
        recommendation: 'Treat this content with caution until you can verify it independently.',
        ioc: 'N/A',
      };
    }

    // Clamp score to valid range
    result.score = Math.max(0, Math.min(100, parseInt(result.score) || 50));

    // ── Save scan to database ──────────────────────────────────────────────────
    const scanId = uuidv4();
    run(
      `INSERT INTO scans (id,user_id,type,input_text,input_url,score,verdict,category,confidence,signals,recommendation,ioc)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
      [
        scanId,
        req.user?.id || null,
        type,
        inputContent.slice(0, 2000),
        url || null,
        result.score,
        result.verdict,
        result.category   || null,
        result.confidence || null,
        JSON.stringify(result.signals || []),
        result.recommendation || null,
        result.ioc || null,
      ]
    );

    // ── Auto community report if SCAM / PHISHING with a real IOC ──────────────
    if (
      (result.verdict === 'SCAM' || result.verdict === 'PHISHING') &&
      result.ioc && result.ioc !== 'N/A'
    ) {
      const existing = queryOne('SELECT id FROM community_reports WHERE identifier = ?', [result.ioc]);
      if (!existing) {
        run(
          `INSERT INTO community_reports (id,user_id,identifier,scam_type,description,status) VALUES (?,?,?,?,?,'pending')`,
          [
            uuidv4(),
            req.user?.id || null,
            result.ioc,
            result.category || 'Unknown Scam',
            `Auto-detected via AI analysis. Input: ${inputContent.slice(0, 200)}`,
          ]
        );
      } else {
        // Already reported — just add a vote
        run(`UPDATE community_reports SET upvotes = upvotes + 1 WHERE identifier = ?`, [result.ioc]);
      }
    }

    // ── Update platform stats ─────────────────────────────────────────────────
    if (result.verdict === 'SCAM' || result.verdict === 'PHISHING') {
      run(`UPDATE platform_stats SET value=value+1 WHERE key='threats_detected'`);
      run(`UPDATE platform_stats SET value=value+1 WHERE key='suspicious_today'`);
    } else if (result.verdict === 'SUSPICIOUS') {
      run(`UPDATE platform_stats SET value=value+1 WHERE key='suspicious_today'`);
    }
    run(`UPDATE platform_stats SET value=value+1 WHERE key='total_scans'`);

    // ── Return result ─────────────────────────────────────────────────────────
    res.json({
      scan_id:       scanId,
      type,
      input_preview: inputContent.slice(0, 80) + (inputContent.length > 80 ? '...' : ''),
      ...result,
      analyzed_at:   new Date().toISOString(),
      engine:        'Gemini 2.0 Flash',  // visible in response for transparency
    });

  } catch (err) {
    console.error('Analyze error:', err);

    // Gemini-specific error handling
    if (err.message?.includes('API_KEY_INVALID') || err.message?.includes('API key not valid')) {
      return res.status(500).json({ error: 'Gemini API key is invalid. Check your GEMINI_API_KEY in .env' });
    }
    if (err.message?.includes('RESOURCE_EXHAUSTED') || err.status === 429) {
      return res.status(429).json({ error: 'Gemini free tier rate limit reached. Please wait a minute and try again.' });
    }
    if (err.message?.includes('SAFETY')) {
      return res.status(422).json({ error: 'Content was blocked by Gemini safety filters. Try rephrasing your input.' });
    }

    res.status(500).json({ error: 'Analysis failed. Please try again.' });
  }
});

module.exports = router;
