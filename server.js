import { createClient } from '@libsql/client';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { google } from 'googleapis';
import { createHmac, randomBytes } from 'crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ── Passcode auth ─────────────────────────────────────────────────────────────

console.log('[Startup] NOVABOOKS_API_KEY present:', !!process.env.NOVABOOKS_API_KEY, 'length:', (process.env.NOVABOOKS_API_KEY || '').length);

const PASSCODE   = process.env.PLATFORM_PASSCODE || '0000';
const COOKIE_SECRET = process.env.COOKIE_SECRET || 'novacor-platform-secret';
const COOKIE_NAME   = 'platform_auth';
const COOKIE_TTL    = 60 * 60 * 24; // 24 hours in seconds

// Per-install random salt, generated once and stored in the kv table
// (key 'platform_session_salt') at startup — see init below. Mixed into the
// session token so it cannot be computed from the passcode + source code
// alone, even with the env-var fallbacks. Populated before listen.
let SESSION_SALT = '';

function makeToken() {
  return createHmac('sha256', COOKIE_SECRET).update(PASSCODE + ':' + SESSION_SALT).digest('hex');
}

function getCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k.trim() === name) return v.join('=');
  }
  return null;
}

function isAuthenticated(req) {
  return getCookie(req, COOKIE_NAME) === makeToken();
}

function requireAuth(req, res, next) {
  // External API routes use their own key-based auth — skip cookie check
  if (req.path.startsWith('/api/ext/')) return next();
  if (isAuthenticated(req)) return next();
  // API routes → 401 JSON; page requests → redirect to /auth
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  res.redirect('/auth');
}

const PASSCODE_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Novacor Platform — Login</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #060d1a;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      color: #c8d6e5;
    }
    .gate {
      width: 100%;
      max-width: 360px;
      padding: 48px 36px 40px;
      background: #0a1628;
      border: 1px solid rgba(212,175,55,0.18);
      border-radius: 12px;
      text-align: center;
      box-shadow: 0 8px 40px rgba(0,0,0,0.6);
    }
    .logo {
      font-size: 1.6rem;
      font-weight: 700;
      letter-spacing: .04em;
      color: #d4af37;
      margin-bottom: 6px;
    }
    .logo span { color: #c8d6e5; font-weight: 300; }
    .subtitle {
      font-size: 0.8rem;
      color: #4a6080;
      letter-spacing: .08em;
      text-transform: uppercase;
      margin-bottom: 36px;
    }
    input[type=password], input[type=text] {
      width: 100%;
      padding: 12px 16px;
      background: #060d1a;
      border: 1px solid rgba(212,175,55,0.25);
      border-radius: 6px;
      color: #c8d6e5;
      font-size: 1.1rem;
      letter-spacing: .2em;
      text-align: center;
      outline: none;
      margin-bottom: 14px;
      transition: border-color .2s;
    }
    input:focus { border-color: #d4af37; }
    button {
      width: 100%;
      padding: 12px;
      background: #d4af37;
      border: none;
      border-radius: 6px;
      color: #060d1a;
      font-size: 0.95rem;
      font-weight: 700;
      letter-spacing: .04em;
      cursor: pointer;
      transition: opacity .2s;
    }
    button:hover { opacity: .88; }
    .error {
      margin-top: 14px;
      font-size: 0.82rem;
      color: #e74c3c;
      min-height: 1.2em;
    }
  </style>
</head>
<body>
  <div class="gate">
    <div class="logo">NOVA<span>COR</span></div>
    <div class="subtitle">Platform Access</div>
    <form method="POST" action="/auth/passcode">
      <input type="password" name="passcode" placeholder="Enter PIN" autofocus autocomplete="off" maxlength="32">
      <button type="submit">Enter</button>
    </form>
    <div class="error">{{ERROR}}</div>
  </div>
</body>
</html>`;

// ── Auth routes (public — no requireAuth) ─────────────────────────────────────

const app = express();
// Render terminates TLS in front of us; trust its proxy headers so req.ip /
// req.protocol reflect the real client (needed for cookie Secure + PIN rate limit).
app.set('trust proxy', 1);
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: false, limit: '50mb' }));

app.get('/auth', (req, res) => {
  if (isAuthenticated(req)) return res.redirect('/');
  res.send(PASSCODE_PAGE.replace('{{ERROR}}', ''));
});

// Simple in-memory PIN brute-force guard: max 10 failed attempts per IP per
// 15 minutes, then 429 until the window passes. A correct PIN clears the count.
const PIN_MAX_FAILURES = 10;
const PIN_WINDOW_MS = 15 * 60 * 1000;
const pinFailures = new Map(); // ip -> { count, firstAt }

function isHttpsRequest(req) {
  const proto = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return req.secure || proto === 'https';
}

app.post('/auth/passcode', (req, res) => {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  let rec = pinFailures.get(ip);
  if (rec && now - rec.firstAt >= PIN_WINDOW_MS) { pinFailures.delete(ip); rec = null; }
  if (rec && rec.count >= PIN_MAX_FAILURES) {
    return res.status(429).send(PASSCODE_PAGE.replace('{{ERROR}}',
      'Too many failed attempts. Wait 15 minutes and try again.'));
  }
  const submitted = (req.body.passcode || '').trim();
  if (submitted === PASSCODE) {
    pinFailures.delete(ip);
    const token = makeToken();
    // Secure only on https so local http dev still works; Render serves https.
    const secure = isHttpsRequest(req) ? '; Secure' : '';
    res.setHeader('Set-Cookie',
      `${COOKIE_NAME}=${token}; HttpOnly; Path=/; Max-Age=${COOKIE_TTL}; SameSite=Strict${secure}`);
    return res.redirect('/');
  }
  if (rec) rec.count++; else pinFailures.set(ip, { count: 1, firstAt: now });
  // Opportunistic cleanup so the map can't grow unbounded.
  if (pinFailures.size > 1000) {
    for (const [k, v] of pinFailures) if (now - v.firstAt >= PIN_WINDOW_MS) pinFailures.delete(k);
  }
  res.send(PASSCODE_PAGE.replace('{{ERROR}}', 'Incorrect passcode. Try again.'));
});

app.get('/auth/logout', (req, res) => {
  const secure = isHttpsRequest(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict${secure}`);
  res.redirect('/auth');
});

// ── CRM lead import — server-to-server, authenticated via X-Platform-Secret ───
// Placed before requireAuth so it doesn't need a browser cookie.
// Same-origin only (Batch 7): the Conversion-Lab CORS allowance was removed
// when CL was stripped; no cross-origin caller remains.

app.post('/api/generate-letter', requireAuth, async (req, res) => {
  try {
    const { firstName, address, aiScore, motivationTags, isAmy } = req.body;

    const prompt = isAmy
      ? `Write a warm, professional real estate letter from Amy Casanova, a local REALTOR® with Keller Williams Arizona Living Realty in Kingman AZ.

Property: ${address}
Owner First Name: ${firstName}

- Start with "Dear ${firstName},"
- Introduce Amy as a local Realtor who knows the Kingman market
- Mention the property address naturally
- Offer a free no-obligation home valuation
- Keep it 3-4 short paragraphs, professional but warm
- End naturally before the signature block
- Do NOT include any signature, sign-off, or contact information`
      : `Write a warm, personal real estate investor letter.

Property: ${address}
Owner First Name: ${firstName}
AI Motivation Score: ${aiScore}/100
Motivation Signals: ${motivationTags || 'tax delinquent'}

From: Justin Casanova, local real estate investor, Kingman AZ, Novacor LLC.
- Start with "Dear ${firstName},"
- Mention the property address naturally
- 3-4 short paragraphs, conversational tone
- No pressure, just open a conversation about potentially selling
- End naturally before the signature block
- Do NOT include any signature, sign-off, closing, or contact information`;

    const apiKey = (process.env.ANTHROPIC_API_KEY || '').replace(/[\s\n\r]/g, '');
    console.log('[generate-letter] ANTHROPIC_API_KEY present:', !!apiKey, 'length:', apiKey.length);

    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        max_tokens: 1000,
        messages: [{ role: 'user', content: prompt }]
      })
    });
    const data = await response.json();
    console.log('[generate-letter] Anthropic status:', response.status, 'body:', JSON.stringify(data).slice(0, 500));
    const letter = data.content?.[0]?.text || '';
    if(!letter) {
      console.error('[generate-letter] No letter in response. Anthropic error:', data.error || data);
      return res.status(500).json({ error: 'No letter generated', upstream: data.error || data });
    }
    res.json({ letter });
  } catch(e) {
    console.error('[GenerateLetter]', e.message);
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/crm/contacts', async (req, res) => {

  const secret = process.env.PLATFORM_API_SECRET;
  if (!secret) {
    console.error('[CRM] PLATFORM_API_SECRET not set — rejecting request');
    return res.status(500).json({ error: 'Server misconfigured: PLATFORM_API_SECRET not set' });
  }
  if (req.headers['x-platform-secret'] !== secret) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const { name, phone, email, address, type, source, ai_score, motivation_tags, equity, value, notes } = req.body;
  if (!name) return res.status(400).json({ error: 'name is required' });

  // Load existing contacts from KV store (client uses 'nc_' prefix)
  let contacts = [];
  try {
    const r = await db.execute({ sql: 'SELECT value FROM kv WHERE key=?', args: ['nc_crm_contacts'] });
    if (r.rows.length) contacts = JSON.parse(r.rows[0].value);
  } catch {}

  const contact = {
    id: `clab_${Date.now()}`,
    name,
    type:   type   || 'Lead',
    source: source || 'conversion_lab',
    phone:  phone  || '',
    email:  email  || '',
    address: address || '',
    status: 'Active',
    ai_score:        ai_score        ?? null,
    motivation_tags: motivation_tags ?? '[]',
    equity:          equity          ?? null,
    value:           value           ?? null,
    notes:           notes           || '',
    added: new Date().toISOString().slice(0, 10),
  };

  contacts.push(contact);

  await db.execute({
    sql: 'INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
    args: ['nc_crm_contacts', JSON.stringify(contacts)],
  });

  res.json({ ok: true, id: contact.id });
});

// GET /auth/google/revoke — clear stored token and force re-authorization
app.get('/auth/google/revoke', requireAuth, async (req, res) => {
  await db.execute({ sql: 'DELETE FROM kv WHERE key=?', args: ['google_tokens'] });
  res.redirect('/auth/google');
});

// GET /auth/google — redirect to consent screen
app.get('/auth/google', (req, res) => {
  const auth = makeOAuth2Client(req);
  const url = auth.generateAuthUrl({
    access_type: 'offline',
    scope: GOOGLE_SCOPES,
    prompt: 'consent',
  });
  res.redirect(url);
});

// GET /auth/google/callback — exchange code for tokens
app.get('/auth/google/callback', async (req, res) => {
  const { code, error } = req.query;
  if (error || !code) return res.redirect('/?google_error=1');
  try {
    const auth = makeOAuth2Client(req);
    const { tokens } = await auth.getToken(code);
    await saveTokens(tokens);
    res.redirect('/?google_authed=1');
  } catch (e) {
    console.error('[Google OAuth] Callback error:', e.message);
    res.redirect('/?google_error=1');
  }
});

// ── All routes below require auth ─────────────────────────────────────────────
app.use(requireAuth);
// Static serving (Batch 11): ONLY the app shell and the letterhead asset.
// The whole repo directory used to be served, which put /server.js source
// one request away for anyone past the PIN.
app.get(['/', '/index.html'], (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/amy-letterhead.png', (req, res) => res.sendFile(path.join(__dirname, 'amy-letterhead.png')));

const db = createClient({
  url: process.env.TURSO_URL,
  authToken: process.env.TURSO_TOKEN,
});

await db.execute(`CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT
)`);

// Session salt: generate once per install, persist in kv, reuse thereafter.
// Changing it (or first deploying this code) invalidates existing session
// cookies exactly once — users simply re-enter the PIN.
try {
  const sr = await db.execute({ sql: "SELECT value FROM kv WHERE key = 'platform_session_salt'", args: [] });
  if (sr.rows.length && sr.rows[0].value) {
    SESSION_SALT = sr.rows[0].value;
  } else {
    SESSION_SALT = randomBytes(32).toString('hex');
    await db.execute({ sql: "INSERT INTO kv (key, value) VALUES ('platform_session_salt', ?)", args: [SESSION_SALT] });
    console.log('[Auth] Generated new per-install session salt');
  }
} catch (e) {
  console.error('[Auth] Session salt init failed — tokens fall back to passcode-only:', e.message);
}

// ── Shared helpers ────────────────────────────────────────────────────────────

// Normalize a stored date to ISO YYYY-MM-DD. Legacy rows may be M-D-YYYY;
// anything already ISO (or ISO datetime) is truncated to its date part.
// Returns null for empty/unparseable input.
// ── Vendor name normalization + auto-create (Batch 8) ───────────────────────
// One canonical comparison for vendor names, shared by the auto-create below
// and mirrored in index.html for the 1099 report / vendor totals: lowercase,
// punctuation collapsed, leading "The" and trailing entity suffixes stripped.
// "Home Depot", "HOME DEPOT " and "The Home Depot Inc" all -> "home depot".
function nbNormalizeVendorName(name) {
  let v = String(name || '').toLowerCase().trim().replace(/['’]/g, '').replace(/[.,"&]/g, ' ').replace(/\s+/g, ' ').trim();
  v = v.replace(/^the\s+/, '');
  for (let i = 0; i < 2; i++) v = v.replace(/\s+(inc|llc|ltd|corp|co|company|incorporated)$/, '').trim();
  return v;
}

// Create an nb_vendors row for a transaction's vendor string if no existing
// vendor matches on the normalized name. Bank-alert fallback strings
// ("PNC Transaction" etc.) are parser placeholders, not vendors — skipped.
// Never throws: a vendor-bookkeeping failure must not fail the transaction.
async function nbEnsureVendor(rawVendor) {
  const raw = String(rawVendor || '').trim();
  if (!raw) return null;
  if (/^(pnc|amex|wells fargo) transaction$/i.test(raw)) return null;
  const norm = nbNormalizeVendorName(raw);
  if (!norm) return null;
  try {
    const r = await db.execute('SELECT id, name FROM nb_vendors');
    const hit = r.rows.find(v => nbNormalizeVendorName(v.name) === norm);
    if (hit) return hit.id;
    const id = `vnd_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    await db.execute({ sql: 'INSERT INTO nb_vendors (id,name) VALUES (?,?)', args: [id, raw] });
    return id;
  } catch (e) {
    console.warn('[NB] vendor auto-create failed:', e.message);
    return null;
  }
}

function nbNormalizeDate(s) {
  if (!s) return null;
  const str = String(s).trim();
  if (/^\d{1,2}-\d{1,2}-\d{4}$/.test(str)) {
    const [m, d, y] = str.split('-');
    return `${y}-${m.padStart(2, '0')}-${d.padStart(2, '0')}`;
  }
  if (/^\d{4}-\d{2}-\d{2}/.test(str)) return str.slice(0, 10);
  return null;
}

function nbYearOf(s) {
  const d = nbNormalizeDate(s);
  return d ? d.slice(0, 4) : null;
}

// IRS standard mileage rates by trip date.
// ≤2024: $0.67 · 2025: $0.70 · 2026: $0.725 (Jan–Jun) / $0.76 (Jul–Dec).
// 2027+ falls back to the latest known rate until the IRS publishes new ones.
function irsMileageRate(dateStr) {
  const d = nbNormalizeDate(dateStr);
  if (!d) return 0.67;
  const y = parseInt(d.slice(0, 4), 10);
  if (y <= 2024) return 0.67;
  if (y === 2025) return 0.70;
  if (y === 2026) return d.slice(5) <= '06-30' ? 0.725 : 0.76;
  return 0.76;
}

// FNV-1a hash of a stored kv string — used as an optimistic-concurrency
// version stamp for whole-blob store writes (see PUT /api/store/:key).
function storeVersion(str) {
  let h = 0x811c9dc5;
  const s = str || '';
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16);
}

// ── Pipeline → Novabooks bridge ───────────────────────────────────────────────
// When a pipeline deal (kv 'nc_active_deals') transitions into a closed
// status ('Closed' or 'Archived'), mirror it into Novabooks: create or
// update the linked nb_deals record and a 'Flip Sale Proceeds' income
// transaction. Idempotent by construction:
//   - nb_deals rows are linked via nb_deals.pipeline_id (one per deal)
//   - the proceeds transaction uses the deterministic id txn_bridge_<dealId>
//   - a hand-entered 'Flip Sale Proceeds' transaction already linked to the
//     deal is adopted, never duplicated or re-amounted
// Deals that were already closed before this bridge existed are NOT touched
// unless they later transition or are already linked (no silent backfill).
//
// Watch List guard (Batch 14): a pipeline deal carries everInvested, which
// turns true ONLY when the deal enters the Invested status or is created
// in a non-Watching status, and is never unset. A Watch List property that
// is archived because someone else bought it keeps everInvested === false
// forever and is NEVER mirrored here — it was never our deal. A missing
// flag means a legacy deal that predates the flag; those are treated as
// everInvested (the pre-Batch-14 behavior), so the guard is exactly:
// skip when everInvested === false.
const BRIDGE_CLOSED_STATUSES = new Set(['closed', 'archived']);
function nbNormAddr(a) { return String(a || '').trim().toLowerCase().replace(/\s+/g, ' '); }

async function bridgeClosedDeals(oldArr, newArr) {
  const oldById = new Map((Array.isArray(oldArr) ? oldArr : []).map(d => [d.id, d]));
  for (const d of (Array.isArray(newArr) ? newArr : [])) {
    if (!d || !d.id) continue;
    if (!BRIDGE_CLOSED_STATUSES.has(String(d.status || '').toLowerCase())) continue;
    if (d.everInvested === false) continue; // Watch List guard (Batch 14) — see header note

    const old = oldById.get(d.id);
    const transitioned = !old || !BRIDGE_CLOSED_STATUSES.has(String(old.status || '').toLowerCase());

    let nbDeal = null;
    const linked = await db.execute({ sql: 'SELECT * FROM nb_deals WHERE pipeline_id = ?', args: [d.id] });
    if (linked.rows.length) nbDeal = linked.rows[0];
    if (!nbDeal && !transitioned) continue; // closed before the bridge existed — leave the books alone
    if (!nbDeal) {
      // Adopt an existing unlinked Novabooks deal for the same address, if any.
      const all = await db.execute('SELECT * FROM nb_deals');
      nbDeal = all.rows.find(r => nbNormAddr(r.address) === nbNormAddr(d.address) && (!r.pipeline_id || r.pipeline_id === d.id)) || null;
      if (nbDeal && !nbDeal.pipeline_id) {
        await db.execute({ sql: 'UPDATE nb_deals SET pipeline_id = ? WHERE id = ?', args: [d.id, nbDeal.id] });
      }
    }

    const salePrice = parseFloat(d.soldPrice ?? d.sale) || 0;
    const purchasePrice = parseFloat(d.price ?? d.purchase) || 0;
    const saleDate = nbNormalizeDate(d.closedDate || d.sold) || new Date().toISOString().slice(0, 10);

    if (!nbDeal) {
      const id = `deal_bridge_${d.id}`;
      await db.execute({
        sql: 'INSERT INTO nb_deals (id,address,status,purchase_date,purchase_price,sale_date,sale_price,notes,pipeline_id) VALUES (?,?,?,?,?,?,?,?,?)',
        args: [id, d.address || '', 'closed', nbNormalizeDate(d.coe) || null, purchasePrice, saleDate, salePrice, 'Auto-created by pipeline → Novabooks bridge', d.id],
      });
      nbDeal = { id };
    } else {
      await db.execute({
        sql: 'UPDATE nb_deals SET status = ?, sale_date = ?, sale_price = ?, purchase_price = ? WHERE id = ?',
        args: ['closed', saleDate, salePrice, purchasePrice, nbDeal.id],
      });
    }

    if (salePrice > 0) {
      const txnId = `txn_bridge_${d.id}`;
      const existing = await db.execute({ sql: 'SELECT id FROM nb_transactions WHERE id = ?', args: [txnId] });
      if (existing.rows.length) {
        await db.execute({
          sql: 'UPDATE nb_transactions SET amount = ?, date = ?, deal_id = ? WHERE id = ?',
          args: [salePrice, saleDate, nbDeal.id, txnId],
        });
      } else {
        const manual = await db.execute({
          sql: "SELECT id FROM nb_transactions WHERE deal_id = ? AND type = 'income' AND category = 'Flip Sale Proceeds'",
          args: [nbDeal.id],
        });
        if (!manual.rows.length) {
          const acct = await db.execute('SELECT id FROM nb_accounts ORDER BY created_at ASC LIMIT 1');
          if (acct.rows.length) {
            await db.execute({
              sql: 'INSERT INTO nb_transactions (id,date,account_id,deal_id,vendor,category,amount,type,description,tax_deductible) VALUES (?,?,?,?,?,?,?,?,?,1)',
              args: [txnId, saleDate, acct.rows[0].id, nbDeal.id, '', 'Flip Sale Proceeds', salePrice, 'income', `Sale of ${d.address || ''} (pipeline bridge)`],
            });
          } else {
            console.warn('[Bridge] No nb_accounts row exists — skipped proceeds transaction for', d.address);
          }
        }
      }
    }
  }
}

app.get('/api/store', async (req, res) => {
  try {
    // Exclude large binary data from bulk load — fetched individually on demand.
    // The session salt is server-only and is never exposed via the store API.
    const result = await db.execute(
      "SELECT key, value FROM kv WHERE key NOT LIKE 'nc_receipt_%' AND key NOT LIKE 'nc_deal_photo_%' AND key NOT LIKE 'backup_%' AND key != 'platform_session_salt'"
    );
    const out = {};
    for (const row of result.rows) out[row.key] = row.value;
    res.json(out);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/store/:key', async (req, res) => {
  if (req.params.key === 'platform_session_salt') return res.status(404).json({ error: 'Not found' });
  const result = await db.execute({
    sql: 'SELECT value FROM kv WHERE key = ?',
    args: [req.params.key]
  });
  if (result.rows.length === 0) return res.status(404).json({ error: 'Not found' });
  res.json({ value: result.rows[0].value, version: storeVersion(result.rows[0].value) });
});

app.put('/api/store/:key', async (req, res) => {
  if (req.params.key === 'platform_session_salt') return res.status(403).json({ error: 'Forbidden' });
  try {
    const key = req.params.key;
    const prev = await db.execute({ sql: 'SELECT value FROM kv WHERE key = ?', args: [key] });
    const prevValue = prev.rows.length ? prev.rows[0].value : null;
    // Optimistic concurrency: if the caller says which version it based its
    // edit on and the stored value has moved since, refuse instead of
    // silently clobbering the newer write. Callers that don't send
    // baseVersion keep the old last-write-wins behavior.
    if (req.body && req.body.baseVersion !== undefined) {
      const currentVersion = prevValue === null ? 'none' : storeVersion(prevValue);
      if (String(req.body.baseVersion) !== currentVersion) {
        return res.status(409).json({ error: 'version_conflict', version: currentVersion });
      }
    }
    const stored = JSON.stringify(req.body.value);
    await db.execute({
      sql: 'INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      args: [key, stored]
    });
    // Pipeline → Novabooks bridge (deal closes). Failures here must never
    // fail the store write itself.
    if (key === 'nc_active_deals') {
      try {
        const oldArr = prevValue ? JSON.parse(prevValue) : [];
        const newArr = Array.isArray(req.body.value) ? req.body.value : JSON.parse(stored);
        await bridgeClosedDeals(oldArr, newArr);
      } catch (e) { console.error('[Bridge] failed:', e.message); }
    }
    res.json({ ok: true, version: storeVersion(stored) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/store/:key', async (req, res) => {
  if (req.params.key === 'platform_session_salt') return res.status(403).json({ error: 'Forbidden' });
  await db.execute({
    sql: 'DELETE FROM kv WHERE key = ?',
    args: [req.params.key]
  });
  res.json({ ok: true });
});

// Shared greeting-name rules — used by both parse-leads and greeting-names.
// Owner names are often stored LAST MIDDLE FIRST with multiple owners + legal
// suffixes; greeting_name is the warm salutation that follows "Dear ___,".
const GREETING_RULES = `Rules for "greeting_name" (a warm salutation for "Dear ___,"):
- Use FIRST/given name(s) ONLY. Drop middle names and middle initials.
- Names may be stored LAST-first (county records, e.g. "TAKASHIMA MIKI") or first-last (freeform notes). Identify the given name(s) either way.
- Strip legal/vesting suffixes and tokens anywhere in the name: JT, JTWROS, CP, CPWRS, TR, TRUST, LIVING TRUST, REV TRUST, REVOCABLE TRUST, FAMILY TRUST, ETAL, ET AL, LLC, LP, LLP, INC, EST, ESTATE, LE.
- Handle multi-word last names correctly — do NOT mistake surname particles for first names: "MC COY", "VAN DER", "DE LA", "ST JOHN", "O BRIEN", "LA ROSA".
- Multiple owners: split on "&" or "AND"; join the resulting first names with " & ".
- Proper-case the result (Title Case).
- Examples: "CUEN ALBERT R & LAUREN C" -> "Albert & Lauren"; "MC COY TERRY & SANDRA CPWRS" -> "Terry & Sandra"; "TAKASHIMA MIKI" -> "Miki".
- If you genuinely cannot determine a first name, return "".`;

// ── CRM: Bulk AI lead intake (Driving-for-Dollars) ────────────────────────────
// Parses freeform D4D notes into structured CRM leads via Claude. Parse ONLY —
// nothing is written here; the frontend previews and writes on confirm.
app.post('/api/crm/parse-leads', async (req, res) => {
  try {
    const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
    if (!text) return res.status(400).json({ error: 'Paste some notes first.' });
    if (text.length > 60000) return res.status(400).json({ error: 'That paste is too large — split it into smaller batches.' });

    const apiKey = (process.env.ANTHROPIC_API_KEY || '').replace(/[\s\n\r]/g, '');
    if (!apiKey) return res.status(500).json({ error: 'AI is not configured (ANTHROPIC_API_KEY missing).' });

    const systemPrompt = `You are a data-extraction assistant for a real estate investor's CRM. The user pastes freeform "driving for dollars" notes. Each property entry has a property line (property address, beds/baths/garage like "3/2/1", sqft, year built, lot size, last sold price + year, then a "•" followed by the OWNER NAME), followed by an owner mailing block (mailing street address, city, state, zip).

Extract an ARRAY of lead objects. Output ONLY valid JSON — a single JSON array. No markdown, no code fences, no preamble, no explanation.

Each object must have exactly these keys:
{
  "name": string,              // owner name — the text AFTER the "•". Preserve exactly as written; only tidy capitalization/spacing.
  "greeting_name": string,     // warm salutation for "Dear ___," per the greeting rules below.
  "address": string,           // the PROPERTY/subject address (e.g. "4280 Adams"). Normalize to a clean readable form; preserve as written, tidy only.
  "mailing_address": string,   // owner's mailing street address from the mailing block
  "mailing_city": string,
  "mailing_state": string,
  "mailing_zip": string,
  "notes": string,             // fold ALL property details into clean readable text: beds/baths/garage, sqft, year built, lot size, and "last sold for $X in YEAR"
  "motivation_tags": string[]  // If mailing state is not "AZ" OR the mailing address differs from the property address, include "absentee_owner". Otherwise an empty array.
}

Rules:
- Do NOT invent data. Use only what is present in the text.
- For any value that is "?", "unknown", "not known", or missing: OMIT that detail from notes. The lead is still valid — do NOT skip a property just because some details are missing.
- If a line is too thin to be a real lead (no owner name AND no mailing info — just a stray comment), skip it entirely.
- Preserve exact owner names and addresses as written; only tidy capitalization and spacing.
- "motivation_tags" must be a JSON array of strings (may be empty []).
- Output the JSON array and nothing else.

${GREETING_RULES}`;

    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        max_tokens: 4000,
        system: systemPrompt,
        messages: [{ role: 'user', content: text }]
      })
    });

    const data = await response.json();
    if (!response.ok) {
      console.error('[parse-leads] Anthropic error:', response.status, JSON.stringify(data).slice(0, 400));
      return res.status(502).json({ error: 'AI service error. Please try again in a moment.' });
    }

    const raw = data.content?.[0]?.text || '';
    // Be defensive: strip accidental code fences and isolate the JSON array.
    let jsonText = raw.replace(/^```(?:json)?/i, '').replace(/```$/,'').trim();
    const start = jsonText.indexOf('[');
    const end = jsonText.lastIndexOf(']');
    if (start !== -1 && end !== -1 && end > start) jsonText = jsonText.slice(start, end + 1);

    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (e) {
      console.error('[parse-leads] JSON parse failed. Raw:', raw.slice(0, 400));
      return res.status(502).json({ error: 'AI returned unreadable output. Try again or reduce the batch size.' });
    }

    // Accept a bare array or an object wrapping one.
    const arr = Array.isArray(parsed) ? parsed
      : (Array.isArray(parsed?.leads) ? parsed.leads : null);
    if (!arr) return res.status(502).json({ error: 'AI did not return a lead list. Try again.' });

    const today = new Date().toISOString().slice(0, 10);
    const str = (v) => (v == null ? '' : String(v).trim());

    const leads = arr
      .filter(o => o && typeof o === 'object')
      .map(o => {
        // motivation_tags → JSON STRING (matches existing CRM records, e.g. "[\"vacant\"]")
        let tags = Array.isArray(o.motivation_tags)
          ? o.motivation_tags.filter(t => typeof t === 'string' && t.trim()).map(t => t.trim())
          : [];
        return {
          id: `d4d_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`,
          name:            str(o.name),
          greeting_name:   str(o.greeting_name) || str(o.name),
          address:         str(o.address),
          mailing_address: str(o.mailing_address),
          mailing_city:    str(o.mailing_city),
          mailing_state:   str(o.mailing_state),
          mailing_zip:     str(o.mailing_zip),
          notes:           str(o.notes),
          motivation_tags: JSON.stringify(tags),
          type:   'lead',
          source: 'd4d',
          status: 'Active',
          added:  today,
          ai_score: null,
        };
      })
      // Drop anything with neither a name nor any mailing info (belt + suspenders).
      .filter(l => l.name || l.mailing_address || l.mailing_city || l.mailing_zip);

    res.json({ leads });
  } catch (e) {
    console.error('[parse-leads]', e.message);
    res.status(500).json({ error: 'Could not parse leads: ' + e.message });
  }
});

// ── CRM: Greeting-name backfill ───────────────────────────────────────────────
// Takes { contacts: [{id, name}] } and returns { results: [{id, greeting_name}] }.
// Parse ONLY — the frontend previews and writes greeting_name back on confirm.
app.post('/api/crm/greeting-names', async (req, res) => {
  try {
    const input = Array.isArray(req.body && req.body.contacts) ? req.body.contacts : null;
    if (!input) return res.status(400).json({ error: 'contacts[] is required.' });
    const contacts = input
      .filter(c => c && c.id != null && typeof c.name === 'string' && c.name.trim())
      .map(c => ({ id: String(c.id), name: c.name.trim() }));
    if (!contacts.length) return res.json({ results: [] });
    if (contacts.length > 300) return res.status(400).json({ error: 'Too many at once — do it in smaller batches.' });

    const apiKey = (process.env.ANTHROPIC_API_KEY || '').replace(/[\s\n\r]/g, '');
    if (!apiKey) return res.status(500).json({ error: 'AI is not configured (ANTHROPIC_API_KEY missing).' });

    const systemPrompt = `You convert raw owner names into warm salutation "greeting_name" values for a real estate CRM.

You will receive a JSON array of {"id","name"}. Return ONLY a JSON array of {"id","greeting_name"} — one object per input, same ids. No markdown, no code fences, no preamble.

${GREETING_RULES}`;

    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-6',
        max_tokens: 4000,
        system: systemPrompt,
        messages: [{ role: 'user', content: JSON.stringify(contacts) }]
      })
    });

    const data = await response.json();
    if (!response.ok) {
      console.error('[greeting-names] Anthropic error:', response.status, JSON.stringify(data).slice(0, 400));
      return res.status(502).json({ error: 'AI service error. Please try again in a moment.' });
    }

    const raw = data.content?.[0]?.text || '';
    let jsonText = raw.replace(/^```(?:json)?/i, '').replace(/```$/,'').trim();
    const start = jsonText.indexOf('[');
    const end = jsonText.lastIndexOf(']');
    if (start !== -1 && end !== -1 && end > start) jsonText = jsonText.slice(start, end + 1);

    let parsed;
    try { parsed = JSON.parse(jsonText); }
    catch (e) {
      console.error('[greeting-names] JSON parse failed. Raw:', raw.slice(0, 400));
      return res.status(502).json({ error: 'AI returned unreadable output. Try a smaller batch.' });
    }
    const arr = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.results) ? parsed.results : null);
    if (!arr) return res.status(502).json({ error: 'AI did not return a result list. Try again.' });

    // Only return greeting_name for ids we actually asked about.
    const wanted = new Map(contacts.map(c => [c.id, c.name]));
    const results = arr
      .filter(o => o && wanted.has(String(o.id)))
      .map(o => {
        const id = String(o.id);
        const g = (o.greeting_name == null ? '' : String(o.greeting_name).trim());
        return { id, greeting_name: g || wanted.get(id) };  // fall back to raw name if blank
      });

    res.json({ results });
  } catch (e) {
    console.error('[greeting-names]', e.message);
    res.status(500).json({ error: 'Could not generate greeting names: ' + e.message });
  }
});

// ── Google OAuth ──────────────────────────────────────────────────────────────

const GOOGLE_SCOPES = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.send',
  'https://www.googleapis.com/auth/gmail.modify',
  'https://www.googleapis.com/auth/calendar',
  'https://www.googleapis.com/auth/drive.file',
];

function makeOAuth2Client(req) {
  const base = process.env.BASE_URL ||
    `${req.protocol}://${req.get('host')}`;
  return new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    `${base}/auth/google/callback`
  );
}

async function getStoredTokens() {
  const r = await db.execute({ sql: 'SELECT value FROM kv WHERE key=?', args: ['google_tokens'] });
  return r.rows.length ? JSON.parse(r.rows[0].value) : null;
}

async function saveTokens(tokens) {
  await db.execute({
    sql: 'INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
    args: ['google_tokens', JSON.stringify(tokens)],
  });
}

async function getAuthedClient(req) {
  const tokens = await getStoredTokens();
  if (!tokens) return null;
  const auth = makeOAuth2Client(req);
  auth.setCredentials(tokens);

  // Persist any refreshed tokens automatically
  auth.on('tokens', async (refreshed) => {
    const merged = { ...tokens, ...refreshed };
    await saveTokens(merged);
    auth.setCredentials(merged);
  });

  // Proactively refresh if access token is expired or about to expire (within 5 min)
  const expiryDate = tokens.expiry_date;
  const isExpired = expiryDate ? Date.now() >= expiryDate - 5 * 60 * 1000 : false;

  if (isExpired && tokens.refresh_token) {
    try {
      console.log('[Google OAuth] Access token expired — refreshing proactively...');
      const { credentials } = await auth.refreshAccessToken();
      const merged = { ...tokens, ...credentials };
      await saveTokens(merged);
      auth.setCredentials(merged);
      console.log('[Google OAuth] Token refreshed successfully. New expiry:', new Date(merged.expiry_date).toISOString());
    } catch (e) {
      console.error('[Google OAuth] Proactive refresh failed:', e.message);
      // Return null so the caller gets a clean not_authenticated error instead of hanging
      return null;
    }
  }

  return auth;
}

// GET /api/google/gmail — last 25 inbox messages (fresh, no cache, excludes trash/spam)
app.get('/api/google/gmail', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });

    const gmail = google.gmail({ version: 'v1', auth });
    const list = await gmail.users.messages.list({
      userId: 'me',
      labelIds: ['INBOX'],
      q: 'in:inbox category:primary -in:trash -in:spam',
      includeSpamTrash: false,
      maxResults: 25,
    });
    const msgs = list.data.messages || [];

    const details = await Promise.all(msgs.map(async (m) => {
      const msg = await gmail.users.messages.get({
        userId: 'me', id: m.id,
        format: 'metadata',
        metadataHeaders: ['From', 'Subject', 'Date'],
      });
      const h = (name) => (msg.data.payload?.headers || []).find(x => x.name === name)?.value || '';
      return { id: m.id, from: h('From'), subject: h('Subject'), date: h('Date'), snippet: msg.data.snippet || '' };
    }));

    res.json(details);
  } catch (e) {
    console.error('[Gmail API]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// GET /api/google/calendar — next 10 events
app.get('/api/google/calendar', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });

    const cal = google.calendar({ version: 'v3', auth });
    const r = await cal.events.list({
      calendarId: 'primary',
      timeMin: new Date().toISOString(),
      maxResults: 10,
      singleEvents: true,
      orderBy: 'startTime',
    });

    const events = (r.data.items || []).map(e => ({
      id: e.id,
      title: e.summary || '(No title)',
      start: e.start?.dateTime || e.start?.date,
      end: e.end?.dateTime || e.end?.date,
      location: e.location || null,
      allDay: !e.start?.dateTime,
    }));

    res.json(events);
  } catch (e) {
    console.error('[Calendar API]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// POST /api/google/gmail/send — compose and send a message
app.post('/api/google/gmail/send', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });

    const { to, subject, body } = req.body;
    if (!to || !subject) return res.status(400).json({ error: 'to and subject required' });

    const raw = [
      `To: ${to}`,
      `Subject: ${subject}`,
      'Content-Type: text/plain; charset=utf-8',
      'MIME-Version: 1.0',
      '',
      body || '',
    ].join('\r\n');

    const encoded = Buffer.from(raw).toString('base64url');
    const gmail = google.gmail({ version: 'v1', auth });
    await gmail.users.messages.send({ userId: 'me', requestBody: { raw: encoded } });
    res.json({ ok: true });
  } catch (e) {
    console.error('[Gmail Send]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// GET /api/google/gmail/:messageId — full message with body
app.get('/api/google/gmail/:messageId', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });
    const gmail = google.gmail({ version: 'v1', auth });
    const msg = await gmail.users.messages.get({ userId: 'me', id: req.params.messageId, format: 'full' });
    const h = (name) => (msg.data.payload?.headers || []).find(x => x.name === name)?.value || '';

    // Recursively extract text/plain body; fall back to text/html with tags stripped
    function extractBody(payload) {
      if (payload.body?.data) {
        return Buffer.from(payload.body.data, 'base64url').toString('utf-8');
      }
      if (payload.parts) {
        for (const part of payload.parts) {
          if (part.mimeType === 'text/plain' && part.body?.data)
            return Buffer.from(part.body.data, 'base64url').toString('utf-8');
        }
        for (const part of payload.parts) {
          if (part.mimeType === 'text/html' && part.body?.data) {
            return Buffer.from(part.body.data, 'base64url').toString('utf-8')
              .replace(/<br\s*\/?>/gi, '\n').replace(/<\/p>/gi, '\n\n')
              .replace(/<[^>]+>/g, '').replace(/&nbsp;/g, ' ')
              .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').trim();
          }
        }
        for (const part of payload.parts) {
          if (part.parts) { const b = extractBody(part); if (b) return b; }
        }
      }
      return '';
    }

    res.json({
      id: msg.data.id,
      from: h('From'),
      to: h('To'),
      subject: h('Subject'),
      date: h('Date'),
      body: extractBody(msg.data.payload),
    });
  } catch (e) {
    console.error('[Gmail Get]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// DELETE /api/google/gmail/:messageId — move to trash
app.delete('/api/google/gmail/:messageId', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });
    const gmail = google.gmail({ version: 'v1', auth });
    await gmail.users.messages.trash({ userId: 'me', id: req.params.messageId });
    res.json({ ok: true });
  } catch (e) {
    console.error('[Gmail Trash]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// GET /api/google/calendar/:eventId — single event detail
app.get('/api/google/calendar/:eventId', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });
    const cal = google.calendar({ version: 'v3', auth });
    const r = await cal.events.get({ calendarId: 'primary', eventId: req.params.eventId });
    const e = r.data;
    res.json({
      id: e.id,
      title: e.summary || '(No title)',
      start: e.start?.dateTime || e.start?.date,
      end: e.end?.dateTime || e.end?.date,
      location: e.location || null,
      description: e.description || null,
      allDay: !e.start?.dateTime,
    });
  } catch (e) {
    console.error('[Calendar Get Event]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// POST /api/google/calendar — create new event
app.post('/api/google/calendar', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });

    const { title, start, end, location, description, attendees, sendUpdates } = req.body;
    if (!title || !start || !end) return res.status(400).json({ error: 'title, start, end required' });

    // Normalize attendees — accept [{email}] objects or plain strings
    const normalizedAttendees = Array.isArray(attendees)
      ? attendees.map(a => typeof a === 'string' ? { email: a } : a).filter(a => a.email)
      : [];

    const cal = google.calendar({ version: 'v3', auth });
    const timeZone = 'America/Phoenix';
    const r = await cal.events.insert({
      calendarId: 'primary',
      sendNotifications: true,
      sendUpdates: sendUpdates || (normalizedAttendees.length ? 'all' : 'none'),
      requestBody: {
        summary: title,
        start: { dateTime: start, timeZone },
        end: { dateTime: end, timeZone },
        ...(location ? { location } : {}),
        ...(description ? { description } : {}),
        ...(normalizedAttendees.length ? { attendees: normalizedAttendees } : {}),
      },
    });
    res.json({ ok: true, id: r.data.id });
  } catch (e) {
    console.error('[Calendar Create]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// ── Tasks API ────────────────────────────────────────────────────────────────

await db.execute(`CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  due_date TEXT NOT NULL,
  due_time TEXT DEFAULT NULL,
  status TEXT DEFAULT 'pending',
  calendar_event_id TEXT DEFAULT NULL,
  created_at TEXT DEFAULT (datetime('now'))
)`);

app.get('/api/tasks', async (req, res) => {
  try {
    const { date, week_start, week_end } = req.query;
    let sql, args;
    if (date) {
      sql = "SELECT * FROM tasks WHERE due_date=? AND status!='deleted' ORDER BY due_time ASC";
      args = [date];
    } else if (week_start && week_end) {
      sql = "SELECT * FROM tasks WHERE due_date>=? AND due_date<=? AND status!='deleted' ORDER BY due_date ASC, due_time ASC";
      args = [week_start, week_end];
    } else {
      sql = "SELECT * FROM tasks WHERE status!='deleted' ORDER BY due_date ASC, due_time ASC";
      args = [];
    }
    const r = await db.execute({ sql, args });
    res.json(r.rows);
  } catch (e) { console.error('[Tasks GET]', e.message); res.status(500).json({ error: e.message }); }
});

app.post('/api/tasks', async (req, res) => {
  try {
    const { title, description, due_date, due_time } = req.body;
    if (!title || !due_date) return res.status(400).json({ error: 'title and due_date required' });
    const id = `task_${Date.now()}_${Math.random().toString(36).slice(2,7)}`;
    await db.execute({ sql: 'INSERT INTO tasks (id,title,description,due_date,due_time) VALUES (?,?,?,?,?)', args: [id, title, description||'', due_date, due_time||null] });
    const r = await db.execute({ sql: 'SELECT * FROM tasks WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { console.error('[Tasks POST]', e.message); res.status(500).json({ error: e.message }); }
});

app.patch('/api/tasks/:id', async (req, res) => {
  try {
    const allowed = ['status','due_date','due_time','title','description','calendar_event_id'];
    const fields = [], args = [];
    for (const k of allowed) { if (req.body[k] !== undefined) { fields.push(`${k}=?`); args.push(req.body[k]); } }
    if (!fields.length) return res.status(400).json({ error: 'Nothing to update' });
    args.push(req.params.id);
    await db.execute({ sql: `UPDATE tasks SET ${fields.join(',')} WHERE id=?`, args });
    const r = await db.execute({ sql: 'SELECT * FROM tasks WHERE id=?', args: [req.params.id] });
    res.json(r.rows[0]);
  } catch (e) { console.error('[Tasks PATCH]', e.message); res.status(500).json({ error: e.message }); }
});

app.delete('/api/tasks/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM tasks WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { console.error('[Tasks DELETE]', e.message); res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Bank Email Parser + Cron ──────────────────────────────────────

// Sync log table
await db.execute(`CREATE TABLE IF NOT EXISTS nb_sync_log (
  id TEXT PRIMARY KEY,
  synced_at TEXT DEFAULT (datetime('now')),
  source TEXT NOT NULL,
  imported INTEGER DEFAULT 0,
  skipped INTEGER DEFAULT 0,
  errors TEXT DEFAULT '',
  summary TEXT DEFAULT ''
)`);

// ── Email parsers ────────────────────────────────────────────────────────────

function parsePncAlert(subject, body, from) {
  // PNC sends from pncalerts@pnc.com
  // Subject patterns: "PNC Alert: Withdrawal", "PNC Alert: Deposit", "PNC Alert: Purchase"
  // Body contains: amount, merchant/description, account ending, date
  if (!from.toLowerCase().includes('pncalerts@pnc.com')) return null;
  const result = { source: 'PNC', raw_subject: subject, raw_body: body };

  // Extract amount — PNC format: "$1,234.56" or "$ 1,234.56"
  const amountMatch = body.match(/\$\s?([\d,]+\.?\d*)/);
  if (!amountMatch) return null;
  result.amount = parseFloat(amountMatch[1].replace(/,/g, ''));

  // Determine type from subject/body
  const lc = (subject + ' ' + body).toLowerCase();
  if (lc.includes('deposit') || lc.includes('credit') || lc.includes('transfer in')) {
    result.type = 'income';
    result.category = 'Other Income';
  } else {
    result.type = 'expense';
    result.category = 'Miscellaneous';
  }

  // Extract merchant/description
  const merchantMatch = body.match(/(?:at|from|to|merchant|description)[:\s]+([^\n\r$]{3,50})/i);
  result.vendor = merchantMatch ? merchantMatch[1].trim() : 'PNC Transaction';

  // Extract date — PNC format: "04/07/2026" or "April 7, 2026"
  const dateMatch = body.match(/(\d{2}\/\d{2}\/\d{4})|(\w+ \d{1,2},? \d{4})/);
  result.date = dateMatch ? new Date(dateMatch[0]).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);

  // Extract account — "account ending in 1234"
  const acctMatch = body.match(/ending\s+(?:in\s+)?(\d{4})/i);
  result.account_last4 = acctMatch ? acctMatch[1] : null;

  return result;
}

function parseAmexAlert(subject, body, from) {
  // Amex sends from AmericanExpress@welcome.americanexpress.com or americanexpress.com domains
  // Subject: "A charge has been made", "Your American Express Card Activity"
  if (!from.toLowerCase().includes('americanexpress.com')) return null;
  if (subject.toLowerCase().includes('verification') || subject.toLowerCase().includes('code') || subject.toLowerCase().includes('statement')) return null;

  const result = { source: 'Amex', raw_subject: subject, raw_body: body };

  // Extract amount — Amex format: "$1,234.56"
  const amountMatch = body.match(/\$\s?([\d,]+\.?\d*)/);
  if (!amountMatch) return null;
  result.amount = parseFloat(amountMatch[1].replace(/,/g, ''));

  // Amex charges are always expenses
  const lc = (subject + ' ' + body).toLowerCase();
  if (lc.includes('payment') || lc.includes('credit') || lc.includes('refund')) {
    result.type = 'income';
    result.category = 'Other Income';
  } else {
    result.type = 'expense';
    result.category = 'Miscellaneous';
  }

  // Extract merchant
  const merchantPatterns = [
    /(?:at|from|merchant|where)[:\s]+([^\n\r$]{3,50})/i,
    /Card Member:\s*[^\n]+\n+([^\n$]{3,50})/i,
  ];
  let vendor = 'Amex Transaction';
  for (const p of merchantPatterns) {
    const m = body.match(p);
    if (m) { vendor = m[1].trim(); break; }
  }
  result.vendor = vendor;

  // Extract date
  const dateMatch = body.match(/(\d{2}\/\d{2}\/\d{4})|(\w+ \d{1,2},? \d{4})/);
  result.date = dateMatch ? new Date(dateMatch[0]).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);

  // Amex last 4 from subject/body
  const acctMatch = body.match(/(?:ending|card)\s+(?:in\s+)?(\d{5}|\d{4})/i);
  result.account_last4 = acctMatch ? acctMatch[1].slice(-4) : null;

  return result;
}

function parseWellsFargoAlert(subject, body, from) {
  // Wells Fargo sends from various @wellsfargo.com addresses
  if (!from.toLowerCase().includes('wellsfargo.com')) return null;
  if (subject.toLowerCase().includes('security') || subject.toLowerCase().includes('code')) return null;

  const result = { source: 'WellsFargo', raw_subject: subject, raw_body: body };

  const amountMatch = body.match(/\$\s?([\d,]+\.?\d*)/);
  if (!amountMatch) return null;
  result.amount = parseFloat(amountMatch[1].replace(/,/g, ''));

  const lc = (subject + ' ' + body).toLowerCase();
  result.type = (lc.includes('deposit') || lc.includes('credit') || lc.includes('transfer in')) ? 'income' : 'expense';
  result.category = result.type === 'income' ? 'Other Income' : 'Miscellaneous';

  const merchantMatch = body.match(/(?:at|from|to|merchant)[:\s]+([^\n\r$]{3,50})/i);
  result.vendor = merchantMatch ? merchantMatch[1].trim() : 'Wells Fargo Transaction';

  const dateMatch = body.match(/(\d{2}\/\d{2}\/\d{4})|(\w+ \d{1,2},? \d{4})/);
  result.date = dateMatch ? new Date(dateMatch[0]).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);

  const acctMatch = body.match(/ending\s+(?:in\s+)?(\d{4})/i);
  result.account_last4 = acctMatch ? acctMatch[1] : null;

  return result;
}

// ── Core sync function ───────────────────────────────────────────────────────

async function runNovabooksSync(req) {
  console.log('[NovaBooks Sync] Starting bank email sync...');

  // ── Auto-backup all critical data before sync ────────────────────────────
  try {
    const backupTimestamp = new Date().toISOString().slice(0, 10);
    const criticalKeys = ['nc_active_deals', 'nc_crm_contacts', 'nc_contractors', 'nc_info_docs'];
    for (const key of criticalKeys) {
      try {
        const r = await db.execute({ sql: 'SELECT value FROM kv WHERE key=?', args: [key] });
        if (r.rows.length && r.rows[0].value) {
          const backupKey = `backup_${key}_${backupTimestamp}`;
          await db.execute({
            sql: 'INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
            args: [backupKey, r.rows[0].value]
          });
          console.log(`[Backup] Saved ${key} → ${backupKey} (${r.rows[0].value.length} chars)`);
        }
      } catch (e) {
        console.error(`[Backup] Failed to backup ${key}:`, e.message);
      }
    }
    // Clean up backups older than 4 weeks (keep only last 4)
    for (const key of criticalKeys) {
      const allBackups = await db.execute({
        sql: "SELECT key FROM kv WHERE key LIKE ? ORDER BY key DESC",
        args: [`backup_${key}_%`]
      });
      const toDelete = allBackups.rows.slice(4); // keep newest 4
      for (const row of toDelete) {
        await db.execute({ sql: 'DELETE FROM kv WHERE key=?', args: [row.key] });
        console.log(`[Backup] Cleaned old backup: ${row.key}`);
      }
    }
    console.log('[Backup] Weekly backup complete');
  } catch (e) {
    console.error('[Backup] Backup process failed:', e.message);
  }
  // ────────────────────────────────────────────────────────────────────────

  const auth = await getAuthedClient(req || { protocol: 'https', get: () => 'novacor-platform.onrender.com' });
  if (!auth) { console.error('[NovaBooks Sync] No Google auth — skipping'); return { imported: 0, skipped: 0, error: 'No Google auth' }; }

  const gmail = google.gmail({ version: 'v1', auth });

  // Search last 8 days of emails from bank senders
  const query = 'from:(pncalerts@pnc.com OR americanexpress.com OR wellsfargo.com) newer_than:8d';
  const list = await gmail.users.messages.list({ userId: 'me', q: query, maxResults: 50 });
  const messages = list.data.messages || [];
  console.log(`[NovaBooks Sync] Found ${messages.length} bank emails to process`);

  // Load accounts for matching
  const accts = await db.execute('SELECT * FROM nb_accounts');
  const accounts = accts.rows;

  let imported = 0, skipped = 0, errors = [];

  for (const msg of messages) {
    try {
      // Check if already processed
      const existing = await db.execute({ sql: "SELECT value FROM kv WHERE key=?", args: [`nb_sync_gmail_${msg.id}`] });
      if (existing.rows.length) { skipped++; continue; }

      const full = await gmail.users.messages.get({ userId: 'me', id: msg.id, format: 'full' });
      const headers = full.data.payload?.headers || [];
      const subject = headers.find(h => h.name === 'Subject')?.value || '';
      const from = headers.find(h => h.name === 'From')?.value || '';

      // Extract body
      function extractBody(payload) {
        if (payload.body?.data) return Buffer.from(payload.body.data, 'base64url').toString('utf-8');
        if (payload.parts) {
          for (const part of payload.parts) {
            if (part.mimeType === 'text/plain' && part.body?.data) return Buffer.from(part.body.data, 'base64url').toString('utf-8');
          }
          for (const part of payload.parts) {
            if (part.body?.data) return Buffer.from(part.body.data, 'base64url').toString('utf-8');
          }
        }
        return '';
      }
      const body = extractBody(full.data.payload);

      // Try each parser
      const parsed = parsePncAlert(subject, body, from) || parseAmexAlert(subject, body, from) || parseWellsFargoAlert(subject, body, from);
      if (!parsed || !parsed.amount || parsed.amount <= 0) { skipped++; continue; }

      // Match to account by last4 or source name
      let account_id = null;
      if (parsed.account_last4) {
        const match = accounts.find(a => a.last4 === parsed.account_last4);
        if (match) account_id = match.id;
      }
      if (!account_id) {
        const sourceMap = { PNC: ['pnc','checking'], Amex: ['amex','amazon','credit'], WellsFargo: ['wells','fargo'] };
        const keywords = sourceMap[parsed.source] || [];
        const match = accounts.find(a => keywords.some(k => a.name.toLowerCase().includes(k) || a.institution.toLowerCase().includes(k)));
        if (match) account_id = match.id;
      }
      if (!account_id && accounts.length > 0) account_id = accounts[0].id;
      if (!account_id) { skipped++; continue; }

      // Insert transaction
      const txn_id = `txn_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      await db.execute({
        sql: 'INSERT INTO nb_transactions (id,date,account_id,vendor,category,amount,type,description,tax_deductible) VALUES (?,?,?,?,?,?,?,?,?)',
        args: [txn_id, parsed.date, account_id, parsed.vendor, parsed.category, parsed.amount, parsed.type, `[${parsed.source} Auto-Import]`, 1]
      });
      await nbEnsureVendor(parsed.vendor);

      // Mark as processed
      await db.execute({ sql: 'INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING', args: [`nb_sync_gmail_${msg.id}`, '1'] });
      imported++;
    } catch (e) {
      console.error('[NovaBooks Sync] Error processing email:', e.message);
      errors.push(e.message);
      skipped++;
    }
  }

  // Log the sync
  const syncId = `sync_${Date.now()}`;
  const summary = `Imported ${imported} transactions, skipped ${skipped}`;
  await db.execute({
    sql: 'INSERT INTO nb_sync_log (id,source,imported,skipped,errors,summary) VALUES (?,?,?,?,?,?)',
    args: [syncId, 'gmail_auto', imported, skipped, errors.join('; '), summary]
  });

  console.log(`[NovaBooks Sync] Complete — ${summary}`);
  return { imported, skipped, errors, summary };
}

// ── Weekly summary email ─────────────────────────────────────────────────────

async function sendNovaBooksSummaryEmail(req) {
  try {
    const auth = await getAuthedClient(req || { protocol: 'https', get: () => 'novacor-platform.onrender.com' });
    if (!auth) return;
    const year = new Date().getFullYear().toString();
    const generatedOn = new Date().toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
    const weekOf = new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

    // YTD summary (JS year filter on normalized dates — strftime drops
    // legacy M-D-YYYY rows)
    const sumR = await db.execute({ sql: "SELECT type, category, amount, date FROM nb_transactions" });
    let totalIncome = 0, totalExpenses = 0;
    const catGroups = {};
    for (const t of sumR.rows) {
      if (nbYearOf(t.date) !== year) continue;
      if (t.type === 'income') { totalIncome += t.amount; }
      else if (isOwnersDraw(t)) { /* draws are not expenses — excluded from totals */ }
      else {
        totalExpenses += t.amount;
        const cat = t.category || 'Uncategorized';
        if (!catGroups[cat]) catGroups[cat] = { total: 0, count: 0 };
        catGroups[cat].total += t.amount;
        catGroups[cat].count++;
      }
    }
    const netProfit = totalIncome - totalExpenses;
    const estTax = netProfit > 0 ? netProfit * 0.9235 * 0.153 + netProfit * 0.22 : 0;

    const milR = await db.execute({ sql: "SELECT date, miles FROM nb_mileage" });
    let milMiles = 0, milDeduction = 0;
    for (const m of milR.rows) {
      if (nbYearOf(m.date) !== year) continue;
      milMiles += m.miles;
      milDeduction += m.miles * irsMileageRate(m.date);
    }
    const taxPaidR = await db.execute({ sql: 'SELECT SUM(amount) as p FROM nb_tax_payments WHERE year=?', args: [year] });

    // Last 10 transactions (any type)
    const recentR = await db.execute({ sql: "SELECT * FROM nb_transactions ORDER BY date DESC, created_at DESC LIMIT 10" });

    const fmt = n => '$' + Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

    // IRS category rows sorted by total desc
    const catRows = Object.entries(catGroups)
      .sort((a, b) => b[1].total - a[1].total)
      .map(([cat, g], i) => `
        <tr style="background:${i % 2 === 0 ? '#ffffff' : '#f9f9f9'};">
          <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;color:#333333;">${cat}</td>
          <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;color:#666666;text-align:center;">${g.count}</td>
          <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;font-weight:600;color:#c0392b;text-align:right;">${fmt(g.total)}</td>
        </tr>`).join('');

    const recentRows = recentR.rows.map((t, i) => `
      <tr style="background:${i % 2 === 0 ? '#ffffff' : '#f9f9f9'};">
        <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;color:#333333;">${t.date}</td>
        <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;color:#333333;">${t.vendor || '—'}</td>
        <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:12px;color:#666666;">${t.category}</td>
        <td style="padding:9px 14px;border-bottom:1px solid #eeeeee;font-size:13px;font-weight:600;text-align:right;color:${t.type === 'income' ? '#27ae60' : '#c0392b'};">${t.type === 'income' ? '+' : '−'}${fmt(t.amount)}</td>
      </tr>`).join('');

    const thStyle = 'padding:10px 14px;font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#ffffff;text-align:left;background:#0a1628;';

    const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="margin:0;padding:20px;font-family:Arial,sans-serif;background:#f5f5f5;color:#333333;">
  <div style="max-width:620px;margin:0 auto;background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.10);">

    <!-- Header -->
    <div style="background:#0a1628;padding:28px 32px;">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
        <div>
          <div style="font-size:11px;letter-spacing:0.18em;text-transform:uppercase;color:#c9a84c;margin-bottom:5px;">Novacor LLC</div>
          <div style="font-size:22px;font-weight:700;color:#ffffff;line-height:1.2;">NovaBooks Weekly Report</div>
          <div style="font-size:12px;color:#6a8099;margin-top:5px;">Week of ${weekOf}</div>
        </div>
        <div style="text-align:right;">
          <div style="font-size:11px;color:#6a8099;">Kingman, AZ</div>
          <div style="font-size:11px;color:#6a8099;">Real Estate Investment</div>
          <div style="font-size:10px;color:#4a5a6a;margin-top:4px;">Generated: ${generatedOn}</div>
        </div>
      </div>
    </div>

    <!-- Accent bar -->
    <div style="height:3px;background:#c9a84c;"></div>

    <!-- YTD Summary Cards -->
    <div style="padding:24px 28px;background:#f5f5f5;border-bottom:1px solid #e0e0e0;">
      <div style="font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#888888;margin-bottom:14px;">Year-to-Date Snapshot — ${year}</div>
      <table style="width:100%;border-collapse:collapse;">
        <tr>
          <td style="padding:4px;">
            <div style="background:#ffffff;border:1px solid #e0e0e0;border-radius:6px;padding:14px 16px;border-top:3px solid #27ae60;">
              <div style="font-size:11px;color:#888888;margin-bottom:5px;text-transform:uppercase;letter-spacing:0.06em;">Total Income</div>
              <div style="font-size:20px;font-weight:700;color:#27ae60;">${fmt(totalIncome)}</div>
            </div>
          </td>
          <td style="padding:4px;">
            <div style="background:#ffffff;border:1px solid #e0e0e0;border-radius:6px;padding:14px 16px;border-top:3px solid #c0392b;">
              <div style="font-size:11px;color:#888888;margin-bottom:5px;text-transform:uppercase;letter-spacing:0.06em;">Total Expenses</div>
              <div style="font-size:20px;font-weight:700;color:#c0392b;">${fmt(totalExpenses)}</div>
            </div>
          </td>
          <td style="padding:4px;">
            <div style="background:#ffffff;border:1px solid #e0e0e0;border-radius:6px;padding:14px 16px;border-top:3px solid ${netProfit >= 0 ? '#27ae60' : '#c0392b'};">
              <div style="font-size:11px;color:#888888;margin-bottom:5px;text-transform:uppercase;letter-spacing:0.06em;">Net Profit</div>
              <div style="font-size:20px;font-weight:700;color:${netProfit >= 0 ? '#27ae60' : '#c0392b'};">${fmt(netProfit)}</div>
            </div>
          </td>
          <td style="padding:4px;">
            <div style="background:#ffffff;border:1px solid #e0e0e0;border-radius:6px;padding:14px 16px;border-top:3px solid #c9a84c;">
              <div style="font-size:11px;color:#888888;margin-bottom:5px;text-transform:uppercase;letter-spacing:0.06em;">Est. Tax Owed</div>
              <div style="font-size:20px;font-weight:700;color:#c9a84c;">${fmt(estTax)}</div>
            </div>
          </td>
        </tr>
      </table>
      <div style="margin-top:10px;padding:10px 14px;background:#ffffff;border:1px solid #e0e0e0;border-radius:6px;font-size:12px;color:#666666;">
        <span style="margin-right:20px;">🚗 Mileage Deduction: <strong style="color:#3498db;">${fmt(milDeduction)}</strong> <span style="color:#aaa;">(${milMiles.toFixed(1)} mi)</span></span>
        <span>✅ Tax Paid YTD: <strong style="color:#27ae60;">${fmt(taxPaidR.rows[0]?.p || 0)}</strong></span>
      </div>
    </div>

    <!-- IRS Category Breakdown -->
    <div style="padding:24px 28px;border-bottom:1px solid #e0e0e0;">
      <div style="font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#888888;margin-bottom:14px;">IRS Category Breakdown — ${year} Expenses</div>
      ${catRows ? `
      <table style="width:100%;border-collapse:collapse;border-radius:6px;overflow:hidden;border:1px solid #e0e0e0;">
        <thead>
          <tr>
            <th style="${thStyle}">Category</th>
            <th style="${thStyle}text-align:center;">Txns</th>
            <th style="${thStyle}text-align:right;">Total</th>
          </tr>
        </thead>
        <tbody>
          ${catRows}
          <tr style="background:#f5f5f5;">
            <td style="padding:10px 14px;font-size:13px;font-weight:700;color:#333333;" colspan="2">Total Expenses</td>
            <td style="padding:10px 14px;font-size:13px;font-weight:700;color:#c0392b;text-align:right;">${fmt(totalExpenses)}</td>
          </tr>
        </tbody>
      </table>` : '<div style="color:#888888;font-size:13px;">No expenses recorded yet this year.</div>'}
    </div>

    <!-- Recent Transactions -->
    <div style="padding:24px 28px;border-bottom:1px solid #e0e0e0;">
      <div style="font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#888888;margin-bottom:14px;">Recent Transactions (Last 10)</div>
      ${recentR.rows.length > 0 ? `
      <table style="width:100%;border-collapse:collapse;border-radius:6px;overflow:hidden;border:1px solid #e0e0e0;">
        <thead>
          <tr>
            <th style="${thStyle}">Date</th>
            <th style="${thStyle}">Vendor</th>
            <th style="${thStyle}">Category</th>
            <th style="${thStyle}text-align:right;">Amount</th>
          </tr>
        </thead>
        <tbody>${recentRows}</tbody>
      </table>` : '<div style="color:#888888;font-size:13px;">No transactions recorded yet.</div>'}
    </div>

    <!-- Footer -->
    <div style="padding:18px 28px;background:#0a1628;">
      <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;">
        <div style="font-size:11px;color:#4a6080;">Novacor LLC — Confidential | Generated by Pro-Vision Platform</div>
        <div style="font-size:11px;color:#3a4a5a;">Auto-generated every Monday 8:00 AM MST</div>
      </div>
    </div>

  </div>
</body>
</html>`;

    const rawEmail = [
      `To: novacor.icaz@gmail.com`,
      `From: Novacor Platform <novacor.icaz@gmail.com>`,
      `Subject: NovaBooks Weekly Report - Novacor LLC | Week of ${weekOf}`,
      `MIME-Version: 1.0`,
      `Content-Type: text/html; charset=utf-8`,
      ``,
      html
    ].join('\r\n');

    const today = new Date().toISOString().slice(0, 10);
    const lastSentR = await db.execute({ sql: "SELECT value FROM kv WHERE key='nb_last_weekly_email'", args: [] });
    const lastSentDate = lastSentR.rows[0]?.value;
    if (lastSentDate === today) {
      console.log('[NovaBooks] Weekly summary email already sent today — skipping duplicate');
      return;
    }

    const gmail2 = google.gmail({ version: 'v1', auth });
    await gmail2.users.messages.send({ userId: 'me', requestBody: { raw: Buffer.from(rawEmail).toString('base64url') } });
    console.log('[NovaBooks] Weekly summary email sent successfully');

    await db.execute({
      sql: "INSERT INTO kv (key,value) VALUES ('nb_last_weekly_email',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      args: [today]
    });
  } catch (e) {
    console.error('[NovaBooks] Failed to send weekly summary email:', e.message);
  }
}

// ── Cron: Every Monday 8am America/Phoenix (MST = UTC-7) ────────────────────
function scheduleNovabooksSync() {
  function msUntilNextMonday8am() {
    // Arizona (MST) is always UTC-7 — no DST
    const MST_OFFSET_MS = 7 * 60 * 60 * 1000;
    const now = new Date();
    // Express current time as MST by shifting UTC
    const nowMSTms = now.getTime() - MST_OFFSET_MS;
    const nowMST = new Date(nowMSTms);
    const day = nowMST.getUTCDay();   // 0=Sun, 1=Mon
    const hour = nowMST.getUTCHours();

    // Days until next Monday 8:00am MST
    let daysUntil;
    if (day === 1 && hour < 8) {
      daysUntil = 0; // It's Monday before 8am — fire today
    } else if (day === 1) {
      daysUntil = 7; // It's Monday after 8am — next Monday
    } else {
      daysUntil = (8 - day) % 7; // 0=Sun→1, 2=Tue→6, etc.
    }

    // Build target: next Monday 8:00:00 MST expressed as UTC ms
    const targetMST = new Date(nowMST);
    targetMST.setUTCDate(targetMST.getUTCDate() + daysUntil);
    targetMST.setUTCHours(8, 0, 0, 0);
    const targetUTC = targetMST.getTime() + MST_OFFSET_MS;

    const ms = targetUTC - now.getTime();
    // Safety net: never fire in less than 60 seconds (guards against clock edge cases)
    return Math.max(ms, 60 * 1000);
  }

  function scheduleNext() {
    const ms = msUntilNextMonday8am();
    console.log(`[NovaBooks Sync] Next sync scheduled in ${Math.round(ms/1000/60/60)} hours`);
    setTimeout(async () => {
      await runNovabooksSync(null);
      await sendNovaBooksSummaryEmail(null);
      scheduleNext();
    }, ms);
  }

  scheduleNext();
}

scheduleNovabooksSync();
scheduleWeeklyBackup();

// ── Manual sync endpoint ─────────────────────────────────────────────────────
app.post('/api/nb/sync', async (req, res) => {
  try {
    const result = await runNovabooksSync(req);
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error('[NovaBooks Sync]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// GET /api/nb/backups — list available backups
app.get('/api/nb/backups', async (req, res) => {
  try {
    const r = await db.execute("SELECT key, length(value) as size FROM kv WHERE key LIKE 'backup_%' ORDER BY key DESC");
    res.json(r.rows.map(row => ({
      key: row.key,
      size: row.size,
      label: row.key.replace('backup_', '').replace(/_\d{4}-\d{2}-\d{2}$/, '') + ' — ' + row.key.slice(-10)
    })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST /api/nb/restore — restore a backup by key
app.post('/api/nb/restore', async (req, res) => {
  try {
    const { backup_key } = req.body;
    if (!backup_key || !backup_key.startsWith('backup_')) return res.status(400).json({ error: 'Invalid backup key' });
    const backup = await db.execute({ sql: 'SELECT value FROM kv WHERE key=?', args: [backup_key] });
    if (!backup.rows.length) return res.status(404).json({ error: 'Backup not found' });
    // Derive original key from backup key — e.g. backup_nc_active_deals_2026-04-07 → nc_active_deals
    const originalKey = backup_key.replace(/^backup_/, '').replace(/_\d{4}-\d{2}-\d{2}$/, '');
    await db.execute({
      sql: 'INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
      args: [originalKey, backup.rows[0].value]
    });
    console.log(`[Restore] Restored ${originalKey} from ${backup_key}`);
    res.json({ ok: true, restored: originalKey, from: backup_key });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/nb/sync-log', async (req, res) => {
  try {
    const r = await db.execute('SELECT * FROM nb_sync_log ORDER BY synced_at DESC LIMIT 20');
    res.json(r.rows);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/nb/send-weekly-report', async (req, res) => {
  try {
    await sendNovaBooksSummaryEmail(req);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Novabooks API ─────────────────────────────────────────────────────────────

// Create all Novabooks tables
await db.execute(`CREATE TABLE IF NOT EXISTS nb_accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  institution TEXT DEFAULT '',
  last4 TEXT DEFAULT '',
  opening_balance REAL DEFAULT 0,
  opening_date TEXT DEFAULT '',
  is_active INTEGER DEFAULT 1,
  created_at TEXT DEFAULT (datetime('now'))
)`);

await db.execute(`CREATE TABLE IF NOT EXISTS nb_transactions (
  id TEXT PRIMARY KEY,
  date TEXT NOT NULL,
  account_id TEXT NOT NULL,
  deal_id TEXT DEFAULT NULL,
  vendor TEXT DEFAULT '',
  category TEXT NOT NULL,
  amount REAL NOT NULL,
  type TEXT NOT NULL,
  description TEXT DEFAULT '',
  receipt_url TEXT DEFAULT NULL,
  is_reconciled INTEGER DEFAULT 0,
  is_recurring INTEGER DEFAULT 0,
  tax_deductible INTEGER DEFAULT 1,
  created_at TEXT DEFAULT (datetime('now'))
)`);

await db.execute(`CREATE TABLE IF NOT EXISTS nb_mileage (
  id TEXT PRIMARY KEY,
  date TEXT NOT NULL,
  from_location TEXT NOT NULL,
  to_location TEXT NOT NULL,
  purpose TEXT NOT NULL,
  miles REAL NOT NULL,
  deal_id TEXT DEFAULT NULL,
  rate REAL DEFAULT 0.67,
  created_at TEXT DEFAULT (datetime('now'))
)`);

await db.execute(`CREATE TABLE IF NOT EXISTS nb_vendors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  company TEXT DEFAULT '',
  phone TEXT DEFAULT '',
  email TEXT DEFAULT '',
  address TEXT DEFAULT '',
  ein_ssn TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now'))
)`);

await db.execute(`CREATE TABLE IF NOT EXISTS nb_tax_payments (
  id TEXT PRIMARY KEY,
  quarter TEXT NOT NULL,
  year INTEGER NOT NULL,
  amount REAL NOT NULL,
  payment_date TEXT NOT NULL,
  confirmation TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  created_at TEXT DEFAULT (datetime('now'))
)`);

await db.execute(`CREATE TABLE IF NOT EXISTS nb_deals (
  id TEXT PRIMARY KEY,
  address TEXT NOT NULL,
  status TEXT DEFAULT 'active',
  purchase_date TEXT DEFAULT NULL,
  purchase_price REAL DEFAULT 0,
  sale_date TEXT DEFAULT NULL,
  sale_price REAL DEFAULT 0,
  notes TEXT DEFAULT '',
  pipeline_id TEXT DEFAULT NULL,
  created_at TEXT DEFAULT (datetime('now'))
)`);

// Migration for existing installs: nb_deals.pipeline_id links a Novabooks
// deal back to its pipeline deal (kv nc_active_deals) for the bridge.
try {
  const cols = await db.execute('PRAGMA table_info(nb_deals)');
  if (!cols.rows.some(r => r.name === 'pipeline_id')) {
    await db.execute('ALTER TABLE nb_deals ADD COLUMN pipeline_id TEXT');
    console.log('[Migration] Added nb_deals.pipeline_id');
  }
} catch (e) { console.error('[Migration] nb_deals.pipeline_id check failed:', e.message); }

// ── Novabooks: Accounts ──────────────────────────────────────────────────────
app.get('/api/nb/accounts', async (req, res) => {
  try {
    const r = await db.execute('SELECT * FROM nb_accounts ORDER BY created_at ASC');
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/accounts', async (req, res) => {
  try {
    const { name, type, institution, last4, opening_balance, opening_date } = req.body;
    if (!name || !type) return res.status(400).json({ error: 'name and type required' });
    const id = `acct_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    await db.execute({ sql: 'INSERT INTO nb_accounts (id,name,type,institution,last4,opening_balance,opening_date) VALUES (?,?,?,?,?,?,?)', args: [id, name, type, institution||'', last4||'', opening_balance||0, opening_date||''] });
    const r = await db.execute({ sql: 'SELECT * FROM nb_accounts WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/nb/accounts/:id', async (req, res) => {
  try {
    const allowed = ['name','type','institution','last4','opening_balance','opening_date','is_active'];
    const fields = [], args = [];
    for (const k of allowed) { if (req.body[k] !== undefined) { fields.push(`${k}=?`); args.push(req.body[k]); } }
    if (!fields.length) return res.status(400).json({ error: 'nothing to update' });
    args.push(req.params.id);
    await db.execute({ sql: `UPDATE nb_accounts SET ${fields.join(',')} WHERE id=?`, args });
    const r = await db.execute({ sql: 'SELECT * FROM nb_accounts WHERE id=?', args: [req.params.id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/accounts/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_accounts WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Transactions ──────────────────────────────────────────────────
app.get('/api/nb/transactions', async (req, res) => {
  try {
    const { account_id, deal_id, category, type, start_date, end_date, search, year } = req.query;
    let sql = 'SELECT * FROM nb_transactions WHERE 1=1';
    const args = [];
    if (account_id) { sql += ' AND account_id=?'; args.push(account_id); }
    if (deal_id) { sql += ' AND deal_id=?'; args.push(deal_id); }
    if (category) { sql += ' AND category=?'; args.push(category); }
    if (type) { sql += ' AND type=?'; args.push(type); }
    // NOTE: no SQL date filtering — legacy rows may store M-D-YYYY dates,
    // for which strftime('%Y', date) is NULL and string range comparisons
    // misorder. Year/range filtering happens in JS on normalized dates.
    if (search) { sql += ' AND (vendor LIKE ? OR description LIKE ? OR category LIKE ?)'; args.push(`%${search}%`,`%${search}%`,`%${search}%`); }
    sql += ' ORDER BY date DESC, created_at DESC';
    const r = await db.execute({ sql, args });
    let rows = r.rows;
    if (year) rows = rows.filter(t => nbYearOf(t.date) === String(year));
    if (start_date) rows = rows.filter(t => { const d = nbNormalizeDate(t.date); return d && d >= start_date; });
    if (end_date) rows = rows.filter(t => { const d = nbNormalizeDate(t.date); return d && d <= end_date; });
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/transactions', async (req, res) => {
  try {
    const { date, account_id, deal_id, vendor, category, amount, type, description, receipt_url, is_recurring, tax_deductible } = req.body;
    if (!date || !account_id || !category || amount == null || !type) return res.status(400).json({ error: 'date, account_id, category, amount, type required' });
    const isoDate = nbNormalizeDate(date);
    if (!isoDate) return res.status(400).json({ error: 'date must be YYYY-MM-DD or M-D-YYYY' });
    const id = `txn_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    await db.execute({ sql: 'INSERT INTO nb_transactions (id,date,account_id,deal_id,vendor,category,amount,type,description,receipt_url,is_recurring,tax_deductible) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', args: [id, isoDate, account_id, deal_id||null, vendor||'', category, amount, type, description||'', receipt_url||null, is_recurring?1:0, tax_deductible!=null?tax_deductible:1] });
    await nbEnsureVendor(vendor);
    const r = await db.execute({ sql: 'SELECT * FROM nb_transactions WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/nb/transactions/:id', async (req, res) => {
  try {
    const allowed = ['date','account_id','deal_id','vendor','category','amount','type','description','receipt_url','is_reconciled','is_recurring','tax_deductible'];
    const fields = [], args = [];
    for (const k of allowed) {
      if (req.body[k] !== undefined) {
        let v = req.body[k];
        if (k === 'date') { v = nbNormalizeDate(v); if (!v) return res.status(400).json({ error: 'date must be YYYY-MM-DD or M-D-YYYY' }); }
        fields.push(`${k}=?`); args.push(v);
      }
    }
    if (!fields.length) return res.status(400).json({ error: 'nothing to update' });
    args.push(req.params.id);
    await db.execute({ sql: `UPDATE nb_transactions SET ${fields.join(',')} WHERE id=?`, args });
    if (req.body.vendor !== undefined) await nbEnsureVendor(req.body.vendor);
    const r = await db.execute({ sql: 'SELECT * FROM nb_transactions WHERE id=?', args: [req.params.id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/transactions/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_transactions WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Mileage ───────────────────────────────────────────────────────
app.get('/api/nb/mileage', async (req, res) => {
  try {
    const { year } = req.query;
    const r = await db.execute('SELECT * FROM nb_mileage ORDER BY date DESC');
    // Year filter in JS (legacy rows may hold M-D-YYYY dates), and the rate
    // is always derived from the trip's date — stored rates on old rows are
    // the stale 0.67 default and are not trusted for totals.
    let rows = r.rows.map(row => ({ ...row, rate: irsMileageRate(row.date) }));
    if (year) rows = rows.filter(row => nbYearOf(row.date) === String(year));
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/mileage', async (req, res) => {
  try {
    const { date, from_location, to_location, purpose, miles, deal_id } = req.body;
    if (!date || !from_location || !to_location || !purpose || !miles) return res.status(400).json({ error: 'all fields required' });
    const isoDate = nbNormalizeDate(date);
    if (!isoDate) return res.status(400).json({ error: 'date must be YYYY-MM-DD or M-D-YYYY' });
    const id = `mil_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    // Rate is set from the trip date per the IRS table — never from the client.
    await db.execute({ sql: 'INSERT INTO nb_mileage (id,date,from_location,to_location,purpose,miles,deal_id,rate) VALUES (?,?,?,?,?,?,?,?)', args: [id, isoDate, from_location, to_location, purpose, miles, deal_id||null, irsMileageRate(isoDate)] });
    const r = await db.execute({ sql: 'SELECT * FROM nb_mileage WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/mileage/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_mileage WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Vendors ───────────────────────────────────────────────────────
app.get('/api/nb/vendors', async (req, res) => {
  try {
    const r = await db.execute('SELECT * FROM nb_vendors ORDER BY name ASC');
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/vendors', async (req, res) => {
  try {
    const { name, company, phone, email, address, ein_ssn, notes } = req.body;
    if (!name) return res.status(400).json({ error: 'name required' });
    const id = `vnd_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    await db.execute({ sql: 'INSERT INTO nb_vendors (id,name,company,phone,email,address,ein_ssn,notes) VALUES (?,?,?,?,?,?,?,?)', args: [id, name, company||'', phone||'', email||'', address||'', ein_ssn||'', notes||''] });
    const r = await db.execute({ sql: 'SELECT * FROM nb_vendors WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/nb/vendors/:id', async (req, res) => {
  try {
    const allowed = ['name','company','phone','email','address','ein_ssn','notes'];
    const fields = [], args = [];
    for (const k of allowed) { if (req.body[k] !== undefined) { fields.push(`${k}=?`); args.push(req.body[k]); } }
    if (!fields.length) return res.status(400).json({ error: 'nothing to update' });
    args.push(req.params.id);
    await db.execute({ sql: `UPDATE nb_vendors SET ${fields.join(',')} WHERE id=?`, args });
    const r = await db.execute({ sql: 'SELECT * FROM nb_vendors WHERE id=?', args: [req.params.id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/vendors/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_vendors WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Tax Payments ──────────────────────────────────────────────────
app.get('/api/nb/tax-payments', async (req, res) => {
  try {
    const r = await db.execute('SELECT * FROM nb_tax_payments ORDER BY year DESC, quarter ASC');
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/tax-payments', async (req, res) => {
  try {
    const { quarter, year, amount, payment_date, confirmation, notes } = req.body;
    if (!quarter || !year || !amount || !payment_date) return res.status(400).json({ error: 'quarter, year, amount, payment_date required' });
    const id = `tax_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    await db.execute({ sql: 'INSERT INTO nb_tax_payments (id,quarter,year,amount,payment_date,confirmation,notes) VALUES (?,?,?,?,?,?,?)', args: [id, quarter, year, amount, payment_date, confirmation||'', notes||''] });
    const r = await db.execute({ sql: 'SELECT * FROM nb_tax_payments WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/tax-payments/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_tax_payments WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Novabooks: Deals ─────────────────────────────────────────────────────────
app.get('/api/nb/deals', async (req, res) => {
  try {
    const r = await db.execute("SELECT * FROM nb_deals ORDER BY created_at DESC");
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/nb/deals', async (req, res) => {
  try {
    const { address, status, purchase_date, purchase_price, sale_date, sale_price, notes } = req.body;
    if (!address) return res.status(400).json({ error: 'address required' });
    const id = `deal_${Date.now()}_${Math.random().toString(36).slice(2,6)}`;
    await db.execute({ sql: 'INSERT INTO nb_deals (id,address,status,purchase_date,purchase_price,sale_date,sale_price,notes) VALUES (?,?,?,?,?,?,?,?)', args: [id, address, status||'active', purchase_date||null, purchase_price||0, sale_date||null, sale_price||0, notes||''] });
    const r = await db.execute({ sql: 'SELECT * FROM nb_deals WHERE id=?', args: [id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/nb/deals/:id', async (req, res) => {
  try {
    const allowed = ['address','status','purchase_date','purchase_price','sale_date','sale_price','notes'];
    const fields = [], args = [];
    for (const k of allowed) { if (req.body[k] !== undefined) { fields.push(`${k}=?`); args.push(req.body[k]); } }
    if (!fields.length) return res.status(400).json({ error: 'nothing to update' });
    args.push(req.params.id);
    await db.execute({ sql: `UPDATE nb_deals SET ${fields.join(',')} WHERE id=?`, args });
    const r = await db.execute({ sql: 'SELECT * FROM nb_deals WHERE id=?', args: [req.params.id] });
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/nb/deals/:id', async (req, res) => {
  try {
    await db.execute({ sql: 'DELETE FROM nb_deals WHERE id=?', args: [req.params.id] });
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Owner's Draw rows are stored as type='expense' (category "Owner's Draw")
// but a draw is not a business expense — it must not reduce Net Profit or the
// tax estimate. Draws still appear in transaction lists as draws.
function isOwnersDraw(t) {
  return t.type !== 'income' &&
    String(t.category || '').trim().toLowerCase() === "owner's draw";
}

// ── Novabooks: Summary (dashboard stats) ────────────────────────────────────
// Single source of truth for Novabooks money totals — the main Dashboard
// reads this too (see renderDashboard), so the two can never disagree.
app.get('/api/nb/summary', async (req, res) => {
  try {
    const { year } = req.query;
    const y = year || new Date().getFullYear().toString();
    // Fetch all rows and filter by normalized year in JS — strftime('%Y',…)
    // silently drops legacy M-D-YYYY rows.
    const txns = await db.execute({ sql: "SELECT type, category, amount, tax_deductible, date FROM nb_transactions" });
    let totalIncome = 0, totalExpenses = 0, totalDraws = 0;
    const byCategory = {};
    for (const t of txns.rows) {
      if (nbYearOf(t.date) !== y) continue;
      if (t.type === 'income') totalIncome += t.amount;
      else if (isOwnersDraw(t)) totalDraws += t.amount;
      else { totalExpenses += t.amount; byCategory[t.category] = (byCategory[t.category]||0) + t.amount; }
    }
    const netProfit = totalIncome - totalExpenses;
    const seTax = netProfit > 0 ? netProfit * 0.9235 * 0.153 : 0;
    const fedTax = netProfit > 0 ? netProfit * 0.22 : 0;
    const estimatedTaxOwed = seTax + fedTax;
    const mil = await db.execute({ sql: "SELECT date, miles FROM nb_mileage" });
    let mileageMiles = 0, mileageDeduction = 0;
    for (const m of mil.rows) {
      if (nbYearOf(m.date) !== y) continue;
      mileageMiles += m.miles;
      mileageDeduction += m.miles * irsMileageRate(m.date);
    }
    const taxPaid = await db.execute({ sql: 'SELECT SUM(amount) as paid FROM nb_tax_payments WHERE year=?', args: [y] });
    res.json({ year: y, totalIncome, totalExpenses, totalDraws, netProfit, estimatedTaxOwed, seTax, fedTax, mileageMiles, mileageDeduction, taxPaid: taxPaid.rows[0].paid||0, byCategory });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE /api/google/calendar/:eventId — delete event
app.delete('/api/google/calendar/:eventId', async (req, res) => {
  try {
    const auth = await getAuthedClient(req);
    if (!auth) return res.status(401).json({ error: 'not_authenticated' });
    const cal = google.calendar({ version: 'v3', auth });
    await cal.events.delete({ calendarId: 'primary', eventId: req.params.eventId });
    res.json({ ok: true });
  } catch (e) {
    console.error('[Calendar Delete]', e.message);
    res.status(500).json({ error: e.message });
  }
});

// ── Guest History ─────────────────────────────────────────────────────────────

app.get('/api/guest-history', async (req, res) => {
  try {
    const result = await db.execute({ sql: "SELECT value FROM kv WHERE key = 'nc_guest_history'", args: [] });
    const guests = result.rows[0] ? JSON.parse(result.rows[0].value) : [];
    if (!guests.find(g => g.email === 'amy@desert-legacy.com')) {
      guests.unshift({ email: 'amy@desert-legacy.com', name: 'Amy Casanova' });
    }
    res.json(guests);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/guest-history', async (req, res) => {
  try {
    const { email, name } = req.body;
    if (!email || !email.includes('@')) return res.status(400).json({ error: 'Invalid email' });
    const result = await db.execute({ sql: "SELECT value FROM kv WHERE key = 'nc_guest_history'", args: [] });
    let guests = result.rows[0] ? JSON.parse(result.rows[0].value) : [];
    if (!guests.find(g => g.email === 'amy@desert-legacy.com')) {
      guests.unshift({ email: 'amy@desert-legacy.com', name: 'Amy Casanova' });
    }
    if (!guests.find(g => g.email === email)) {
      guests.push({ email, name: name || email.split('@')[0] });
      await db.execute({
        sql: "INSERT INTO kv (key,value) VALUES ('nc_guest_history',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        args: [JSON.stringify(guests)],
      });
    }
    res.json({ ok: true, guests });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── External API ──────────────────────────────────────────────────────────────

function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'] || req.query.api_key;
  const validKey = process.env.NOVABOOKS_API_KEY;
  if (!validKey || key !== validKey) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

// GET /api/ext/deals — list all deals
app.get('/api/ext/deals', requireApiKey, async (req, res) => {
  try {
    const result = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_active_deals'", args: [] });
    const deals = JSON.parse(result.rows[0]?.value || '[]');
    res.json(deals.map(d => ({
      id: d.id,
      address: d.address,
      status: d.status,
      purchasePrice: d.purchasePrice,
    })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/ext/deals/by-address — find a deal by address substring
app.get('/api/ext/deals/by-address', requireApiKey, async (req, res) => {
  try {
    const address = (req.query.address || '').toLowerCase().trim();
    if (!address) return res.status(400).json({ error: 'address query param required' });
    const result = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_active_deals'", args: [] });
    const deals = JSON.parse(result.rows[0]?.value || '[]');
    const deal = deals.find(d =>
      d.address?.toLowerCase().includes(address) ||
      address.includes(d.address?.toLowerCase().trim())
    );
    if (!deal) return res.status(404).json({ error: 'No deal found for that address' });
    res.json({ id: deal.id, address: deal.address, status: deal.status });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET /api/ext/deals/:dealId/expenses — expenses for a deal
app.get('/api/ext/deals/:dealId/expenses', requireApiKey, async (req, res) => {
  try {
    const r = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_active_deals'", args: [] });
    const deals = JSON.parse(r.rows[0]?.value || '[]');
    const deal = deals.find(d => d.id === req.params.dealId);
    if (!deal) return res.status(404).json({ error: 'Deal not found' });
    res.json(deal.expenses || []);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST /api/ext/deals/:dealId/expenses — add expense with fresh read from Turso
app.post('/api/ext/deals/:dealId/expenses', requireApiKey, async (req, res) => {
  try {
    const { date, vendor, description, amount, category, irsCategory, notes } = req.body;
    const receiptFilename = '';
    if (!amount || !vendor || !date) return res.status(400).json({ error: 'amount, vendor, and date are required' });

    // Always fresh read from Turso immediately before write — never use cached data
    const r = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_active_deals'", args: [] });
    const deals = JSON.parse(r.rows[0]?.value || '[]');
    const idx = deals.findIndex(d => d.id === req.params.dealId);
    if (idx === -1) return res.status(404).json({ error: 'Deal not found' });

    const expense = {
      id: `exp_${Date.now()}_${Math.random().toString(36).substr(2,6)}`,
      desc: description || vendor,
      lineitem: category || 'Miscellaneous',
      amount: parseFloat(amount),
      date: date,
      irsCategory: irsCategory || 'Other Expenses',
      receipt: receiptFilename || '',
      receiptRefs: [],
      files: [],
      source: 'receipt_sync',
      createdAt: new Date().toISOString()
    };

    if (!deals[idx].expenses) deals[idx].expenses = [];
    deals[idx].expenses.push(expense);

    // Write back to nc_active_deals — same key the UI reads and writes
    await db.execute({
      sql: "INSERT INTO kv (key,value) VALUES ('nc_active_deals',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      args: [JSON.stringify(deals)],
    });

    res.json({ ok: true, expense });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST /api/ext/deals/:dealId/expenses/check-duplicate
app.post('/api/ext/deals/:dealId/expenses/check-duplicate', requireApiKey, async (req, res) => {
  try {
    const { vendor, amount, date } = req.body;
    // Fresh read from Turso — no cache
    const r = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_active_deals'", args: [] });
    const deals = JSON.parse(r.rows[0]?.value || '[]');
    const deal = deals.find(d => d.id === req.params.dealId);
    if (!deal) return res.status(404).json({ error: 'Deal not found' });
    const duplicate = (deal.expenses || []).find(e =>
      e.vendor?.toLowerCase() === vendor?.toLowerCase() &&
      parseFloat(e.amount) === parseFloat(amount) &&
      e.date === date
    );
    res.json({ isDuplicate: !!duplicate, existingExpense: duplicate || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST /api/ext/nestimate — lead intake from Amy's website
app.post('/api/ext/nestimate', requireApiKey, async (req, res) => {
  try {
    const { address, city, state, zip, owner_first, owner_last, phone, email, intent_signal } = req.body;
    if (!address || !phone) return res.status(400).json({ error: 'address and phone are required' });

    const contact = {
      id: `nest_${Date.now()}`,
      name: `${(owner_last || '').toUpperCase()} ${(owner_first || '').toUpperCase()}`.trim(),
      type: 'seller',
      source: 'nestimate',
      phone,
      email: email || '',
      address: `${address}, ${city || 'Kingman'}, ${state || 'AZ'} ${zip || ''}`.trim(),
      status: 'Active',
      ai_score: null,
      motivation_tags: '["nestimate_request"]',
      notes: `Nestimate valuation request. Intent: ${intent_signal || 'unknown'}`,
      added: new Date().toISOString().split('T')[0],
    };

    const r2 = await db.execute({ sql: "SELECT value FROM kv WHERE key='nc_crm_contacts'", args: [] });
    const contacts = JSON.parse(r2.rows[0]?.value || '[]');
    contacts.push(contact);
    await db.execute({
      sql: "INSERT INTO kv (key,value) VALUES ('nc_crm_contacts',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      args: [JSON.stringify(contacts)],
    });

    // Notify Justin via Gmail API
    try {
      const auth = await getAuthedClient(req);
      if (auth) {
        const gmail = google.gmail({ version: 'v1', auth });
        const subject = `New Nestimate Lead — ${address}`;
        const body = [
          `Name: ${owner_first || ''} ${owner_last || ''}`,
          `Phone: ${phone}`,
          `Email: ${email || 'n/a'}`,
          `Address: ${address}, ${city || ''} ${state || ''} ${zip || ''}`,
          `Intent: ${intent_signal || 'Not specified'}`,
        ].join('\n');
        const raw = [
          'To: justinamynova@gmail.com',
          `Subject: ${subject}`,
          'Content-Type: text/plain; charset=utf-8',
          'MIME-Version: 1.0',
          '',
          body,
        ].join('\r\n');
        await gmail.users.messages.send({ userId: 'me', requestBody: { raw: Buffer.from(raw).toString('base64url') } });
      }
    } catch (mailErr) { console.error('[Nestimate notify]', mailErr.message); }

    res.json({ ok: true, contactId: contact.id });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Nyx External API (/api/ext/nyx/*) ────────────────────────────────────────
// Read-only REST surface for Nyx (AI Chief of Staff). Auth: NYX_API_KEY header.
// /api/ext/* is already exempt from the passcode requireAuth middleware above.

function requireNyxKey(req, res, next) {
  const key = req.headers['x-api-key'];
  if (!key || key !== process.env.NYX_API_KEY) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

// Permissive CORS for all /api/ext/nyx/* routes; OPTIONS handled before key check
app.use('/api/ext/nyx', (req, res, next) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Headers', 'x-api-key, Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ── Shared helpers ────────────────────────────────────────────────────────────

function nyxStripDeal(d) {
  const { photo, photoKey, ...deal } = d;
  return {
    ...deal,
    expenses: (deal.expenses || []).map(({ files, receiptRefs, ...e }) => e),
  };
}

async function nyxKvLoad(key, defaultVal = null) {
  const r = await db.execute({ sql: 'SELECT value FROM kv WHERE key=?', args: [key] });
  return r.rows.length ? JSON.parse(r.rows[0].value) : defaultVal;
}

// Normalize NB "M-D-YYYY" or standard "YYYY-MM-DD" → "YYYY-MM-DD"
function nyxNormalizeDate(s) {
  // Shared implementation — see nbNormalizeDate (handles M-D-YYYY + ISO).
  return nbNormalizeDate(s) || (s ? String(s).slice(0, 10) : null);
}

// NB summary for a given year (mirrors /api/nb/summary logic)
async function nyxNbSummary(year) {
  const y = year || new Date().getFullYear().toString();
  const txns = await db.execute({
    sql: "SELECT type, category, amount, date FROM nb_transactions",
    args: [],
  });
  let totalIncome = 0, totalExpenses = 0, totalDraws = 0;
  const byCategory = {};
  for (const t of txns.rows) {
    if (nbYearOf(t.date) !== String(y)) continue;
    if (t.type === 'income') totalIncome += t.amount;
    else if (isOwnersDraw(t)) totalDraws += t.amount;
    else { totalExpenses += t.amount; byCategory[t.category] = (byCategory[t.category] || 0) + t.amount; }
  }
  const netProfit = totalIncome - totalExpenses;
  return {
    year: y, totalIncome, totalExpenses, totalDraws, netProfit,
    estimatedTaxOwed: netProfit > 0 ? netProfit * 0.9235 * 0.153 + netProfit * 0.22 : 0,
    byCategory,
  };
}

// Shared rollup used by /weekly-summary and /daily-summary
async function nyxBuildSummary(days) {
  const now = new Date();
  const todayStr = now.toISOString().slice(0, 10);
  const windowStartStr = new Date(now.getTime() - days * 86400000).toISOString().slice(0, 10);
  const windowEndStr = new Date(now.getTime() + days * 86400000).toISOString().slice(0, 10);

  // Deals
  const activeDeals = await nyxKvLoad('nc_active_deals', []);
  const byStatus = {};
  for (const d of activeDeals) byStatus[d.status] = (byStatus[d.status] || 0) + 1;
  const dealsDetail = activeDeals.map(d => {
    const totalSpent = (d.expenses || []).reduce((s, e) => s + parseFloat(e.amount || 0), 0);
    const budget = Object.values(d.expBudgets || {}).reduce((s, v) => s + (Number(v) || 0), 0);
    return { address: d.address, status: d.status, arv: d.arv, totalSpent, budgetRemaining: budget - totalSpent };
  });

  // Money — YTD summary + window expenses (JS-filtered to handle M-D-YYYY dates)
  const nbSummary = await nyxNbSummary(null);
  const allExpTxns = await db.execute({ sql: "SELECT amount, date FROM nb_transactions WHERE type='expense'", args: [] });
  let expensesThisWindow = 0;
  for (const t of allExpTxns.rows) {
    const d = nyxNormalizeDate(t.date);
    if (d && d >= windowStartStr) expensesThisWindow += t.amount;
  }
  const topCategoriesYTD = Object.entries(nbSummary.byCategory)
    .sort((a, b) => b[1] - a[1]).slice(0, 5)
    .reduce((o, [k, v]) => { o[k] = v; return o; }, {});

  // Leads summary retired with Conversion-Lab (Batch 7) — key kept for shape compatibility.
  const leadsSummary = { available: false };

  // Tasks
  const taskR = await db.execute({ sql: "SELECT * FROM tasks WHERE status='pending'", args: [] });
  let pendingCount = 0, overdueCount = 0;
  const dueThisWindow = [];
  for (const t of taskR.rows) {
    pendingCount++;
    if (t.due_date && t.due_date < todayStr) overdueCount++;
    if (t.due_date && t.due_date >= todayStr && t.due_date <= windowEndStr)
      dueThisWindow.push({ id: t.id, title: t.title, due_date: t.due_date });
  }

  // Closed/Archived deals — unified store: active_deals filtered to status 'Archived'
  const allDealsForClosed = await nyxKvLoad('nc_active_deals', []);
  const closedDeals = allDealsForClosed.filter(d => (d.status || '').toLowerCase() === 'archived');
  const yearStr = now.getFullYear().toString();
  const closedYTD = closedDeals.filter(d => (d.closedDate || '').startsWith(yearStr));
  const totalProfitYTD = closedYTD.reduce((s, d) =>
    s + (parseFloat(d.soldPrice || 0) - parseFloat(d.price || 0) - parseFloat(d.rehab || 0)), 0);

  return {
    generatedAt: now.toISOString(),
    windowDays: days,
    deals: { activeCount: activeDeals.length, byStatus, active: dealsDetail },
    money: { ytdIncome: nbSummary.totalIncome, ytdExpenses: nbSummary.totalExpenses, ytdNetProfit: nbSummary.netProfit, expensesThisWindow, topCategoriesYTD },
    leads: leadsSummary,
    tasks: { pendingCount, overdueCount, dueThisWindow },
    closedDeals: { countYTD: closedYTD.length, totalProfitYTD },
  };
}

// ── Task 12: Health + Manifest ────────────────────────────────────────────────

app.get('/api/ext/nyx/health', (req, res) => {
  res.json({ ok: true, service: 'pro-vision', scope: 'nyx', version: '2026-05-20' });
});

app.get('/api/ext/nyx/manifest', requireNyxKey, (req, res) => {
  res.json({
    service: 'pro-vision', scope: 'nyx',
    baseUrl: 'https://novacor-platform.onrender.com',
    auth: 'x-api-key header (NYX_API_KEY)',
    endpoints: [
      { path: '/api/ext/nyx/health',           auth: false, description: 'Liveness check — no key required' },
      { path: '/api/ext/nyx/manifest',          auth: true,  description: 'This endpoint list' },
      { path: '/api/ext/nyx/deals',             auth: true,  description: 'All active deals (nc_active_deals); photo/binary stripped' },
      { path: '/api/ext/nyx/deals/:id',         auth: true,  description: 'Single active deal by id' },
      { path: '/api/ext/nyx/deals/:id/expenses',auth: true,  description: 'Expenses array for one deal' },
      { path: '/api/ext/nyx/qe-deals',          auth: true,  description: 'All Qual-EFI underwriting deals (novacor_qe_deals_v1)' },
      { path: '/api/ext/nyx/qe-deals/:name',    auth: true,  description: 'Single QE deal by name (URL-encode spaces)' },
      { path: '/api/ext/nyx/nb/transactions',   auth: true,  description: 'NovaBooks transactions; ?deal_id=, ?vendor= (substring)' },
      { path: '/api/ext/nyx/nb/accounts',       auth: true,  description: 'NovaBooks accounts' },
      { path: '/api/ext/nyx/nb/deals',          auth: true,  description: 'NovaBooks deals' },
      { path: '/api/ext/nyx/nb/vendors',        auth: true,  description: 'NovaBooks vendors' },
      { path: '/api/ext/nyx/nb/mileage',        auth: true,  description: 'NovaBooks mileage log; ?year=YYYY' },
      { path: '/api/ext/nyx/nb/summary',        auth: true,  description: 'NovaBooks YTD summary; ?year=YYYY' },
      { path: '/api/ext/nyx/contractors',       auth: true,  description: 'Contractor roster (nc_contractors)' },
      { path: '/api/ext/nyx/crm',               auth: true,  description: 'CRM contacts (nc_crm_contacts)' },
      { path: '/api/ext/nyx/inventory',         auth: true,  description: 'Inventory items (nc_inventory)' },
      { path: '/api/ext/nyx/tasks',             auth: true,  description: 'Pro-Vision task store; ?status= filter' },
      { path: '/api/ext/nyx/company',           auth: true,  description: 'Company safe fields: ein,formed,agent,bank,insurance,cpa' },
      { path: '/api/ext/nyx/closed-deals',      auth: true,  description: 'Archived deals (status=Archived in nc_active_deals; unified store)' },
      { path: '/api/ext/nyx/weekly-summary',    auth: true,  description: 'Aggregated weekly rollup; ?days=7 (default 7)' },
      { path: '/api/ext/nyx/daily-summary',     auth: true,  description: 'Aggregated daily rollup (days=1 variant)' },
      { path: '/api/ext/nyx/where-am-i-behind', auth: true,  description: 'Overdue tasks, stale leads, expense backlog, deals pending action' },
    ],
  });
});

// ── Task 1: Deals ─────────────────────────────────────────────────────────────

app.get('/api/ext/nyx/deals', requireNyxKey, async (req, res) => {
  try {
    res.json((await nyxKvLoad('nc_active_deals', [])).map(nyxStripDeal));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/deals/:id', requireNyxKey, async (req, res) => {
  try {
    const deals = await nyxKvLoad('nc_active_deals', []);
    const deal = deals.find(d => d.id === req.params.id);
    if (!deal) return res.status(404).json({ error: 'Deal not found' });
    res.json(nyxStripDeal(deal));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/deals/:id/expenses', requireNyxKey, async (req, res) => {
  try {
    const deals = await nyxKvLoad('nc_active_deals', []);
    const deal = deals.find(d => d.id === req.params.id);
    if (!deal) return res.status(404).json({ error: 'Deal not found' });
    res.json((deal.expenses || []).map(({ files, receiptRefs, ...e }) => e));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 2: Qual-EFI deals ────────────────────────────────────────────────────

app.get('/api/ext/nyx/qe-deals', requireNyxKey, async (req, res) => {
  try {
    const deals = await nyxKvLoad('novacor_qe_deals_v1', []);
    res.json(deals.map(d => ({ name: d.name, date: d.date, state: d.state })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/qe-deals/:name', requireNyxKey, async (req, res) => {
  try {
    const name = decodeURIComponent(req.params.name);
    const deals = await nyxKvLoad('novacor_qe_deals_v1', []);
    const deal = deals.find(d => d.name === name);
    if (!deal) return res.status(404).json({ error: 'QE deal not found' });
    res.json({ name: deal.name, date: deal.date, state: deal.state });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 3: NovaBooks proxies (direct DB — no HTTP loopback) ──────────────────

app.get('/api/ext/nyx/nb/transactions', requireNyxKey, async (req, res) => {
  try {
    const { deal_id, vendor } = req.query;
    let sql = 'SELECT * FROM nb_transactions WHERE 1=1';
    const args = [];
    if (deal_id) { sql += ' AND deal_id=?'; args.push(deal_id); }
    if (vendor)  { sql += ' AND LOWER(vendor) LIKE ?'; args.push(`%${vendor.toLowerCase()}%`); }
    sql += ' ORDER BY date DESC, created_at DESC';
    res.json((await db.execute({ sql, args })).rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/nb/accounts', requireNyxKey, async (req, res) => {
  try { res.json((await db.execute('SELECT * FROM nb_accounts ORDER BY created_at ASC')).rows); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/nb/deals', requireNyxKey, async (req, res) => {
  try { res.json((await db.execute('SELECT * FROM nb_deals ORDER BY created_at DESC')).rows); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/nb/vendors', requireNyxKey, async (req, res) => {
  try { res.json((await db.execute('SELECT * FROM nb_vendors ORDER BY name ASC')).rows); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/nb/mileage', requireNyxKey, async (req, res) => {
  try {
    const { year } = req.query;
    const r = await db.execute('SELECT * FROM nb_mileage ORDER BY date DESC');
    let rows = r.rows.map(row => ({ ...row, rate: irsMileageRate(row.date) }));
    if (year) rows = rows.filter(row => nbYearOf(row.date) === String(year));
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/nb/summary', requireNyxKey, async (req, res) => {
  try { res.json(await nyxNbSummary(req.query.year || null)); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 4: Contractors, CRM, Inventory ──────────────────────────────────────

app.get('/api/ext/nyx/contractors', requireNyxKey, async (req, res) => {
  try { res.json(await nyxKvLoad('nc_contractors', [])); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/crm', requireNyxKey, async (req, res) => {
  try { res.json(await nyxKvLoad('nc_crm_contacts', [])); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/inventory', requireNyxKey, async (req, res) => {
  try { res.json(await nyxKvLoad('nc_inventory', [])); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 5: Tasks ─────────────────────────────────────────────────────────────

app.get('/api/ext/nyx/tasks', requireNyxKey, async (req, res) => {
  try {
    const { status } = req.query;
    let sql = "SELECT * FROM tasks WHERE status!='deleted'";
    const args = [];
    if (status) { sql += ' AND status=?'; args.push(status); }
    sql += ' ORDER BY due_date ASC, due_time ASC';
    res.json((await db.execute({ sql, args })).rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 6: Company info (safe fields only) ───────────────────────────────────

app.get('/api/ext/nyx/company', requireNyxKey, async (req, res) => {
  try {
    const info = await nyxKvLoad('nc_info_details', {});
    const { ein = '', formed = '', agent = '', bank = '', insurance = '', cpa = '' } = info;
    res.json({ ein, formed, agent, bank, insurance, cpa });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 7: Closed/Archived deals — unified store ─────────────────────────────
// Reads nc_active_deals and filters to status === 'Archived'.
// The old closed_deals key is no longer the source of truth.

app.get('/api/ext/nyx/closed-deals', requireNyxKey, async (req, res) => {
  try {
    const allDeals = await nyxKvLoad('nc_active_deals', []);
    const deals = allDeals.filter(d => (d.status || '').toLowerCase() === 'archived');
    res.json(deals.map(d => {
      const { photo, photoKey, ...rest } = d;
      return { ...rest, expenses: (rest.expenses || []).map(({ files, receiptRefs, ...e }) => e) };
    }));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 8 + 9: Weekly / Daily Summary ───────────────────────────────────────

app.get('/api/ext/nyx/weekly-summary', requireNyxKey, async (req, res) => {
  try {
    const days = Math.max(1, Math.min(90, parseInt(req.query.days || '7', 10)));
    res.json(await nyxBuildSummary(days));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/ext/nyx/daily-summary', requireNyxKey, async (req, res) => {
  try { res.json(await nyxBuildSummary(1)); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Task 10: Where Am I Behind ────────────────────────────────────────────────

app.get('/api/ext/nyx/where-am-i-behind', requireNyxKey, async (req, res) => {
  try {
    const now = new Date();
    const todayStr = now.toISOString().slice(0, 10);
    const days = Math.max(1, Math.min(90, parseInt(req.query.days || '7', 10)));
    const windowStartStr = new Date(now.getTime() - days * 86400000).toISOString().slice(0, 10);

    // Overdue and pending tasks
    const taskR = await db.execute({ sql: "SELECT * FROM tasks WHERE status='pending'", args: [] });
    const overdueTasks = [], pendingTasks = [];
    for (const t of taskR.rows) {
      if (t.due_date && t.due_date < todayStr) {
        const daysOverdue = Math.floor((Date.parse(todayStr) - Date.parse(t.due_date)) / 86400000);
        overdueTasks.push({ id: t.id, title: t.title, due_date: t.due_date, daysOverdue });
      } else {
        pendingTasks.push({ id: t.id, title: t.title, due_date: t.due_date });
      }
    }

    // Stale-lead check retired with Conversion-Lab (Batch 7) — key kept for shape compatibility.
    const staleLeads = { available: false };

    // Expense backlog — deal expenses with no matching NB transaction (amount ±$0.02, same date)
    const activeDeals = await nyxKvLoad('nc_active_deals', []);
    const txnR = await db.execute({ sql: 'SELECT amount, date FROM nb_transactions', args: [] });
    const txnSet = new Set();
    for (const t of txnR.rows) {
      const nd = nyxNormalizeDate(t.date);
      const base = Math.round(t.amount * 100);
      for (let delta = -2; delta <= 2; delta++) txnSet.add(`${base + delta}|${nd}`);
    }
    const dealsWithUnsentExpenses = [];
    for (const deal of activeDeals) {
      const unsynced = (deal.expenses || []).filter(e => {
        const nd = nyxNormalizeDate(e.date);
        const amt = Math.round(parseFloat(e.amount || 0) * 100);
        return !txnSet.has(`${amt}|${nd}`);
      }).map(({ files, receiptRefs, ...e }) => e);
      if (unsynced.length) dealsWithUnsentExpenses.push({ dealId: deal.id, address: deal.address, unsyncedExpenses: unsynced });
    }

    // Deals pending action — Pending status with no recent NB transaction
    const nbTxnR = await db.execute({ sql: 'SELECT deal_id, date FROM nb_transactions WHERE deal_id IS NOT NULL', args: [] });
    const recentNbDealIds = new Set();
    for (const t of nbTxnR.rows) {
      const nd = nyxNormalizeDate(t.date);
      if (nd && nd >= windowStartStr) recentNbDealIds.add(t.deal_id);
    }
    const nbDealR = await db.execute({ sql: 'SELECT id, address FROM nb_deals', args: [] });
    const addrToNbId = {};
    for (const d of nbDealR.rows) addrToNbId[d.address.toLowerCase().trim()] = d.id;
    const dealsPendingAction = activeDeals
      .filter(d => (d.status || '').toLowerCase().includes('pending'))
      .filter(d => {
        const nbId = addrToNbId[d.address.toLowerCase().trim()];
        return !nbId || !recentNbDealIds.has(nbId);
      })
      .map(d => ({ id: d.id, address: d.address, status: d.status }));

    res.json({
      generatedAt: now.toISOString(),
      overdueTasks,
      pendingTasks,
      staleLeads,
      expenseBacklog: { dealsWithUnsentExpenses },
      dealsPendingAction,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Weekly Turso backup ────────────────────────────────────────

const BACKUP_FOLDER_NAME  = 'Novacor Backups';
const BACKUP_RETAIN_WEEKS = 8;
const BACKUP_RECIPIENT    = 'novacor.icaz@gmail.com';

// Build an OAuth2 client from the tokens the Google OAuth flow actually
// stores (kv key 'google_tokens', the raw googleapis token object). Refreshed
// tokens are merged and persisted so the refresh token stays alive.
async function makeStoredGoogleAuth() {
  const tokens = await getStoredTokens();
  if (!tokens) throw new Error('No Google token stored — re-authenticate via /auth/google');
  const auth = new google.auth.OAuth2(process.env.GOOGLE_CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET);
  auth.setCredentials(tokens);
  auth.on('tokens', async (refreshed) => {
    try { await saveTokens({ ...tokens, ...refreshed }); } catch (e) {
      console.error('[Backup] Failed to persist refreshed Google tokens:', e.message);
    }
  });
  return auth;
}

async function getDriveClient() {
  const auth = await makeStoredGoogleAuth();
  return google.drive({ version: 'v3', auth });
}

async function ensureBackupFolder(drive) {
  const list = await drive.files.list({
    q: `name='${BACKUP_FOLDER_NAME}' and mimeType='application/vnd.google-apps.folder' and trashed=false`,
    fields: 'files(id)',
    spaces: 'drive',
  });
  if (list.data.files.length > 0) return list.data.files[0].id;
  const folder = await drive.files.create({
    requestBody: { name: BACKUP_FOLDER_NAME, mimeType: 'application/vnd.google-apps.folder' },
    fields: 'id',
  });
  return folder.data.id;
}

async function runWeeklyBackup(req) {
  const drive = await getDriveClient();

  // 1. Export kv + the Novabooks SQL tables (+ tasks) as NDJSON.
  // Line 1 is a manifest; kv lines keep the original {key, value} shape;
  // SQL-table lines are {table, row}. A missing table is noted, not fatal.
  const BACKUP_TABLES = ['nb_accounts', 'nb_transactions', 'nb_mileage',
    'nb_vendors', 'nb_tax_payments', 'nb_deals', 'tasks'];
  const jsonSafe = (k, v) => (typeof v === 'bigint' ? Number(v) : v);
  // Page the kv export in bounded chunks keyed on the primary key. A single
  // whole-table SELECT pulls every receipt/deal-photo blob into one Hrana
  // response and exhausts its memory — the Dec 21, 2026 weekly run failed
  // exactly that way (mem_hrana_response) before writing a single line.
  // backup_* keys (in-table snapshots of data already in this export) and
  // platform_session_salt (a server secret) are excluded, mirroring the
  // bulk-load filter in /api/store. Receipts/photos stay in the backup;
  // they just arrive in pieces.
  const KV_PAGE_SIZE = 50;
  const KV_EXCLUDED = ['backup_*', 'platform_session_salt'];
  const kvLines = [];
  let kvCount = 0;
  let lastKey = null;
  for (;;) {
    const page = lastKey === null
      ? await db.execute({
          sql: "SELECT key, value FROM kv WHERE key NOT LIKE 'backup_%' AND key != 'platform_session_salt' ORDER BY key LIMIT ?",
          args: [KV_PAGE_SIZE],
        })
      : await db.execute({
          sql: "SELECT key, value FROM kv WHERE key > ? AND key NOT LIKE 'backup_%' AND key != 'platform_session_salt' ORDER BY key LIMIT ?",
          args: [lastKey, KV_PAGE_SIZE],
        });
    if (!page.rows.length) break;
    for (const r of page.rows) {
      kvLines.push(JSON.stringify({ key: r.key, value: r.value }, jsonSafe));
      kvCount++;
    }
    lastKey = page.rows[page.rows.length - 1].key;
    if (page.rows.length < KV_PAGE_SIZE) break;
  }
  const tableRows = {};
  const tableCounts = {};
  for (const table of BACKUP_TABLES) {
    try {
      const r = await db.execute(`SELECT * FROM ${table}`);
      tableRows[table] = r.rows;
      tableCounts[table] = r.rows.length;
    } catch (e) {
      tableRows[table] = [];
      tableCounts[table] = `error: ${e.message}`;
      console.error(`[Backup] Could not export ${table}:`, e.message);
    }
  }
  const manifest = {
    _manifest: {
      format: 'novacor-backup-ndjson',
      version: 2,
      exportedAt: new Date().toISOString(),
      kvRows: kvCount,
      kvExcluded: KV_EXCLUDED,
      tableCounts,
      note: 'Line 1 manifest; then {key,value} kv lines; then {table,row} SQL lines. kv exported in keyset pages of 50; backup_* snapshots and platform_session_salt excluded.',
    },
  };
  const lines = [JSON.stringify(manifest, jsonSafe), ...kvLines];
  for (const table of BACKUP_TABLES) {
    for (const row of tableRows[table]) lines.push(JSON.stringify({ table, row }, jsonSafe));
  }
  const now = new Date();
  // Arizona MST = UTC-7 always
  const mst = new Date(now.getTime() - 7 * 60 * 60 * 1000);
  const stamp = mst.toISOString().slice(0, 10); // YYYY-MM-DD
  const fileName = `novacor-kv-backup-${stamp}.ndjson`;

  // 2. Ensure backup folder exists and upload file
  const folderId = await ensureBackupFolder(drive);
  const { Readable } = await import('stream');
  const uploaded = await drive.files.create({
    requestBody: { name: fileName, parents: [folderId] },
    // Stream the NDJSON line by line instead of one joined string; the
    // chunk boundaries reproduce lines.join('\n') byte-for-byte.
    media: { mimeType: 'application/x-ndjson', body: Readable.from(lines.map((l, i) => (i === 0 ? l : '\n' + l))) },
    fields: 'id,name,size',
  });
  const fileId = uploaded.data.id;

  console.log(`[Backup] Uploaded ${fileName} (id=${fileId})`);

  // 3. Prune backups older than BACKUP_RETAIN_WEEKS
  const allFiles = await drive.files.list({
    q: `'${folderId}' in parents and trashed=false`,
    fields: 'files(id,name,createdTime)',
    orderBy: 'createdTime',
    spaces: 'drive',
  });
  const files = allFiles.data.files;
  const cutoff = new Date(now.getTime() - BACKUP_RETAIN_WEEKS * 7 * 24 * 60 * 60 * 1000);
  const deleted = [];
  for (const f of files) {
    if (new Date(f.createdTime) < cutoff) {
      await drive.files.delete({ fileId: f.id });
      deleted.push(f.name);
      console.log(`[Backup] Pruned old backup: ${f.name}`);
    }
  }

  // 4. Send summary email
  const tableSummary = Object.entries(tableCounts)
    .map(([t, c]) => `${t}: ${c}`).join(', ');
  const subject = `Novacor Weekly Backup — ${stamp}`;
  const bodyLines = [
    `Weekly Turso backup complete.`,
    ``,
    `File: ${fileName}`,
    `KV rows exported: ${kvCount}`,
    `SQL tables exported: ${tableSummary}`,
    `Google Drive folder: ${BACKUP_FOLDER_NAME}`,
    deleted.length > 0
      ? `Pruned ${deleted.length} old backup(s): ${deleted.join(', ')}`
      : `No old backups pruned (retention window: ${BACKUP_RETAIN_WEEKS} weeks).`,
  ];
  const emailBody = bodyLines.join('\n');

  const gmailAuth = await makeStoredGoogleAuth();
  const gmail = google.gmail({ version: 'v1', auth: gmailAuth });

  const raw = [
    `To: ${BACKUP_RECIPIENT}`,
    `Subject: ${subject}`,
    `Content-Type: text/plain; charset=utf-8`,
    ``,
    emailBody,
  ].join('\r\n');
  const encoded = Buffer.from(raw).toString('base64url');
  await gmail.users.messages.send({ userId: 'me', requestBody: { raw: encoded } });
  console.log(`[Backup] Summary email sent to ${BACKUP_RECIPIENT}`);

  return { fileName, kvCount, tableCounts, deleted };
}

function scheduleWeeklyBackup() {
  function msUntilNextMonday7am() {
    const MST_OFFSET_MS = 7 * 60 * 60 * 1000;
    const now = new Date();
    const nowMSTms = now.getTime() - MST_OFFSET_MS;
    const nowMST = new Date(nowMSTms);
    const day = nowMST.getUTCDay();
    const hour = nowMST.getUTCHours();
    let daysUntil;
    if (day === 1 && hour < 7) { daysUntil = 0; }
    else if (day === 1) { daysUntil = 7; }
    else { daysUntil = (8 - day) % 7; }
    const targetMST = new Date(nowMST);
    targetMST.setUTCDate(targetMST.getUTCDate() + daysUntil);
    targetMST.setUTCHours(7, 0, 0, 0);
    const targetUTC = targetMST.getTime() + MST_OFFSET_MS;
    const ms = targetUTC - now.getTime();
    return Math.max(ms, 60 * 1000);
  }

  function scheduleNext() {
    const ms = msUntilNextMonday7am();
    console.log(`[Backup] Next backup scheduled in ${Math.round(ms / 1000 / 60 / 60)} hours`);
    setTimeout(async () => {
      try {
        await runWeeklyBackup(null);
      } catch (e) {
        console.error('[Backup] runWeeklyBackup failed:', e.message);
        // Send failure notification
        try {
          if (await getStoredTokens()) {
            const gmailAuth = await makeStoredGoogleAuth();
            const gmail = google.gmail({ version: 'v1', auth: gmailAuth });
            const now = new Date();
            const mst = new Date(now.getTime() - 7 * 60 * 60 * 1000);
            const stamp = mst.toISOString().slice(0, 10);
            const raw = [
              `To: ${BACKUP_RECIPIENT}`,
              `Subject: Novacor Backup FAILED — ${stamp}`,
              `Content-Type: text/plain; charset=utf-8`,
              ``,
              `The weekly Turso backup failed with the following error:\n\n${e.message}`,
            ].join('\r\n');
            const encoded = Buffer.from(raw).toString('base64url');
            await gmail.users.messages.send({ userId: 'me', requestBody: { raw: encoded } });
          }
        } catch (mailErr) {
          console.error('[Backup] Failed to send failure email:', mailErr.message);
        }
      }
      scheduleNext();
    }, ms);
  }

  scheduleNext();
}

// ── Manual backup endpoint ────────────────────────────────────────────────────
app.post('/api/backup/run-now', requireAuth, async (req, res) => {
  try {
    const result = await runWeeklyBackup(req);
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error('[Backup] Manual run failed:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server running on port', PORT));
