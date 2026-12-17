'use strict';
// Weird Corner: a forum built on the 3338 protocol.
// Trust service + forum in one zero-dependency Node server.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const P = require('./lib/protocol');
const { computeTrust } = require('./lib/trust');
const { openDb } = require('./lib/db');
const V = require('./lib/views');

const HANDLE_RE = /^[A-Za-z0-9_]{3,20}$/;
const NONCE_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 10 * 60 * 1000;
const MAX_BODY_BYTES = 64 * 1024;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function createApp(overrides = {}) {
  const port = Number(process.env.PORT || 3000);
  const config = {
    port,
    origin: process.env.ORIGIN || `http://localhost:${port}`,
    rpId: process.env.RP_ID || '',
    siteName: process.env.SITE_NAME || 'weirdcorner',
    dbPath: process.env.DB_PATH || path.join(__dirname, 'data', 'forum.db'),
    setupToken: process.env.SETUP_TOKEN || '',
    strikeLimit: Number(process.env.STRIKE_LIMIT || 2),
    repoUrl: process.env.REPO_URL || '',
    ...overrides,
  };
  const db = openDb(config.dbPath);
  const origin = () => new URL(config.origin).origin;
  const rpId = () => config.rpId || new URL(config.origin).hostname;
  const verifyOpts = (member) => ({ spki: P.b64u.dec(member.spki), rpId: rpId(), origins: [origin()] });

  // ---- derived state (members, trust graph, strikes), rebuilt after any change ----
  let cached = null;
  const invalidate = () => {
    cached = null;
  };
  function getState() {
    if (cached) return cached;
    const rows = db.all('SELECT * FROM members');
    const members = new Map(rows.map((m) => [m.id, m]));
    const active = db.all('SELECT id, issuer, subject FROM vouches WHERE revoked = 0');
    const trust = computeTrust({
      roots: rows.filter((m) => m.is_root).map((m) => m.id),
      vouches: active,
      excluded: new Set(rows.filter((m) => m.banned).map((m) => m.id)),
    });
    const strikes = new Map();
    for (const v of active) {
      const subject = members.get(v.subject);
      if (subject && subject.banned) strikes.set(v.issuer, (strikes.get(v.issuer) || 0) + 1);
    }
    cached = { members, trust, strikes };
    return cached;
  }

  // ---- small helpers ----
  const now = () => Date.now();
  const iso = () => new Date().toISOString();
  const randomToken = () => crypto.randomBytes(32).toString('base64url');
  const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

  function newNonce(kind) {
    db.run('DELETE FROM nonces WHERE expires < ?', now());
    const nonce = randomToken();
    db.run('INSERT INTO nonces (nonce, kind, expires) VALUES (?, ?, ?)', nonce, kind, now() + NONCE_TTL_MS);
    return nonce;
  }
  function useNonce(nonce, kind) {
    if (typeof nonce !== 'string') throw new HttpError(400, 'Missing nonce');
    const row = db.get('SELECT * FROM nonces WHERE nonce = ?', nonce);
    db.run('DELETE FROM nonces WHERE nonce = ?', nonce);
    if (!row || row.kind !== kind || row.expires < now()) throw new HttpError(400, 'Expired or unknown nonce. Try again.');
  }

  function startSession(res, memberId) {
    const token = randomToken();
    db.run('DELETE FROM sessions WHERE expires < ?', now());
    db.run('INSERT INTO sessions (token_hash, member_id, expires) VALUES (?, ?, ?)', hashToken(token), memberId, now() + SESSION_TTL_MS);
    const secure = origin().startsWith('https:') ? '; Secure' : '';
    res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_MS / 1000}${secure}`);
  }
  function sessionToken(req) {
    const match = /(?:^|;\s*)sid=([A-Za-z0-9_-]+)/.exec(req.headers.cookie || '');
    return match ? match[1] : null;
  }
  function sessionMember(req) {
    const token = sessionToken(req);
    if (!token) return null;
    const row = db.get('SELECT member_id, expires FROM sessions WHERE token_hash = ?', hashToken(token));
    if (!row || row.expires < now()) return null;
    return getState().members.get(row.member_id) || null;
  }

  function sameOrigin(req) {
    const header = req.headers.origin;
    if (header) return header === origin();
    const referer = req.headers.referer;
    return Boolean(referer) && referer.startsWith(`${origin()}/`);
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, 'Request too large');
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString('utf8');
    const type = (req.headers['content-type'] || '').split(';')[0].trim();
    if (type === 'application/json') {
      try {
        const parsed = JSON.parse(raw || '{}');
        if (parsed && typeof parsed === 'object') return parsed;
      } catch {
        /* fall through */
      }
      throw new HttpError(400, 'Invalid JSON');
    }
    if (type === 'application/x-www-form-urlencoded') return Object.fromEntries(new URLSearchParams(raw));
    throw new HttpError(415, 'Unsupported content type');
  }

  const SECURITY_HEADERS = {
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
  };
  function send(res, status, type, body, extra = {}) {
    res.writeHead(status, { 'Content-Type': type, ...SECURITY_HEADERS, ...extra });
    res.end(body);
  }
  const html = (res, status, body) => send(res, status, 'text/html; charset=utf-8', body);
  const json = (res, status, body, extra) => send(res, status, 'application/json; charset=utf-8', JSON.stringify(body), extra);
  const redirect = (res, location) => send(res, 303, 'text/plain; charset=utf-8', 'See other', { Location: location });

  function requirePoster(ctx) {
    if (!ctx.member) throw new HttpError(401, 'Sign in first.');
    if (!ctx.canPost) throw new HttpError(403, 'Only vouched members can post.');
  }
  function requireRoot(ctx) {
    if (!ctx.member || !ctx.member.is_root || ctx.member.banned) throw new HttpError(403, 'Founding members only.');
  }
  function cleanText(value, max, what) {
    const text = typeof value === 'string' ? value.replace(/\r\n/g, '\n').trim() : '';
    if (!text) throw new HttpError(400, `${what} is required.`);
    if (text.length > max) throw new HttpError(400, `${what} is too long.`);
    return text;
  }
  function checkFresh(issuedAt) {
    if (Math.abs(Date.parse(issuedAt) - now()) > CLOCK_SKEW_MS) throw new HttpError(400, 'Statement timestamp is too far from the current time.');
  }
  function verified(envelope, member) {
    try {
      return P.verifyEnvelope(envelope, verifyOpts(member));
    } catch (err) {
      throw new HttpError(400, `Signature check failed: ${err.message}`);
    }
  }

  // ---- API handlers ----
  const api = {
    'POST /api/register/start': async (ctx) => {
      json(ctx.res, 200, { nonce: newNonce('register'), user_id: crypto.randomBytes(16).toString('base64url') });
    },

    'POST /api/register/finish': async (ctx) => {
      const b = ctx.body;
      useNonce(b.nonce, 'register');
      const handle = typeof b.handle === 'string' ? b.handle.trim() : '';
      if (!HANDLE_RE.test(handle)) throw new HttpError(400, 'Name must be 3–20 letters, numbers or underscores.');
      let spki;
      try {
        P.checkClientData(P.b64u.dec(b.client_data_json), { type: 'webauthn.create', challenge: b.nonce, origins: [origin()] });
        if (b.authenticator_data) P.checkAuthenticatorData(P.b64u.dec(b.authenticator_data), rpId());
        spki = P.b64u.dec(b.public_key);
        P.importKey(spki);
        P.b64u.dec(b.credential_id);
      } catch (err) {
        throw new HttpError(400, `Passkey registration failed: ${err.message}`);
      }
      const id = P.keyId(spki);
      if (db.get('SELECT 1 AS x FROM members WHERE id = ? OR cred_id = ?', id, b.credential_id)) {
        throw new HttpError(409, 'This passkey is already registered. Sign in instead.');
      }
      if (db.get('SELECT 1 AS x FROM members WHERE handle = ? COLLATE NOCASE', handle)) {
        throw new HttpError(409, 'That name is taken.');
      }
      const first = db.get('SELECT COUNT(*) AS n FROM members').n === 0;
      if (first && config.setupToken) {
        const given = Buffer.from(String(b.setup_token || ''));
        const expected = Buffer.from(config.setupToken);
        if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
          throw new HttpError(403, 'Wrong setup token.');
        }
      }
      db.run(
        'INSERT INTO members (id, handle, spki, cred_id, created_at, is_root) VALUES (?, ?, ?, ?, ?, ?)',
        id, handle, P.b64u.enc(spki), b.credential_id, iso(), first ? 1 : 0
      );
      invalidate();
      startSession(ctx.res, id);
      json(ctx.res, 200, { ok: true, id, handle, root: first });
    },

    'POST /api/login/start': async (ctx) => {
      json(ctx.res, 200, { nonce: newNonce('login') });
    },

    'POST /api/login/finish': async (ctx) => {
      const b = ctx.body;
      const member = typeof b.credential_id === 'string' ? db.get('SELECT * FROM members WHERE cred_id = ?', b.credential_id) : null;
      if (!member) throw new HttpError(404, 'No account uses this passkey. Join first.');
      const { statement } = verified(b, member);
      if (statement.type !== 'login') throw new HttpError(400, 'Not a login statement.');
      if (statement.origin !== origin()) throw new HttpError(400, 'Login was signed for a different site.');
      useNonce(statement.nonce, 'login');
      startSession(ctx.res, member.id);
      json(ctx.res, 200, { ok: true, id: member.id, handle: member.handle });
    },

    'POST /api/logout': async (ctx) => {
      const token = sessionToken(ctx.req);
      if (token) db.run('DELETE FROM sessions WHERE token_hash = ?', hashToken(token));
      json(ctx.res, 200, { ok: true }, { 'Set-Cookie': 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' });
    },

    'POST /api/vouch': async (ctx) => {
      if (!ctx.member) throw new HttpError(401, 'Sign in first.');
      if (!ctx.canPost) throw new HttpError(403, 'Only vouched members can vouch for others.');
      if (!ctx.canVouch) throw new HttpError(403, 'Too many people you vouched for have been banned.');
      const { statement, id } = verified(ctx.body, ctx.member);
      if (statement.type !== 'vouch') throw new HttpError(400, 'Not a vouch statement.');
      if (statement.issuer !== ctx.member.id) throw new HttpError(400, 'Issuer does not match the signed-in member.');
      checkFresh(statement.issued_at);
      const subject = ctx.state.members.get(statement.subject);
      if (!subject) throw new HttpError(404, 'That person has not joined yet.');
      if (subject.banned) throw new HttpError(403, 'That account is banned.');
      if (db.get('SELECT 1 AS x FROM vouches WHERE id = ?', id)) throw new HttpError(409, 'This vouch was already recorded.');
      if (db.get('SELECT 1 AS x FROM vouches WHERE issuer = ? AND subject = ? AND revoked = 0', ctx.member.id, subject.id)) {
        throw new HttpError(409, 'You have already vouched for this person.');
      }
      const p = ctx.body.proof;
      db.run(
        `INSERT INTO vouches (id, issuer, subject, note, issued_at, statement, authenticator_data, client_data_json, signature)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, statement.issuer, statement.subject, statement.note || '', statement.issued_at,
        ctx.body.statement, p.authenticator_data, p.client_data_json, p.signature
      );
      invalidate();
      json(ctx.res, 200, { ok: true, id });
    },

    'POST /api/revoke': async (ctx) => {
      if (!ctx.member) throw new HttpError(401, 'Sign in first.');
      const { statement, id } = verified(ctx.body, ctx.member);
      if (statement.type !== 'revoke') throw new HttpError(400, 'Not a revocation statement.');
      if (statement.issuer !== ctx.member.id) throw new HttpError(400, 'Issuer does not match the signed-in member.');
      checkFresh(statement.issued_at);
      const vouch = db.get('SELECT * FROM vouches WHERE id = ?', statement.vouch);
      if (!vouch) throw new HttpError(404, 'Unknown vouch.');
      if (vouch.issuer !== ctx.member.id) throw new HttpError(403, 'Only the person who vouched can withdraw it.');
      if (vouch.revoked) throw new HttpError(409, 'Already withdrawn.');
      const p = ctx.body.proof;
      db.run(
        `INSERT INTO revocations (id, vouch_id, issuer, issued_at, statement, authenticator_data, client_data_json, signature)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        id, vouch.id, statement.issuer, statement.issued_at, ctx.body.statement, p.authenticator_data, p.client_data_json, p.signature
      );
      db.run('UPDATE vouches SET revoked = 1 WHERE id = ?', vouch.id);
      invalidate();
      json(ctx.res, 200, { ok: true });
    },
  };

  // ---- pages and form posts ----
  function feed() {
    const state = getState();
    const proof = (r) => ({ authenticator_data: r.authenticator_data, client_data_json: r.client_data_json, signature: r.signature });
    const vouches = db.all('SELECT * FROM vouches ORDER BY issued_at, id');
    const revocations = db.all('SELECT * FROM revocations ORDER BY issued_at, id');
    const keys = {};
    for (const v of vouches) {
      const m = state.members.get(v.issuer);
      if (m) keys[m.id] = m.spki;
    }
    return {
      spec: '3338/1',
      rp_id: rpId(),
      origin: origin(),
      generated_at: iso(),
      roots: [...state.members.values()].filter((m) => m.is_root).map((m) => m.id),
      keys,
      vouches: vouches.map((v) => ({ statement: v.statement, proof: proof(v) })),
      revocations: revocations.map((r) => ({ statement: r.statement, proof: proof(r) })),
    };
  }

  async function route(ctx) {
    const { req, res, url } = ctx;
    const p = url.pathname;
    const key = `${req.method} ${p}`;
    let m;

    if (api[key]) return api[key](ctx);

    if (req.method === 'GET') {
      if (p === '/') {
        const threads = db.all(
          `SELECT t.*, (SELECT COUNT(*) FROM posts WHERE thread_id = t.id) - 1 AS replies
           FROM threads t ORDER BY t.last_post_at DESC LIMIT 200`
        );
        return html(res, 200, V.home(ctx, threads));
      }
      if ((m = /^\/t\/(\d+)$/.exec(p))) {
        const t = db.get('SELECT * FROM threads WHERE id = ?', Number(m[1]));
        if (!t) throw new HttpError(404, 'Thread not found.');
        return html(res, 200, V.thread(ctx, t, db.all('SELECT * FROM posts WHERE thread_id = ? ORDER BY id', t.id)));
      }
      if (p === '/members') return html(res, 200, V.members(ctx));
      if ((m = /^\/u\/([A-Za-z0-9_]{3,20})$/.exec(p))) {
        const member = db.get('SELECT * FROM members WHERE handle = ? COLLATE NOCASE', m[1]);
        if (!member) throw new HttpError(404, 'No such member.');
        return html(res, 200, V.profile(ctx, member, {
          received: db.all('SELECT * FROM vouches WHERE subject = ? AND revoked = 0 ORDER BY issued_at', member.id),
          given: db.all('SELECT * FROM vouches WHERE issuer = ? AND revoked = 0 ORDER BY issued_at', member.id),
        }));
      }
      if ((m = /^\/vouch\/([A-Za-z0-9_-]{43})$/.exec(p))) {
        const subject = ctx.state.members.get(m[1]);
        if (!subject) throw new HttpError(404, 'Nobody has joined with that key yet.');
        const already = ctx.member
          ? Boolean(db.get('SELECT 1 AS x FROM vouches WHERE issuer = ? AND subject = ? AND revoked = 0', ctx.member.id, subject.id))
          : false;
        return html(res, 200, V.vouchPage(ctx, subject, already));
      }
      if (p === '/join') {
        const empty = db.get('SELECT COUNT(*) AS n FROM members').n === 0;
        return html(res, 200, V.join(ctx, { needsSetupToken: empty && Boolean(config.setupToken) }));
      }
      if (p === '/login') return html(res, 200, V.login(ctx));
      if (p === '/.well-known/3338/feed.json') {
        return json(res, 200, feed(), { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-cache' });
      }
      if (p === '/healthz') return send(res, 200, 'text/plain; charset=utf-8', 'ok');
      if (p === '/favicon.ico') return send(res, 204, 'image/x-icon', '');
      if (p === '/static/app.js' || p === '/static/style.css') {
        const file = path.join(__dirname, 'public', path.basename(p));
        const type = p.endsWith('.js') ? 'text/javascript; charset=utf-8' : 'text/css; charset=utf-8';
        return send(res, 200, type, fs.readFileSync(file), { 'Cache-Control': 'no-cache' });
      }
    }

    if (req.method === 'POST') {
      if (p === '/t/new') {
        requirePoster(ctx);
        const title = cleanText(ctx.body.title, 120, 'Title');
        const body = cleanText(ctx.body.body, 10000, 'Post');
        const at = iso();
        const info = db.run('INSERT INTO threads (title, author, created_at, last_post_at) VALUES (?, ?, ?, ?)', title, ctx.member.id, at, at);
        const threadId = Number(info.lastInsertRowid);
        db.run('INSERT INTO posts (thread_id, author, body, created_at) VALUES (?, ?, ?, ?)', threadId, ctx.member.id, body, at);
        return redirect(res, `/t/${threadId}`);
      }
      if ((m = /^\/t\/(\d+)\/reply$/.exec(p))) {
        requirePoster(ctx);
        const t = db.get('SELECT id FROM threads WHERE id = ?', Number(m[1]));
        if (!t) throw new HttpError(404, 'Thread not found.');
        const body = cleanText(ctx.body.body, 10000, 'Reply');
        const at = iso();
        const info = db.run('INSERT INTO posts (thread_id, author, body, created_at) VALUES (?, ?, ?, ?)', t.id, ctx.member.id, body, at);
        db.run('UPDATE threads SET last_post_at = ? WHERE id = ?', at, t.id);
        return redirect(res, `/t/${t.id}#p${Number(info.lastInsertRowid)}`);
      }
      if (p === '/admin/ban') {
        requireRoot(ctx);
        const target = ctx.state.members.get(String(ctx.body.id || ''));
        if (!target) throw new HttpError(404, 'No such member.');
        if (target.id === ctx.member.id) throw new HttpError(400, 'You cannot ban yourself.');
        db.run('UPDATE members SET banned = ? WHERE id = ?', ctx.body.banned === '1' ? 1 : 0, target.id);
        invalidate();
        return redirect(res, `/u/${target.handle}`);
      }
      if (p === '/admin/remove-post') {
        requireRoot(ctx);
        const post = db.get('SELECT * FROM posts WHERE id = ?', Number(ctx.body.post));
        if (!post) throw new HttpError(404, 'No such post.');
        db.run('UPDATE posts SET removed = 1 WHERE id = ?', post.id);
        return redirect(res, `/t/${post.thread_id}#p${post.id}`);
      }
    }

    throw new HttpError(404, 'Not found.');
  }

  async function handle(req, res) {
    const url = new URL(req.url, origin());
    const ctx = { req, res, url, config: { ...config, origin: origin() }, rpId: rpId(), member: null, state: getState(), canPost: false, canVouch: false, body: {} };
    const wantsJson = url.pathname.startsWith('/api/');
    try {
      ctx.member = sessionMember(req);
      ctx.state = getState();
      ctx.canPost = Boolean(ctx.member && !ctx.member.banned && ctx.state.trust.has(ctx.member.id));
      ctx.canVouch = ctx.canPost && (ctx.state.strikes.get(ctx.member.id) || 0) < config.strikeLimit;
      if (req.method === 'POST') {
        if (!sameOrigin(req)) throw new HttpError(403, 'Cross-site request blocked.');
        ctx.body = await readBody(req);
      } else if (req.method !== 'GET' && req.method !== 'HEAD') {
        throw new HttpError(405, 'Method not allowed.');
      }
      await route(ctx);
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      const message = err instanceof HttpError ? err.message : 'Something went wrong.';
      if (status === 500) console.error(err);
      if (res.headersSent) return res.end();
      if (wantsJson) return json(res, status, { error: message });
      try {
        html(res, status, V.error(ctx, status, message));
      } catch {
        send(res, status, 'text/plain; charset=utf-8', message);
      }
    }
  }

  const server = http.createServer(handle);
  return { server, db, config, feed, getState };
}

if (require.main === module) {
  const app = createApp();
  app.server.listen(app.config.port, () => {
    console.log(`${app.config.siteName} listening on port ${app.config.port}`);
    console.log(`Public origin: ${new URL(app.config.origin).origin} (set ORIGIN to your real https address in production)`);
  });
}

module.exports = { createApp };
