'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server');
const { Authenticator } = require('./authenticator');
const P = require('../lib/protocol');

let app;
let origin;

class Client {
  constructor(name) {
    this.name = name;
    this.cookie = '';
    this.auth = new Authenticator({ rpId: 'localhost', origin });
  }
  async request(method, path, { json, form, headers = {} } = {}) {
    const h = { Origin: origin, ...headers };
    let body;
    if (json !== undefined) {
      h['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    } else if (form !== undefined) {
      h['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    if (this.cookie) h.Cookie = this.cookie;
    const res = await fetch(origin + path, { method, headers: h, body, redirect: 'manual' });
    const set = res.headers.get('set-cookie');
    if (set) this.cookie = set.split(';')[0];
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      /* html */
    }
    return { status: res.status, text, data, location: res.headers.get('location') };
  }
  post(path, json) {
    return this.request('POST', path, { json });
  }
  async register(extra) {
    const start = await this.post('/api/register/start', {});
    return this.post('/api/register/finish', this.auth.registration(start.data.nonce, this.name, extra));
  }
  async login() {
    const start = await this.post('/api/login/start', {});
    return this.post('/api/login/finish', this.auth.sign({ v: 1, type: 'login', nonce: start.data.nonce, origin }));
  }
  vouchStatement(subject, note) {
    const s = { v: 1, type: 'vouch', issuer: this.auth.id, subject: subject.auth.id, issued_at: new Date().toISOString() };
    if (note) s.note = note;
    return s;
  }
  vouch(subject, note) {
    return this.post('/api/vouch', this.auth.sign(this.vouchStatement(subject, note)));
  }
  revoke(vouchId) {
    return this.post('/api/revoke', this.auth.sign({ v: 1, type: 'revoke', issuer: this.auth.id, vouch: vouchId, issued_at: new Date().toISOString() }));
  }
  newThread(title = 'Hello', body = 'First post') {
    return this.request('POST', '/t/new', { form: { title, body } });
  }
}

let alice, bob, carol, mallory;
let aliceBobVouch;

before(async () => {
  app = createApp({ dbPath: ':memory:', setupToken: 'let-me-in', rpId: 'localhost', repoUrl: 'https://github.com/example/weirdcorner' });
  await new Promise((resolve) => app.server.listen(0, resolve));
  origin = `http://localhost:${app.server.address().port}`;
  app.config.origin = origin;
  alice = new Client('alice');
  bob = new Client('bob');
  carol = new Client('carol');
  mallory = new Client('mallory');
});

after(() => {
  app.server.close();
  app.db.close();
});

test('first member needs the setup token and becomes a founding member', async () => {
  const denied = await alice.register({ setup_token: 'wrong' });
  assert.equal(denied.status, 403);
  const ok = await alice.register({ setup_token: 'let-me-in' });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.root, true);
  assert.equal(ok.data.id, alice.auth.id);
  const posted = await alice.newThread('Welcome', 'Hello, internet friends.');
  assert.equal(posted.status, 303);
  assert.equal(posted.location, '/t/1');
});

test('newcomers can join and read but not post', async () => {
  for (const c of [bob, carol, mallory]) {
    const r = await c.register();
    assert.equal(r.status, 200);
    assert.equal(r.data.root, false);
  }
  assert.equal((await bob.request('GET', '/t/1')).status, 200);
  assert.equal((await bob.newThread()).status, 403);
  assert.equal((await bob.request('POST', '/t/1/reply', { form: { body: 'hi' } })).status, 403);
  const home = await bob.request('GET', '/');
  assert.match(home.text, /You can read, but not post yet/);
  assert.ok(home.text.includes(`/vouch/${bob.auth.id}`));
});

test('duplicate names and passkeys are refused', async () => {
  const dupName = new Client('ALICE');
  assert.equal((await dupName.register()).status, 409);
  const again = await bob.register();
  assert.equal(again.status, 409);
});

test('an unvouched member cannot vouch', async () => {
  assert.equal((await bob.vouch(carol)).status, 403);
});

test('a vouch from a member lets the newcomer post, and trust chains', async () => {
  const v = await alice.vouch(bob, 'Met at the meetup');
  assert.equal(v.status, 200);
  aliceBobVouch = v.data.id;
  assert.equal((await bob.request('POST', '/t/1/reply', { form: { body: 'Thanks for the vouch' } })).status, 303);
  assert.equal((await alice.vouch(bob)).status, 409);

  assert.equal((await bob.vouch(carol)).status, 200);
  assert.equal((await carol.newThread('Carol here', 'hi')).status, 303);

  const trust = app.getState().trust;
  assert.deepEqual(trust.get(alice.auth.id), { hops: 0, via: null });
  assert.deepEqual(trust.get(bob.auth.id), { hops: 1, via: alice.auth.id });
  assert.deepEqual(trust.get(carol.auth.id), { hops: 2, via: bob.auth.id });
  assert.equal(trust.has(mallory.auth.id), false);

  const profile = await carol.request('GET', '/u/bob');
  assert.match(profile.text, /Met at the meetup/);
});

test('forged, tampered and mis-signed vouches are rejected', async () => {
  // Signed by mallory's key but claiming to be from alice, sent on alice's session.
  const forged = mallory.auth.sign(alice.vouchStatement(mallory));
  assert.equal((await alice.post('/api/vouch', forged)).status, 400);

  // Statement changed after signing.
  const signed = alice.auth.sign(alice.vouchStatement(carol));
  const tampered = { ...signed, statement: signed.statement.replace(carol.auth.id, mallory.auth.id) };
  assert.equal((await alice.post('/api/vouch', tampered)).status, 400);

  // Properly signed by bob, but submitted on alice's session.
  assert.equal((await alice.post('/api/vouch', bob.auth.sign(bob.vouchStatement(mallory)))).status, 400);

  // No user verification (biometric/PIN) flag.
  const noUv = alice.auth.sign(alice.vouchStatement(mallory), { flags: 0x01 });
  assert.equal((await alice.post('/api/vouch', noUv)).status, 400);

  // Signed for a different site.
  const other = new Authenticator({ rpId: 'evil.example', origin: 'https://evil.example' });
  other.privateKey = alice.auth.privateKey;
  assert.equal((await alice.post('/api/vouch', other.sign(alice.vouchStatement(mallory)))).status, 400);

  // Stale timestamp.
  const old = { ...alice.vouchStatement(mallory), issued_at: '2020-01-01T00:00:00.000Z' };
  assert.equal((await alice.post('/api/vouch', alice.auth.sign(old))).status, 400);

  // Self-vouch.
  const self = { v: 1, type: 'vouch', issuer: alice.auth.id, subject: alice.auth.id, issued_at: new Date().toISOString() };
  assert.equal((await alice.post('/api/vouch', alice.auth.sign(self))).status, 400);

  assert.equal(app.getState().trust.has(mallory.auth.id), false);
});

test('login works with a fresh nonce and refuses replays and wrong keys', async () => {
  const fresh = new Client('alice');
  fresh.auth = alice.auth;
  const start = await fresh.post('/api/login/start', {});
  const signed = alice.auth.sign({ v: 1, type: 'login', nonce: start.data.nonce, origin });
  assert.equal((await fresh.post('/api/login/finish', signed)).status, 200);
  assert.equal((await fresh.newThread('Second device', 'works')).status, 303);

  const replay = new Client('x');
  assert.equal((await replay.post('/api/login/finish', signed)).status, 400);

  // mallory signs a login but presents alice's credential ID.
  const s2 = await replay.post('/api/login/start', {});
  const bad = mallory.auth.sign({ v: 1, type: 'login', nonce: s2.data.nonce, origin });
  bad.credential_id = alice.auth.credentialId;
  assert.equal((await replay.post('/api/login/finish', bad)).status, 400);

  // A signed vouch cannot be used as a login.
  const asLogin = alice.auth.sign(alice.vouchStatement(mallory));
  assert.equal((await replay.post('/api/login/finish', asLogin)).status, 400);
  assert.equal(replay.cookie, '');
});

test('cross-site POSTs are blocked', async () => {
  const r = await alice.request('POST', '/t/new', { form: { title: 'x', body: 'y' }, headers: { Origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
});

test('the public feed verifies independently and detects tampering', async () => {
  const feed = (await new Client('anon').request('GET', '/.well-known/3338/feed.json')).data;
  assert.equal(feed.spec, '3338/1');
  assert.deepEqual(feed.roots, [alice.auth.id]);
  const result = P.verifyFeed(feed);
  assert.deepEqual(result.errors, []);
  assert.equal(result.active.length, 2);

  const broken = structuredClone(feed);
  broken.vouches[0].statement = broken.vouches[0].statement.replace(bob.auth.id, mallory.auth.id);
  const bad = P.verifyFeed(broken);
  assert.equal(bad.errors.length, 1);
  assert.equal(bad.active.length, 1);

  const swapped = structuredClone(feed);
  swapped.keys[alice.auth.id] = P.b64u.enc(mallory.auth.spki);
  assert.ok(P.verifyFeed(swapped).errors.length >= 1);
});

test('withdrawing a vouch cuts off everyone downstream', async () => {
  assert.equal((await bob.revoke(aliceBobVouch)).status, 403); // only the issuer can withdraw
  assert.equal((await alice.revoke(aliceBobVouch)).status, 200);
  assert.equal((await alice.revoke(aliceBobVouch)).status, 409);
  assert.equal((await bob.newThread()).status, 403);
  assert.equal((await carol.newThread()).status, 403);

  const feed = app.feed();
  const result = P.verifyFeed(feed);
  assert.deepEqual(result.errors, []);
  assert.equal(result.revoked.length, 1);
  assert.equal(result.active.length, 1);
});

test('banning removes access downstream and counts against the voucher', async () => {
  const v = await alice.vouch(bob);
  assert.equal(v.status, 200);
  assert.equal((await carol.newThread('Back', 'again')).status, 303);

  assert.equal((await bob.request('POST', '/admin/ban', { form: { id: carol.auth.id, banned: '1' } })).status, 403);
  assert.equal((await alice.request('POST', '/admin/ban', { form: { id: bob.auth.id, banned: '1' } })).status, 303);
  assert.equal((await bob.newThread()).status, 403);
  assert.equal((await carol.newThread()).status, 403);
  assert.equal(app.getState().strikes.get(alice.auth.id), 1);
  assert.match((await alice.request('GET', '/u/alice')).text, /1 person they vouched for has been banned/);

  // A second strike reaches the limit and alice can no longer vouch.
  assert.equal((await alice.vouch(mallory)).status, 200);
  assert.equal((await alice.request('POST', '/admin/ban', { form: { id: mallory.auth.id, banned: '1' } })).status, 303);
  assert.equal((await alice.vouch(carol)).status, 403);

  // Lifting a ban restores the chain.
  assert.equal((await alice.request('POST', '/admin/ban', { form: { id: bob.auth.id, banned: '0' } })).status, 303);
  assert.equal((await carol.newThread('Restored', 'ok')).status, 303);
});

test('moderators can remove posts and user text is escaped', async () => {
  const t = await carol.newThread('<script>alert(1)</script>', '<img src=x onerror=alert(1)>');
  const page = await carol.request('GET', t.location);
  assert.ok(!page.text.includes('<script>alert(1)</script>'));
  assert.ok(!page.text.includes('<img src=x'));
  assert.ok(page.text.includes('&lt;img src=x onerror=alert(1)&gt;'));

  const postId = app.db.get('SELECT id FROM posts ORDER BY id DESC LIMIT 1').id;
  assert.equal((await carol.request('POST', '/admin/remove-post', { form: { post: String(postId) } })).status, 403);
  assert.equal((await alice.request('POST', '/admin/remove-post', { form: { post: String(postId) } })).status, 303);
  assert.match((await carol.request('GET', t.location)).text, /removed by a moderator/);
});

test('pages render for signed-out visitors', async () => {
  const anon = new Client('anon');
  for (const path of ['/', '/members', '/join', '/login', '/u/alice', `/vouch/${carol.auth.id}`, '/static/app.js', '/static/style.css', '/healthz']) {
    assert.equal((await anon.request('GET', path)).status, 200, path);
  }
  assert.match((await anon.request('GET', '/')).text, /href="https:\/\/github\.com\/example\/weirdcorner" rel="noopener">Source on GitHub/);
  assert.equal((await anon.request('GET', '/nope')).status, 404);
  assert.equal((await anon.newThread()).status, 401);
});
