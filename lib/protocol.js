'use strict';
// 3338 protocol v1: statement format and verification.
// Pure functions, Node built-ins only. See SPEC.md.

const crypto = require('node:crypto');

const B64U_RE = /^[A-Za-z0-9_-]+$/;
const ID_RE = /^[A-Za-z0-9_-]{43}$/; // base64url(SHA-256(...)) without padding
const MAX_STATEMENT_BYTES = 2048;
const MAX_NOTE_CHARS = 280;

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

const b64u = {
  enc: (buf) => Buffer.from(buf).toString('base64url'),
  dec: (str) => {
    if (typeof str !== 'string' || !B64U_RE.test(str)) throw new Error('invalid base64url');
    return Buffer.from(str, 'base64url');
  },
};

/** Import a public key from SubjectPublicKeyInfo DER and check it is an allowed type. */
function importKey(spki) {
  let key;
  try {
    key = crypto.createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
  } catch {
    throw new Error('unreadable public key');
  }
  const type = key.asymmetricKeyType;
  if (type === 'ec') {
    if (key.asymmetricKeyDetails.namedCurve !== 'prime256v1') throw new Error('unsupported curve');
  } else if (type === 'rsa') {
    if (key.asymmetricKeyDetails.modulusLength < 2048) throw new Error('RSA key too short');
  } else if (type !== 'ed25519') {
    throw new Error('unsupported key type');
  }
  return key;
}

/** A member's ID is the hash of their public key, so it cannot be reassigned. */
function keyId(spki) {
  return b64u.enc(sha256(Buffer.from(spki)));
}

/** A statement's ID is the hash of its exact bytes. */
function statementId(text) {
  return b64u.enc(sha256(Buffer.from(text, 'utf8')));
}

function isIsoDate(value) {
  return typeof value === 'string' && value.length <= 40 && !Number.isNaN(Date.parse(value));
}

/** Parse and validate a statement (a JSON text). Throws on anything malformed. */
function parseStatement(text) {
  if (typeof text !== 'string') throw new Error('statement must be a string');
  if (Buffer.byteLength(text, 'utf8') > MAX_STATEMENT_BYTES) throw new Error('statement too large');
  let s;
  try {
    s = JSON.parse(text);
  } catch {
    throw new Error('statement is not JSON');
  }
  if (s === null || typeof s !== 'object' || Array.isArray(s)) throw new Error('statement must be an object');
  if (s.v !== 1) throw new Error('unsupported statement version');
  switch (s.type) {
    case 'vouch':
      if (!ID_RE.test(s.issuer)) throw new Error('bad issuer');
      if (!ID_RE.test(s.subject)) throw new Error('bad subject');
      if (s.issuer === s.subject) throw new Error('cannot vouch for yourself');
      if (s.note !== undefined && (typeof s.note !== 'string' || s.note.length > MAX_NOTE_CHARS)) {
        throw new Error('bad note');
      }
      if (!isIsoDate(s.issued_at)) throw new Error('bad issued_at');
      break;
    case 'revoke':
      if (!ID_RE.test(s.issuer)) throw new Error('bad issuer');
      if (!ID_RE.test(s.vouch)) throw new Error('bad vouch reference');
      if (!isIsoDate(s.issued_at)) throw new Error('bad issued_at');
      break;
    case 'login':
      if (typeof s.nonce !== 'string' || !B64U_RE.test(s.nonce)) throw new Error('bad nonce');
      if (typeof s.origin !== 'string') throw new Error('bad origin');
      break;
    default:
      throw new Error('unknown statement type');
  }
  return s;
}

/** Check WebAuthn authenticator data: right relying party, user present and verified. */
function checkAuthenticatorData(authData, rpId) {
  if (authData.length < 37) throw new Error('authenticator data too short');
  if (!authData.subarray(0, 32).equals(sha256(Buffer.from(rpId, 'utf8')))) {
    throw new Error('relying party mismatch');
  }
  const flags = authData[32];
  if (!(flags & 0x01)) throw new Error('user not present');
  if (!(flags & 0x04)) throw new Error('user not verified');
}

/** Parse WebAuthn client data and check its type, challenge and origin. */
function checkClientData(clientDataJSON, { type, challenge, origins }) {
  let cd;
  try {
    cd = JSON.parse(Buffer.from(clientDataJSON).toString('utf8'));
  } catch {
    throw new Error('client data is not JSON');
  }
  if (cd.type !== type) throw new Error('wrong client data type');
  if (cd.challenge !== challenge) throw new Error('challenge mismatch');
  if (!origins.includes(cd.origin)) throw new Error('origin mismatch');
  if (cd.crossOrigin === true) throw new Error('cross-origin use not allowed');
  return cd;
}

/**
 * Verify a signed statement.
 * envelope = { statement: string, proof: { authenticator_data, client_data_json, signature } }
 * The passkey signs a challenge equal to SHA-256(statement bytes).
 * Returns { statement (parsed), id }.
 */
function verifyEnvelope(envelope, { spki, rpId, origins }) {
  if (!envelope || typeof envelope !== 'object') throw new Error('missing envelope');
  const { statement: text, proof } = envelope;
  const statement = parseStatement(text);
  if (!proof || typeof proof !== 'object') throw new Error('missing proof');
  const authData = b64u.dec(proof.authenticator_data);
  const clientDataJSON = b64u.dec(proof.client_data_json);
  const signature = b64u.dec(proof.signature);

  checkClientData(clientDataJSON, {
    type: 'webauthn.get',
    challenge: statementId(text),
    origins,
  });
  checkAuthenticatorData(authData, rpId);

  const key = importKey(spki);
  const signed = Buffer.concat([authData, sha256(clientDataJSON)]);
  const algorithm = key.asymmetricKeyType === 'ed25519' ? null : 'sha256';
  let ok = false;
  try {
    ok = crypto.verify(algorithm, signed, key, signature);
  } catch {
    ok = false;
  }
  if (!ok) throw new Error('bad signature');
  return { statement, id: statementId(text) };
}

/**
 * Verify a whole published feed without trusting the server that produced it.
 * Returns { vouches, active, revoked, errors } where `active` is the list of
 * verified, unrevoked { id, issuer, subject, note, issued_at } edges.
 */
function verifyFeed(feed) {
  const errors = [];
  const vouches = [];
  if (!feed || feed.spec !== '3338/1') {
    return { vouches, active: [], revoked: [], errors: ['not a 3338/1 feed'] };
  }
  const opts = (issuer) => {
    const encoded = feed.keys && feed.keys[issuer];
    if (!encoded) throw new Error('no key published for issuer');
    const spki = b64u.dec(encoded);
    if (keyId(spki) !== issuer) throw new Error('key does not match issuer ID');
    return { spki, rpId: feed.rp_id, origins: [feed.origin] };
  };
  const issuerOf = (envelope) => parseStatement(envelope && envelope.statement).issuer;

  for (const envelope of feed.vouches || []) {
    try {
      const { statement, id } = verifyEnvelope(envelope, opts(issuerOf(envelope)));
      if (statement.type !== 'vouch') throw new Error('not a vouch');
      vouches.push({
        id,
        issuer: statement.issuer,
        subject: statement.subject,
        note: statement.note || '',
        issued_at: statement.issued_at,
      });
    } catch (err) {
      errors.push(`vouch rejected: ${err.message}`);
    }
  }

  const byId = new Map(vouches.map((v) => [v.id, v]));
  const revoked = new Set();
  for (const envelope of feed.revocations || []) {
    try {
      const { statement } = verifyEnvelope(envelope, opts(issuerOf(envelope)));
      if (statement.type !== 'revoke') throw new Error('not a revocation');
      const target = byId.get(statement.vouch);
      if (!target) throw new Error('revokes an unknown vouch');
      if (target.issuer !== statement.issuer) throw new Error('only the issuer can revoke');
      revoked.add(statement.vouch);
    } catch (err) {
      errors.push(`revocation rejected: ${err.message}`);
    }
  }

  return {
    vouches,
    active: vouches.filter((v) => !revoked.has(v.id)),
    revoked: [...revoked],
    errors,
  };
}

module.exports = {
  ID_RE,
  MAX_NOTE_CHARS,
  b64u,
  sha256,
  importKey,
  keyId,
  statementId,
  parseStatement,
  checkAuthenticatorData,
  checkClientData,
  verifyEnvelope,
  verifyFeed,
};
