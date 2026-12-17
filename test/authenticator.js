'use strict';
// A software passkey for tests: produces the same bytes a real authenticator would.
const crypto = require('node:crypto');
const P = require('../lib/protocol');

class Authenticator {
  constructor({ rpId, origin }) {
    this.rpId = rpId;
    this.origin = origin;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.privateKey = privateKey;
    this.spki = publicKey.export({ format: 'der', type: 'spki' });
    this.id = P.keyId(this.spki);
    this.credentialId = crypto.randomBytes(16).toString('base64url');
  }

  authData(flags = 0x05) {
    return Buffer.concat([P.sha256(Buffer.from(this.rpId)), Buffer.from([flags]), Buffer.alloc(4)]);
  }

  clientData(type, challenge) {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  /** What the browser sends to /api/register/finish. */
  registration(nonce, handle, extra = {}) {
    return {
      nonce,
      handle,
      credential_id: this.credentialId,
      public_key: P.b64u.enc(this.spki),
      client_data_json: P.b64u.enc(this.clientData('webauthn.create', nonce)),
      authenticator_data: P.b64u.enc(this.authData(0x45)),
      ...extra,
    };
  }

  /** Sign a statement object the way public/app.js does. */
  sign(statement, { flags } = {}) {
    const text = JSON.stringify(statement);
    const authData = this.authData(flags);
    const clientDataJSON = this.clientData('webauthn.get', P.statementId(text));
    const signature = crypto.sign('sha256', Buffer.concat([authData, P.sha256(clientDataJSON)]), this.privateKey);
    return {
      credential_id: this.credentialId,
      statement: text,
      proof: {
        authenticator_data: P.b64u.enc(authData),
        client_data_json: P.b64u.enc(clientDataJSON),
        signature: P.b64u.enc(signature),
      },
    };
  }
}

module.exports = { Authenticator };
