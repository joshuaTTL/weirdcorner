// Browser client: passkey sign-up, sign-in, and signing vouch statements.
(() => {
  'use strict';
  const cfg = document.body.dataset;
  const statusEl = document.getElementById('status');

  const say = (text, isError) => {
    statusEl.textContent = text || '';
    statusEl.className = isError ? 'error' : '';
  };

  const enc = (buf) => {
    let s = '';
    for (const byte of new Uint8Array(buf)) s += String.fromCharCode(byte);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const dec = (str) => {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  };

  async function post(url, data) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data || {}),
      credentials: 'same-origin',
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
    return body;
  }

  function requirePasskeys() {
    if (!window.PublicKeyCredential || !navigator.credentials || !window.crypto || !crypto.subtle) {
      throw new Error('This browser does not support passkeys. Try a current version of Safari, Chrome, Edge or Firefox over HTTPS.');
    }
  }

  // Sign a statement: the passkey challenge is SHA-256 of the statement's exact bytes.
  async function sign(statement, credentialId) {
    requirePasskeys();
    const text = JSON.stringify(statement);
    const challenge = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    const publicKey = { challenge, rpId: cfg.rpId, userVerification: 'required', timeout: 120000 };
    if (credentialId) publicKey.allowCredentials = [{ type: 'public-key', id: dec(credentialId) }];
    const cred = await navigator.credentials.get({ publicKey });
    const r = cred.response;
    return {
      credential_id: enc(cred.rawId),
      statement: text,
      proof: {
        authenticator_data: enc(r.authenticatorData),
        client_data_json: enc(r.clientDataJSON),
        signature: enc(r.signature),
      },
    };
  }

  const actions = {
    async register(form) {
      requirePasskeys();
      const handle = form.handle.value.trim();
      const start = await post('/api/register/start');
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: dec(start.nonce),
          rp: { id: cfg.rpId, name: cfg.site },
          user: { id: dec(start.user_id), name: handle, displayName: handle },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 },
          ],
          authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
          attestation: 'none',
          timeout: 120000,
        },
      });
      const r = cred.response;
      const publicKey = r.getPublicKey && r.getPublicKey();
      if (!publicKey) throw new Error('This passkey type is not supported. Try a different device or browser.');
      await post('/api/register/finish', {
        nonce: start.nonce,
        handle,
        setup_token: form.setup_token ? form.setup_token.value : undefined,
        credential_id: enc(cred.rawId),
        public_key: enc(publicKey),
        client_data_json: enc(r.clientDataJSON),
        authenticator_data: r.getAuthenticatorData ? enc(r.getAuthenticatorData()) : undefined,
      });
      location.href = '/';
    },

    async login() {
      const { nonce } = await post('/api/login/start');
      const signed = await sign({ v: 1, type: 'login', nonce, origin: cfg.origin });
      await post('/api/login/finish', signed);
      location.href = '/';
    },

    async logout() {
      await post('/api/logout');
      location.href = '/';
    },

    async vouch(form) {
      const statement = {
        v: 1,
        type: 'vouch',
        issuer: cfg.memberId,
        subject: form.dataset.subject,
        issued_at: new Date().toISOString(),
      };
      const note = form.note.value.trim();
      if (note) statement.note = note;
      await post('/api/vouch', await sign(statement, cfg.credId));
      location.href = '/u/' + encodeURIComponent(form.dataset.handle);
    },

    async revoke(el) {
      if (!confirm('Withdraw this vouch? They may lose the ability to post.')) return;
      const statement = {
        v: 1,
        type: 'revoke',
        issuer: cfg.memberId,
        vouch: el.dataset.vouch,
        issued_at: new Date().toISOString(),
      };
      await post('/api/revoke', await sign(statement, cfg.credId));
      location.reload();
    },

    async copy(el) {
      const url = el.dataset.url;
      try {
        await navigator.clipboard.writeText(url);
      } catch {
        // Older browsers or blocked clipboard: select the field so the person can copy by hand.
        const input = el.parentElement.querySelector('input');
        input.focus();
        input.select();
        if (!document.execCommand('copy')) throw new Error('Could not copy. The link is selected, so copy it manually.');
      }
      el.textContent = 'Copied';
      setTimeout(() => { el.textContent = 'Copy'; }, 1500);
    },
  };

  async function run(name, el) {
    say('');
    try {
      await actions[name](el);
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      const cancelled = err && err.name === 'NotAllowedError';
      say(cancelled ? 'Passkey prompt was cancelled or timed out.' : (err && err.message) || 'Something went wrong.', true);
    }
  }

  document.addEventListener('submit', (event) => {
    const name = event.target.dataset.action;
    if (!name || !actions[name]) return;
    event.preventDefault();
    run(name, event.target);
  });
  document.addEventListener('click', (event) => {
    const el = event.target.closest('button[data-action]');
    if (!el || !actions[el.dataset.action]) return;
    event.preventDefault();
    run(el.dataset.action, el);
  });
})();
