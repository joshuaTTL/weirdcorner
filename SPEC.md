# 3338, version 1

3338 is an open protocol for people to vouch for each other with passkeys, so that
an app can tell which accounts are connected to people it already trusts.
It is inspired by xkcd 3338 ("Internet Friends") and is not affiliated with xkcd.

## 1. Identity

- A member is a passkey (WebAuthn credential) public key.
- Supported keys: ECDSA P-256 (ES256), RSA 2048+ (RS256), Ed25519.
- **Member ID** = `base64url(SHA-256(SPKI))`, where SPKI is the DER
  SubjectPublicKeyInfo encoding of the public key. IDs are 43 characters,
  unpadded. Names and handles are an app concern and are not part of the protocol.

## 2. Statements

A statement is a JSON text. Its **exact bytes** are what gets signed, so no
canonicalisation is needed: verifiers hash the string as received.

**Statement ID** = `base64url(SHA-256(statement bytes))`.

All statements have `"v": 1` and a `"type"`. Unknown extra fields must be ignored,
which leaves room for later additions (weights, contexts, expiry).

### vouch

```json
{"v":1,"type":"vouch","issuer":"<member ID>","subject":"<member ID>","note":"Met at the meetup","issued_at":"2026-12-17T12:00:00.000Z"}
```

`note` is optional, at most 280 characters. `issuer` and `subject` must differ.

### revoke

```json
{"v":1,"type":"revoke","issuer":"<member ID>","vouch":"<statement ID of the vouch>","issued_at":"2026-12-17T12:00:00.000Z"}
```

Only the issuer of a vouch can revoke it.

### login

```json
{"v":1,"type":"login","nonce":"<server nonce>","origin":"https://forum.example.org"}
```

Used only between a member and a service. Never published. Having login be a
typed statement means a service cannot obtain a signed vouch by disguising it as
a login challenge, provided the client builds the statement itself.

## 3. Signatures

A statement is signed with a WebAuthn assertion (`navigator.credentials.get`)
whose **challenge is `SHA-256(statement bytes)`**, with user verification required.

A signed statement ("envelope") is:

```json
{
  "statement": "<the JSON text, as a string>",
  "proof": {
    "authenticator_data": "<base64url>",
    "client_data_json": "<base64url>",
    "signature": "<base64url>"
  }
}
```

To verify an envelope against the issuer's public key, a relying party ID
(`rp_id`) and an origin:

1. Parse `client_data_json`. Require `type == "webauthn.get"`,
   `challenge == statement ID`, `origin ==` the expected origin, and
   `crossOrigin` not true.
2. In `authenticator_data`, require the first 32 bytes to equal
   `SHA-256(rp_id)`, and the user-present (0x01) and user-verified (0x04) flags.
3. Verify `signature` over `authenticator_data || SHA-256(client_data_json)`
   (ECDSA signatures are DER encoded; RSA is PKCS#1 v1.5; hash is SHA-256).
4. Parse the statement and check its fields.

Because passkeys are bound to a domain, every signature names the trust service
it was made at. That is deliberate: a vouch says "A vouched for B at this service".

## 4. Publishing

A service publishes everything needed to verify its graph at
`/.well-known/3338/feed.json`, readable from any origin:

```json
{
  "spec": "3338/1",
  "rp_id": "example.org",
  "origin": "https://forum.example.org",
  "generated_at": "2026-12-17T12:00:00.000Z",
  "roots": ["<member ID>"],
  "keys": { "<member ID>": "<base64url SPKI>" },
  "vouches": [ { "statement": "...", "proof": { } } ],
  "revocations": [ { "statement": "...", "proof": { } } ]
}
```

A verifier checks that each key hashes to its member ID, verifies every envelope,
drops vouches with a valid revocation from the same issuer, and ends up with a set
of active `issuer -> subject` edges that the server could not have forged.

## 5. Trust

The protocol records vouches; each app decides what they mean. The reference rule:

- An app chooses root members.
- A member is trusted if a chain of active vouches leads from a root to them.
- `hops` is the length of the shortest such chain.
- Members an app has excluded (for example, banned) neither receive nor pass on trust.

## 6. What version 1 does not cover

- Key rotation and account recovery (a lost, unsynced passkey is a lost identity).
- Vouch weights, kinds (in person or online), limits or expiry.
- Privacy: the graph is public.
- Vouches across different trust services.
- Publishing moderation decisions; bans are local to each app.
- Proof of key possession at registration. The first login or vouch proves it.

A server cannot forge or alter vouches, but it can omit them, and a service that
serves malicious client code could trick a member into signing something. Clients
should be open source and build statements locally.
