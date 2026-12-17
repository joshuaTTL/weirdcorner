# Weird Corner

A forum where only people vouched for by existing members can post. It is the
first app built on **3338**, an open protocol for passkey-signed vouches,
inspired by xkcd 3338 ("Internet Friends") and not affiliated with xkcd.
The forum and the protocol are separate things: the protocol is described in
[SPEC.md](SPEC.md) and can be used by any other app.

- **No passwords, no email.** An account is a passkey.
- **Vouching is a signature.** A member vouches for a newcomer by signing a short
  statement with their passkey (Face ID, fingerprint or device PIN).
- **Trust is a chain.** You can post if a chain of vouches leads from a founding
  member to you. Withdraw or ban a link and everyone who depended on it loses access.
- **Publicly verifiable.** Every signed vouch is published at
  `/.well-known/3338/feed.json`. Anyone can check the whole graph without
  trusting the server.
- **Zero dependencies.** Node built-ins only, including SQLite.

The protocol code lives in `lib/protocol.js` and `lib/trust.js` and knows nothing about the forum.

## Run it locally

Requires Node 22.13 or newer.

```sh
npm start          # http://localhost:3000
npm test           # end-to-end tests with a simulated passkey
```

Open http://localhost:3000/join. **The first person to join becomes the founding
member** and moderator. Passkeys work on `localhost` without HTTPS.

## Deploy on your own server

On a fresh Ubuntu or Debian server, as root:

```sh
git clone https://github.com/joshuaTTL/weirdcorner.git /opt/weirdcorner
bash /opt/weirdcorner/deploy/setup.sh forum.example.org
```

The script installs Docker and Caddy from the distribution's packages, runs the
app behind HTTPS, stores data in `/var/lib/weirdcorner`, schedules a nightly
database backup, and enables a firewall for SSH, HTTP and HTTPS only. When it
finishes it prints the server's address for your DNS A record and the setup
token for claiming the founding seat. Run it again with no arguments to update.
If `www.` of your domain points to the same server, it redirects to the bare domain.

## Deploy elsewhere

Any host that can run the included `Dockerfile` (or plain `npm start`) works.
You need HTTPS and a persistent disk.

| Variable | Required | Meaning |
| --- | --- | --- |
| `ORIGIN` | yes | The public address, e.g. `https://forum.example.org`. Passkeys fail if this does not match what the browser sees. |
| `SETUP_TOKEN` | recommended | A secret the first member must enter, so a stranger cannot claim the founding seat before you do. |
| `DB_PATH` | yes in production | Where the SQLite file lives. The Dockerfile sets `/data/forum.db`; mount a persistent disk at `/data`. |
| `RP_ID` | no | Passkey domain. Defaults to the hostname in `ORIGIN`. Set it to a parent domain (e.g. `example.org`) if you want other apps on sibling subdomains to accept the same passkeys. |
| `REPO_URL` | no | Address of the source repository, e.g. `https://github.com/you/weirdcorner`. When set, the footer shows a "Source on GitHub" link. |
| `SITE_NAME` | no | Display name, shown as `~/name`. Defaults to "weirdcorner". |
| `STRIKE_LIMIT` | no | How many banned vouchees before a member can no longer vouch. Defaults to 2. |
| `PORT` | no | Defaults to 3000. |

**Choose your domain before inviting anyone.** Passkeys and vouch signatures are
bound to `RP_ID` and `ORIGIN`. Changing either later invalidates every account
and every vouch.

After deploying, open `/join` straight away and register as the founding member.

## How joining works

1. A newcomer opens `/join`, picks a name and creates a passkey.
2. They get a personal link (`/vouch/<their key ID>`) to send to a member.
3. The member opens it, optionally notes how they know the person, and confirms
   with their passkey.
4. The newcomer can now post. Their profile shows who vouched for them.

If someone you vouched for is banned, it shows on your profile, and at
`STRIKE_LIMIT` you can no longer vouch for anyone.

## Verify a feed yourself

```sh
node bin/verify-feed.js https://forum.example.org
```

This fetches the feed, checks every signature against the published keys and
reports how many members are reachable from the founding members.

## Layout

| Path | What it is |
| --- | --- |
| `SPEC.md` | The 3338 protocol |
| `lib/protocol.js` | Statement parsing, passkey signature verification, feed verification |
| `lib/trust.js` | Trust graph walk |
| `server.js` | Trust service and forum routes |
| `lib/views.js`, `public/` | Pages, browser script, styles |
| `bin/verify-feed.js` | Independent feed verifier |
| `test/` | End-to-end tests and a software passkey |
| `deploy/setup.sh` | One-command install and update for your own server |

## Known limits of this version

- **No account recovery.** If a passkey is not synced (iCloud Keychain, Google
  Password Manager, a password manager) and the device is lost, the account is lost.
- **One moderator tier.** Only founding members can ban or remove posts. There is
  one founding member unless you edit the database.
- **No rate limiting** on sign-ups or posts. Unvouched accounts cannot post, but
  they can be created freely.
- **No QR code** for the vouch link yet; it is shared as a link.
- **Bans are local** to this app and are not part of the published feed.
- **The graph is public** by design.

## Licence

MIT
