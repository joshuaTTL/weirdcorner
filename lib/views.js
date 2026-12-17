'use strict';
// Server-rendered HTML. Every dynamic value goes through esc().

const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const shortId = (id) => `${id.slice(0, 8)}…`;
const when = (iso) => esc(String(iso).slice(0, 16).replace('T', ' '));

const fingerprint = (id) => `<span class="fp" title="Start of this member's key ID">${esc(id.slice(0, 8))}</span>`;

function memberLink(ctx, id) {
  const m = ctx.state.members.get(id);
  if (!m) return `<span class="muted">${esc(shortId(id))}</span>`;
  return `<a href="/u/${esc(m.handle)}">${esc(m.handle)}</a>`;
}

/** The vouch chain from a founding member down to this member, as names. */
function chain(ctx, id) {
  const names = [];
  let current = id;
  while (current) {
    const t = ctx.state.trust.get(current);
    const m = ctx.state.members.get(current);
    if (!t || !m) return null;
    names.unshift(m.handle);
    current = t.via;
  }
  return names;
}

function standing(ctx, m) {
  if (m.banned) return 'banned';
  const names = chain(ctx, m.id);
  if (!names) return 'not vouched yet';
  if (names.length === 1) return 'founding member';
  return names.join(' → ');
}

function layout(ctx, { title, body }) {
  const { config, member, state } = ctx;
  const trusted = member && !member.banned && state.trust.has(member.id);
  const nav = member
    ? `<a href="/u/${esc(member.handle)}">${esc(member.handle)}</a>
       <button class="link" data-action="logout">Sign out</button>`
    : `<a href="/login">Sign in</a> <a class="button small" href="/join">Join</a>`;
  let notice = '';
  if (member && member.banned) {
    notice = `<div class="notice">This account has been banned and cannot post.</div>`;
  } else if (member && !trusted) {
    const link = `${config.origin}/vouch/${member.id}`;
    notice = `<div class="notice">
      <strong>You can read, but not post yet.</strong>
      Ask someone who is already a member to vouch for you by sending them your link:
      <div class="copyrow"><input readonly value="${esc(link)}" aria-label="Your vouch link">
      <button data-action="copy" data-url="${esc(link)}">Copy</button></div>
    </div>`;
  }
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · ${esc(config.siteName)}</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body data-rp-id="${esc(ctx.rpId)}" data-site="${esc(config.siteName)}" data-origin="${esc(config.origin)}"
      data-member-id="${esc(member ? member.id : '')}" data-cred-id="${esc(member ? member.cred_id : '')}">
<header>
  <a class="brand" href="/">${esc(config.siteName)}</a>
  <nav><a href="/members">Members</a> ${nav}</nav>
</header>
<main>
${notice}
${body}
<p id="status" role="status" aria-live="polite"></p>
</main>
<footer>
  Only people vouched for by existing members can post.
  <a href="/.well-known/3338/feed.json">Signed vouch feed</a>${
    /^https:\/\//.test(config.repoUrl || '') ? ` · <a href="${esc(config.repoUrl)}" rel="noopener">Source on GitHub</a>` : ''
  }
</footer>
<script src="/static/app.js"></script>
</body>
</html>`;
}

function home(ctx, threads) {
  const canPost = ctx.canPost;
  const list = threads.length
    ? `<div class="index">
        <div class="row head"><span class="d">date</span><span class="n">re</span><span class="a">from</span><span class="t">thread</span></div>
        ${threads
          .map(
            (t) => `<div class="row">
          <span class="d">${esc(String(t.last_post_at).slice(5, 10))}<span class="hm"> ${esc(String(t.last_post_at).slice(11, 16))}</span></span>
          <span class="n">${t.replies}</span>
          <span class="a">${memberLink(ctx, t.author)}</span>
          <a class="t" href="/t/${t.id}">${esc(t.title)}</a>
        </div>`
          )
          .join('')}
      </div>`
    : `<p class="muted">No threads yet.</p>`;
  const form = canPost
    ? `<details class="compose"><summary>Start a thread</summary>
      <form method="post" action="/t/new">
        <label>Title <input name="title" maxlength="120" required></label>
        <label>Post <textarea name="body" rows="6" maxlength="10000" required></textarea></label>
        <button>Post thread</button>
      </form></details>`
    : '';
  return layout(ctx, { title: 'Threads', body: `<h1>Threads</h1>${form}${list}` });
}

function thread(ctx, t, posts) {
  const isRoot = ctx.member && ctx.member.is_root && !ctx.member.banned;
  const items = posts
    .map((p) => {
      const author = ctx.state.members.get(p.author);
      const body = p.removed ? `<p class="muted">[removed by a moderator]</p>` : `<div class="body">${esc(p.body)}</div>`;
      const remove =
        isRoot && !p.removed
          ? `<form method="post" action="/admin/remove-post" class="inline">
               <input type="hidden" name="post" value="${p.id}"><button class="link">Remove</button></form>`
          : '';
      return `<article class="post" id="p${p.id}">
        <div class="meta">${memberLink(ctx, p.author)} ${fingerprint(p.author)}
          <span class="muted">${author ? esc(standing(ctx, author)) : ''} · <span class="nw">${when(p.created_at)}</span></span> ${remove}</div>
        ${body}
      </article>`;
    })
    .join('');
  const form = ctx.canPost
    ? `<form method="post" action="/t/${t.id}/reply" class="compose">
        <label>Reply <textarea name="body" rows="5" maxlength="10000" required></textarea></label>
        <button>Post reply</button>
      </form>`
    : `<p class="muted">Only vouched members can reply.</p>`;
  return layout(ctx, { title: t.title, body: `<h1>${esc(t.title)}</h1>${items}${form}` });
}

function members(ctx) {
  const rows = [...ctx.state.members.values()]
    .sort((a, b) => {
      const ta = ctx.state.trust.get(a.id);
      const tb = ctx.state.trust.get(b.id);
      return (ta ? ta.hops : 1e9) - (tb ? tb.hops : 1e9) || a.handle.localeCompare(b.handle);
    })
    .map(
      (m) => `<div class="row"><span class="a">${memberLink(ctx, m.id)}</span>${fingerprint(m.id)}<span class="muted t">${esc(standing(ctx, m))}</span></div>`
    )
    .join('');
  const head = `<div class="row head"><span class="a">name</span><span class="fp">key</span><span class="t">vouch path</span></div>`;
  return layout(ctx, { title: 'Members', body: `<h1>Members</h1><div class="index members">${head}${rows}</div>` });
}

function profile(ctx, m, { received, given }) {
  const own = ctx.member && ctx.member.id === m.id;
  const isRoot = ctx.member && ctx.member.is_root && !ctx.member.banned;
  const strikes = ctx.state.strikes.get(m.id) || 0;
  const note = (v) => (v.note ? ` <span class="muted">“${esc(v.note)}”</span>` : '');
  const receivedList = received.length
    ? `<ul class="plain">${received.map((v) => `<li>${memberLink(ctx, v.issuer)}${note(v)} <span class="muted">· ${when(v.issued_at)}</span></li>`).join('')}</ul>`
    : `<p class="muted">Nobody yet.</p>`;
  const givenList = given.length
    ? `<ul class="plain">${given
        .map(
          (v) => `<li>${memberLink(ctx, v.subject)}${note(v)} <span class="muted">· ${when(v.issued_at)}</span>
          ${own ? `<button class="link" data-action="revoke" data-vouch="${esc(v.id)}">Withdraw</button>` : ''}</li>`
        )
        .join('')}</ul>`
    : `<p class="muted">Nobody yet.</p>`;
  const vouchLink =
    !own && ctx.canVouch && !m.banned && !received.some((v) => v.issuer === ctx.member.id)
      ? `<p><a class="button" href="/vouch/${esc(m.id)}">Vouch for ${esc(m.handle)}</a></p>`
      : '';
  const admin =
    isRoot && !own
      ? `<form method="post" action="/admin/ban" class="inline">
           <input type="hidden" name="id" value="${esc(m.id)}">
           <input type="hidden" name="banned" value="${m.banned ? 0 : 1}">
           <button class="danger">${m.banned ? 'Lift ban' : 'Ban this member'}</button></form>`
      : '';
  const body = `<h1>${esc(m.handle)}</h1>
    <dl class="kv">
      <dt>path</dt><dd>${esc(standing(ctx, m))}</dd>
      <dt>key</dt><dd><code>${esc(m.id)}</code></dd>
      <dt>joined</dt><dd>${when(m.created_at)}</dd>
    </dl>
    ${strikes ? `<p class="warn">${strikes} ${strikes === 1 ? 'person' : 'people'} they vouched for ${strikes === 1 ? 'has' : 'have'} been banned.</p>` : ''}
    ${vouchLink}
    <h2>Vouched for by</h2>${receivedList}
    <h2>Has vouched for</h2>${givenList}
    ${admin}`;
  return layout(ctx, { title: m.handle, body });
}

function vouchPage(ctx, subject, already) {
  let action;
  if (!ctx.member) {
    action = `<p><a class="button" href="/login">Sign in to vouch</a></p>`;
  } else if (ctx.member.id === subject.id) {
    action = `<p class="muted">This is your own link. Send it to a member who knows you.</p>`;
  } else if (already) {
    action = `<p class="muted">You have already vouched for ${esc(subject.handle)}.</p>`;
  } else if (subject.banned) {
    action = `<p class="muted">This account is banned.</p>`;
  } else if (!ctx.canVouch) {
    action = `<p class="muted">You can't vouch right now. You need to be a vouched member in good standing.</p>`;
  } else {
    action = `<form data-action="vouch" data-subject="${esc(subject.id)}" data-handle="${esc(subject.handle)}">
      <label>How do you know them? (optional, public)
        <input name="note" maxlength="280" placeholder="e.g. Met at the March meetup"></label>
      <p class="muted">Your vouch is public and signed with your passkey. If this person is later banned, it counts against you.</p>
      <button>Vouch for ${esc(subject.handle)}</button>
    </form>`;
  }
  const body = `<h1>Vouch for ${esc(subject.handle)}</h1>
    <dl class="kv"><dt>key</dt><dd><code>${esc(subject.id)}</code></dd></dl>
    <p>Vouching means you know this is a real person and you're willing to answer for them.</p>
    ${action}`;
  return layout(ctx, { title: `Vouch for ${subject.handle}`, body });
}

function join(ctx, { needsSetupToken }) {
  const token = needsSetupToken
    ? `<label>Setup token <input name="setup_token" autocomplete="off" required></label>`
    : '';
  const body = `<h1>Join</h1>
    <p>Pick a name and create a passkey. There is no password and no email.</p>
    <form data-action="register">
      <label>Name <input name="handle" pattern="[A-Za-z0-9_]{3,20}" maxlength="20" required
        autocomplete="username" placeholder="3–20 letters, numbers or _"></label>
      ${token}
      <button>Create passkey</button>
    </form>
    <p class="muted">After joining you'll get a link to send to a member who can vouch for you.</p>`;
  return layout(ctx, { title: 'Join', body });
}

function login(ctx) {
  const body = `<h1>Sign in</h1>
    <form data-action="login"><button>Sign in with passkey</button></form>
    <p class="muted">New here? <a href="/join">Join</a>.</p>`;
  return layout(ctx, { title: 'Sign in', body });
}

function error(ctx, status, message) {
  return layout(ctx, { title: 'Error', body: `<h1>${status}</h1><p>${esc(message)}</p><p><a href="/">Back to threads</a></p>` });
}

module.exports = { esc, home, thread, members, profile, vouchPage, join, login, error };
