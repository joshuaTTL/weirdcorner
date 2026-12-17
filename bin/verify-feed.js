#!/usr/bin/env node
'use strict';
// Independently verify a published 3338 feed.
// Usage: node bin/verify-feed.js https://forum.example.org
//        node bin/verify-feed.js ./feed.json
const fs = require('node:fs');
const { verifyFeed } = require('../lib/protocol');
const { computeTrust } = require('../lib/trust');

async function load(source) {
  if (/^https?:\/\//.test(source)) {
    const url = source.endsWith('.json') ? source : `${source.replace(/\/$/, '')}/.well-known/3338/feed.json`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
    return res.json();
  }
  return JSON.parse(fs.readFileSync(source, 'utf8'));
}

(async () => {
  const source = process.argv[2];
  if (!source) {
    console.error('Usage: verify-feed.js <site URL or feed file>');
    process.exit(2);
  }
  const feed = await load(source);
  const result = verifyFeed(feed);
  const trust = computeTrust({ roots: feed.roots || [], vouches: result.active });
  console.log(`Feed for ${feed.origin} (relying party ${feed.rp_id})`);
  console.log(`  vouches with valid signatures: ${result.vouches.length}`);
  console.log(`  withdrawn:                     ${result.revoked.length}`);
  console.log(`  active:                        ${result.active.length}`);
  console.log(`  members reachable from roots:  ${trust.size}`);
  for (const error of result.errors) console.log(`  REJECTED: ${error}`);
  process.exit(result.errors.length ? 1 : 0);
})().catch((err) => {
  console.error(err.message);
  process.exit(2);
});
