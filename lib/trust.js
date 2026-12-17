'use strict';

/**
 * Walk the vouch graph outward from the root members.
 * roots: member IDs trusted by this app
 * vouches: [{ issuer, subject }] (active vouches only)
 * excluded: Set of member IDs that neither receive nor pass on trust (e.g. banned)
 * Returns Map(id -> { hops, via }) for everyone reachable. `via` is the member
 * one step closer to a root (null for roots).
 */
function computeTrust({ roots, vouches, excluded = new Set() }) {
  const out = new Map();
  for (const v of vouches) {
    if (!out.has(v.issuer)) out.set(v.issuer, []);
    out.get(v.issuer).push(v.subject);
  }
  const trust = new Map();
  let frontier = [];
  for (const id of roots) {
    if (excluded.has(id) || trust.has(id)) continue;
    trust.set(id, { hops: 0, via: null });
    frontier.push(id);
  }
  while (frontier.length) {
    const next = [];
    for (const id of frontier) {
      const hops = trust.get(id).hops + 1;
      for (const subject of out.get(id) || []) {
        if (excluded.has(subject) || trust.has(subject)) continue;
        trust.set(subject, { hops, via: id });
        next.push(subject);
      }
    }
    frontier = next;
  }
  return trust;
}

module.exports = { computeTrust };
