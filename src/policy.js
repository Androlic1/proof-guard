'use strict';

const { getByPath, toMillis, relativeTime, isHexAddress, parseJsonSafe } = require('./util');

/**
 * Policy schema (every key is optional):
 * {
 *   name:               string,
 *   maxAgeSeconds:      number,                       // proof must be at most this old
 *   maxFutureSkewSeconds: number,                     // tolerated clock skew, default 60
 *   requireHttps:       boolean,                      // default true
 *   allowedHosts:       string[],                     // exact host or "*.example.com"
 *   allowedMethods:     string[],
 *   pathPrefixes:       string[],
 *   recipient:          string,                       // expected wallet address
 *   attestors:          string[],                     // extra allowed attestor addresses
 *   requiredFields:     [{ key, op, value? }],
 *   replayProtection:   boolean                       // default true
 * }
 */

const OPS = {
  exists: (actual) => actual !== undefined && actual !== null && actual !== '',
  eq: (a, v) => looseEquals(a, v),
  neq: (a, v) => !looseEquals(a, v),
  gt: (a, v) => num(a) > num(v),
  gte: (a, v) => num(a) >= num(v),
  lt: (a, v) => num(a) < num(v),
  lte: (a, v) => num(a) <= num(v),
  in: (a, v) => Array.isArray(v) && v.some((x) => looseEquals(a, x)),
  nin: (a, v) => Array.isArray(v) && !v.some((x) => looseEquals(a, x)),
  startsWith: (a, v) => typeof a === 'string' && a.startsWith(String(v)),
  endsWith: (a, v) => typeof a === 'string' && a.endsWith(String(v)),
  matches: (a, v) => {
    try {
      return new RegExp(String(v)).test(String(a));
    } catch {
      return false;
    }
  },
};

function num(x) {
  if (typeof x === 'number') return x;
  if (typeof x === 'string' && x.trim() !== '' && Number.isFinite(Number(x))) return Number(x);
  return NaN;
}

function looseEquals(a, b) {
  if (a === b) return true;
  const na = num(a);
  const nb = num(b);
  if (Number.isFinite(na) && Number.isFinite(nb)) return na === nb;
  return String(a) === String(b);
}

/** Validate a policy object. Returns a list of problems (empty = OK). */
function validatePolicy(policy) {
  const problems = [];
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return ['Policy must be an object'];
  const numeric = ['maxAgeSeconds', 'maxFutureSkewSeconds'];
  for (const k of numeric) {
    if (policy[k] !== undefined && !(Number.isFinite(policy[k]) && policy[k] >= 0)) problems.push(`\`${k}\` must be a non-negative number`);
  }
  for (const k of ['allowedHosts', 'allowedMethods', 'pathPrefixes', 'attestors']) {
    if (policy[k] !== undefined && !(Array.isArray(policy[k]) && policy[k].every((x) => typeof x === 'string'))) {
      problems.push(`\`${k}\` must be an array of strings`);
    }
  }
  if (policy.attestors && policy.attestors.some((a) => !isHexAddress(a))) problems.push('`attestors` must contain hex addresses');
  if (policy.recipient !== undefined && !isHexAddress(policy.recipient)) problems.push('`recipient` must be a hex address');
  for (const k of ['requireHttps', 'replayProtection']) {
    if (policy[k] !== undefined && typeof policy[k] !== 'boolean') problems.push(`\`${k}\` must be a boolean`);
  }
  if (policy.requiredFields !== undefined) {
    if (!Array.isArray(policy.requiredFields)) problems.push('`requiredFields` must be an array');
    else {
      policy.requiredFields.forEach((r, i) => {
        if (!r || typeof r.key !== 'string' || !r.key) problems.push(`requiredFields[${i}].key is required`);
        if (!r || !Object.prototype.hasOwnProperty.call(OPS, r.op)) problems.push(`requiredFields[${i}].op must be one of: ${Object.keys(OPS).join(', ')}`);
        else if (r.op !== 'exists' && r.value === undefined) problems.push(`requiredFields[${i}].value is required for "${r.op}"`);
      });
    }
  }
  return problems;
}

function hostAllowed(host, patterns) {
  const h = host.toLowerCase();
  return patterns.some((p) => {
    const pat = p.toLowerCase();
    if (pat.startsWith('*.')) return h.endsWith(pat.slice(1)) && h.length > pat.length - 1;
    return h === pat;
  });
}

const check = (id, label, status, detail) => ({ id, label, status, detail });

/**
 * Evaluate the *business* rules for an attestation. The signature must already
 * have been verified by the caller (see pipeline.js); this function is pure,
 * which keeps it trivial to test.
 */
function evaluatePolicy(policy, att, ctx = {}) {
  const now = ctx.now ?? Date.now();
  const checks = [];

  // --- Freshness -----------------------------------------------------------
  const ts = toMillis(att.timestamp);
  if (policy.maxAgeSeconds !== undefined) {
    if (!Number.isFinite(ts)) {
      checks.push(check('freshness', 'Proof is fresh', 'fail', 'Attestation has no usable timestamp'));
    } else {
      const ageS = (now - ts) / 1000;
      const skew = policy.maxFutureSkewSeconds ?? 60;
      if (ageS < -skew) checks.push(check('freshness', 'Proof is fresh', 'fail', `Timestamp is ${Math.round(-ageS)}s in the future (allowed skew ${skew}s)`));
      else if (ageS > policy.maxAgeSeconds) checks.push(check('freshness', 'Proof is fresh', 'fail', `Proof is ${relativeTime(ts, now)}, maximum allowed age is ${policy.maxAgeSeconds}s`));
      else checks.push(check('freshness', 'Proof is fresh', 'pass', `Created ${relativeTime(ts, now)} (limit ${policy.maxAgeSeconds}s)`));
    }
  } else {
    checks.push(check('freshness', 'Proof is fresh', 'skip', 'No maxAgeSeconds in policy'));
  }

  // --- Data source ---------------------------------------------------------
  let url = null;
  try {
    url = new URL(att.request.url);
  } catch {
    /* handled below */
  }
  if (!url) {
    checks.push(check('source', 'Data source is allowed', 'fail', 'request.url is not a valid URL'));
  } else {
    const problems = [];
    if ((policy.requireHttps ?? true) && url.protocol !== 'https:') problems.push(`protocol ${url.protocol.replace(':', '')} is not https`);
    if (policy.allowedHosts && !hostAllowed(url.hostname, policy.allowedHosts)) problems.push(`host ${url.hostname} is not in the allow-list`);
    if (policy.allowedMethods && !policy.allowedMethods.map((m) => m.toUpperCase()).includes(String(att.request.method).toUpperCase())) {
      problems.push(`method ${att.request.method} is not allowed`);
    }
    if (policy.pathPrefixes && !policy.pathPrefixes.some((p) => url.pathname.startsWith(p))) problems.push(`path ${url.pathname} does not match an allowed prefix`);
    if (problems.length) checks.push(check('source', 'Data source is allowed', 'fail', problems.join('; ')));
    else checks.push(check('source', 'Data source is allowed', 'pass', `${att.request.method} ${url.hostname}${url.pathname}`));
  }

  // --- Recipient -----------------------------------------------------------
  if (policy.recipient) {
    const ok = String(att.recipient).toLowerCase() === policy.recipient.toLowerCase();
    checks.push(check('recipient', 'Bound to the expected wallet', ok ? 'pass' : 'fail', ok ? att.recipient : `Proof is bound to ${att.recipient}, expected ${policy.recipient}`));
  } else {
    checks.push(check('recipient', 'Bound to the expected wallet', 'skip', 'No recipient in policy'));
  }

  // --- Field rules ---------------------------------------------------------
  const rules = policy.requiredFields || [];
  if (rules.length === 0) {
    checks.push(check('fields', 'Proven data satisfies the rules', 'skip', 'No field rules in policy'));
  } else {
    const data = parseJsonSafe(att.data, {});
    const failures = [];
    for (const r of rules) {
      const actual = getByPath(data, r.key);
      const fn = OPS[r.op];
      let ok = false;
      try {
        ok = fn ? fn(actual, r.value) : false;
      } catch {
        ok = false;
      }
      if (!ok) {
        const shown = actual === undefined ? 'missing' : JSON.stringify(actual);
        failures.push(`${r.key} ${r.op}${r.op === 'exists' ? '' : ' ' + JSON.stringify(r.value)} (got ${shown})`);
      }
    }
    if (failures.length) checks.push(check('fields', 'Proven data satisfies the rules', 'fail', failures.join('; ')));
    else checks.push(check('fields', 'Proven data satisfies the rules', 'pass', `${rules.length} of ${rules.length} rule${rules.length === 1 ? '' : 's'} satisfied`));
  }

  return checks;
}

module.exports = { evaluatePolicy, validatePolicy, OPS, hostAllowed };
