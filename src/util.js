'use strict';

const crypto = require('node:crypto');

/** Stable SHA-256 hex digest of a string. */
function sha256(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

/** JSON.parse that returns `fallback` instead of throwing. */
function parseJsonSafe(text, fallback = undefined) {
  if (typeof text !== 'string') return fallback;
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

/**
 * Minimal JSONPath-style lookup. Supports `$.a.b`, `a.b`, `$.list[0].x`, `$['key']`.
 * Returns `undefined` when the path does not resolve.
 */
function getByPath(obj, path) {
  if (obj === null || obj === undefined) return undefined;
  const tokens = [];
  const re = /\.?([A-Za-z_$][\w$-]*)|\[(\d+)\]|\['([^']+)'\]|\["([^"]+)"\]/g;
  const cleaned = String(path).replace(/^\$/, '');
  let m;
  while ((m = re.exec(cleaned)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3] ?? m[4]);
  }
  let cur = obj;
  for (const t of tokens) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[t];
  }
  return cur;
}

/** Interpret an attestation timestamp that may be seconds or milliseconds. */
function toMillis(ts) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return NaN;
  return n < 1e12 ? n * 1000 : n;
}

/** Human friendly relative time, e.g. "12s ago", "3h ago", "in 2m". */
function relativeTime(ms, now = Date.now()) {
  const diff = Math.round((now - ms) / 1000);
  const abs = Math.abs(diff);
  const unit =
    abs < 60 ? `${abs}s` : abs < 3600 ? `${Math.round(abs / 60)}m` : abs < 86400 ? `${Math.round(abs / 3600)}h` : `${Math.round(abs / 86400)}d`;
  return diff >= 0 ? `${unit} ago` : `in ${unit}`;
}

function isHexAddress(value) {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value);
}

module.exports = { sha256, parseJsonSafe, getByPath, toMillis, relativeTime, isHexAddress };
