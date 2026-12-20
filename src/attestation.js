'use strict';

const { sha256, parseJsonSafe, toMillis, isHexAddress } = require('./util');

/**
 * Attestation shape produced by the Primus zkTLS core SDK:
 *   recipient, request{url,header,method,body}, reponseResolve[], data (JSON string),
 *   attConditions (JSON string), timestamp, additionParams, attestors[], signatures[]
 * Note: `reponseResolve` is spelled that way by the SDK itself.
 */

/** Validate structure only. Returns a list of human readable problems (empty = OK). */
function validateShape(att) {
  const problems = [];
  if (att === null || typeof att !== 'object' || Array.isArray(att)) {
    return ['Attestation must be a JSON object'];
  }
  if (!isHexAddress(att.recipient)) problems.push('`recipient` must be a 20-byte hex address');
  const r = att.request;
  if (!r || typeof r !== 'object') {
    problems.push('`request` is missing');
  } else {
    for (const k of ['url', 'method']) {
      if (typeof r[k] !== 'string' || !r[k]) problems.push(`\`request.${k}\` must be a non-empty string`);
    }
    for (const k of ['header', 'body']) {
      if (typeof r[k] !== 'string') problems.push(`\`request.${k}\` must be a string`);
    }
  }
  if (!Array.isArray(att.reponseResolve)) {
    problems.push('`reponseResolve` must be an array');
  } else {
    att.reponseResolve.forEach((x, i) => {
      for (const k of ['keyName', 'parseType', 'parsePath']) {
        if (!x || typeof x[k] !== 'string') problems.push(`\`reponseResolve[${i}].${k}\` must be a string`);
      }
    });
  }
  if (typeof att.data !== 'string') problems.push('`data` must be a JSON string');
  else if (parseJsonSafe(att.data) === undefined) problems.push('`data` is not valid JSON');
  if (typeof att.attConditions !== 'string') problems.push('`attConditions` must be a string');
  if (!Number.isFinite(Number(att.timestamp))) problems.push('`timestamp` must be numeric');
  if (typeof att.additionParams !== 'string') problems.push('`additionParams` must be a string');
  if (!Array.isArray(att.signatures) || att.signatures.length === 0 || typeof att.signatures[0] !== 'string') {
    problems.push('`signatures[0]` is required');
  }
  return problems;
}

/** Accepts an object, a JSON string, or a base64 encoded JSON string. */
function parseInput(input) {
  if (input && typeof input === 'object') return { value: input };
  if (typeof input !== 'string' || !input.trim()) return { error: 'Empty attestation input' };
  const text = input.trim();
  let value = parseJsonSafe(text);
  if (value === undefined) {
    try {
      value = parseJsonSafe(Buffer.from(text, 'base64').toString('utf8'));
    } catch {
      value = undefined;
    }
  }
  if (value === undefined) return { error: 'Input is neither JSON nor base64 encoded JSON' };
  return { value };
}

/** Stable identifier for replay protection: bound to signature, payload and time. */
function attestationId(att) {
  return sha256([att.signatures && att.signatures[0], att.data, att.timestamp, att.recipient].join('|')).slice(0, 32);
}

/** Convenience projection used by reports and the UI. */
function summarize(att) {
  let host = null;
  let path = null;
  try {
    const u = new URL(att.request.url);
    host = u.hostname;
    path = u.pathname + u.search;
  } catch {
    /* ignore */
  }
  const data = parseJsonSafe(att.data, {});
  return {
    id: attestationId(att),
    recipient: att.recipient,
    method: att.request && att.request.method,
    url: att.request && att.request.url,
    host,
    path,
    timestampMs: toMillis(att.timestamp),
    fields: data,
    conditions: parseJsonSafe(att.attConditions, null),
    attestors: Array.isArray(att.attestors) ? att.attestors : [],
  };
}

module.exports = { validateShape, parseInput, attestationId, summarize };
