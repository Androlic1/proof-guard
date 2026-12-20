'use strict';

const fs = require('node:fs');
const path = require('node:path');

/** Tiny .env loader so no extra dependency is needed. Existing env vars win. */
function loadEnv(file = path.join(process.cwd(), '.env')) {
  try {
    for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
      if (m && !line.trim().startsWith('#') && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
    }
  } catch {
    /* no .env file: fine */
  }
}

/**
 * The Developer Hub sometimes shows an app secret as a hex number whose leading
 * zero was dropped (odd number of digits), which the SDK then rejects. Restore it.
 */
function normalizeSecret(secret) {
  const s = String(secret || '').trim();
  return /^0x[0-9a-fA-F]+$/.test(s) && s.length % 2 === 1 ? `0x0${s.slice(2)}` : s;
}

/** Never let credentials leak into error messages or logs. */
function redact(text, secrets) {
  let out = String(text);
  for (const s of secrets) if (s) out = out.split(s).join('***').split(s.replace(/^0x/, '')).join('***');
  return out;
}

/**
 * Create a LIVE attestation with the Primus core SDK.
 *
 * config = {
 *   request:  { url, method?, header?, body? },
 *   resolves: [{ keyName, parsePath, parseType? }],     // which fields to prove
 *   mode?:    'proxytls' | 'mpctls'
 * }
 * Needs PRIMUS_APP_ID and PRIMUS_APP_SECRET (from https://dev.primuslabs.xyz).
 */
async function attest(config, options = {}) {
  // An explicitly passed `env` is the only source of credentials (handy for tests);
  // otherwise read the process environment, optionally filled from a local .env file.
  let env = options.env;
  if (!env) {
    loadEnv();
    env = process.env;
  }
  const appId = env.PRIMUS_APP_ID;
  const rawSecret = env.PRIMUS_APP_SECRET;
  if (!appId || !rawSecret) throw new Error('Missing PRIMUS_APP_ID / PRIMUS_APP_SECRET. Copy .env.example to .env and fill them in.');
  const appSecret = normalizeSecret(rawSecret);
  const secrets = [rawSecret, appSecret];
  if (!config || !config.request || !config.request.url) throw new Error('Config needs request.url');
  if (!Array.isArray(config.resolves) || !config.resolves.length) throw new Error('Config needs at least one entry in "resolves"');

  const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
  const zk = new PrimusCoreTLS();
  try {
    await zk.init(appId, appSecret, 'wasm');
    const request = { url: config.request.url, method: config.request.method || 'GET', header: config.request.header || {}, body: config.request.body || '' };
    const resolves = config.resolves.map((r) => ({ keyName: r.keyName, parseType: r.parseType || 'json', parsePath: r.parsePath }));
    const params = zk.generateRequestParams(request, resolves);
    params.setAttMode({ algorithmType: config.mode || 'proxytls' });
    const attestation = await zk.startAttestation(params);
    if (zk.verifyAttestation(attestation) !== true) throw new Error('SDK returned an attestation that failed local verification');
    return attestation;
  } catch (err) {
    const msg = redact(err && err.message ? err.message : err, secrets);
    throw Object.assign(new Error(msg), { code: err && err.code });
  } finally {
    if (typeof zk.close === 'function') await zk.close().catch(() => {});
  }
}

module.exports = { attest, loadEnv, normalizeSecret, redact };
