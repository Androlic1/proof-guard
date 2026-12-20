'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { ethers } = require('ethers');
const { SANDBOX_PRIVATE_KEY, SANDBOX_ADDRESS } = require('./sandbox-key');

const LIVE_FIXTURE = path.join(__dirname, '..', 'examples', 'primus-live-attestation.json');

function encode() {
  return require('@primuslabs/zktls-core-sdk/dist/utils').encodeAttestation;
}

/**
 * Create an attestation in the exact format of the Primus SDK, signed with the
 * public sandbox key. Used for demos, the dashboard samples and the test-suite.
 *
 * @param {object} o
 * @param {string} o.url
 * @param {Record<string, unknown>} o.fields          key -> value (what the proof reveals)
 * @param {string} [o.recipient]
 * @param {string} [o.method]
 * @param {number} [o.timestamp]                     ms since epoch
 * @param {string} [o.conditions]                    attConditions JSON string
 */
function signSandbox(o) {
  const fields = o.fields || {};
  const att = {
    recipient: o.recipient || '0x1111111111111111111111111111111111111111',
    request: { url: o.url, header: '', method: o.method || 'GET', body: '' },
    reponseResolve: Object.keys(fields).map((k) => ({ keyName: k, parseType: 'json', parsePath: `$.${k}` })),
    data: JSON.stringify(fields),
    attConditions: o.conditions || '',
    timestamp: o.timestamp ?? Date.now(),
    additionParams: '',
    attestors: [{ attestorAddr: SANDBOX_ADDRESS, url: 'sandbox://proof-guard' }],
    signatures: [],
  };
  const digest = encode()(att);
  const key = new ethers.utils.SigningKey(SANDBOX_PRIVATE_KEY);
  att.signatures = [ethers.utils.joinSignature(key.signDigest(digest))];
  return att;
}

/** Ready-made scenarios shown in the dashboard and used by tests. */
function samples(now = Date.now()) {
  const good = signSandbox({
    url: 'https://api.github.com/users/octocat',
    fields: { login: 'octocat', followers: 21000, public_repos: 8 },
    timestamp: now - 20_000,
  });

  const tampered = JSON.parse(JSON.stringify(good));
  tampered.data = JSON.stringify({ login: 'octocat', followers: 9999999, public_repos: 8 });

  const out = {
    valid: {
      title: 'Valid proof',
      description: 'Fresh, correctly signed GitHub profile attestation.',
      attestation: good,
    },
    stale: {
      title: 'Expired proof',
      description: 'Correct signature, but the data is two days old.',
      attestation: signSandbox({
        url: 'https://api.github.com/users/octocat',
        fields: { login: 'octocat', followers: 21000, public_repos: 8 },
        timestamp: now - 2 * 86_400_000,
      }),
    },
    tampered: {
      title: 'Tampered data',
      description: 'The follower count was edited after signing.',
      attestation: tampered,
    },
    wrongHost: {
      title: 'Wrong data source',
      description: 'Valid signature, but it proves a different website.',
      attestation: signSandbox({
        url: 'https://evil.example.com/users/octocat',
        fields: { login: 'octocat', followers: 21000, public_repos: 8 },
        timestamp: now - 5_000,
      }),
    },
    lowValue: {
      title: 'Condition not met',
      description: 'Authentic proof, but the account has too few followers.',
      attestation: signSandbox({
        url: 'https://api.github.com/users/newbie',
        fields: { login: 'newbie', followers: 3, public_repos: 1 },
        timestamp: now - 8_000,
      }),
    },
  };

  // A genuine attestation produced through the Primus network and signed by the
  // real Primus attestor. It is verified with the production verifier, not the sandbox.
  try {
    const live = JSON.parse(fs.readFileSync(LIVE_FIXTURE, 'utf8'));
    out.live = {
      title: 'Real Primus proof',
      description: 'A genuine attestation signed by the Primus network (GitHub profile). Verified with the real attestor.',
      attestation: live,
      trust: 'primus',
      relaxMaxAgeSeconds: 365 * 86_400, // it is a stored proof, so its age is expected
    };
  } catch {
    /* fixture is optional */
  }
  return out;
}

module.exports = { signSandbox, samples, SANDBOX_ADDRESS };
