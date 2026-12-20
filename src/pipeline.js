'use strict';

const { validateShape, parseInput, attestationId, summarize } = require('./attestation');
const { evaluatePolicy, validatePolicy } = require('./policy');
const { createVerifier } = require('./verifier');
const { createMemoryStore } = require('./store');
const { relativeTime } = require('./util');

const check = (id, label, status, detail) => ({ id, label, status, detail });

/**
 * Run the full verification pipeline:
 *   structure -> signature -> attestor -> freshness -> source -> recipient -> fields -> replay
 *
 * The replay id is only *consumed* when every other check passed and `consume`
 * is true, so a rejected proof never burns a legitimate id.
 *
 * @returns {{ok: boolean, verdict: 'accepted'|'rejected'|'invalid', checks: object[], attestation: object|null, id: string|null, policy: object}}
 */
function inspect({ input, policy = {}, verifier = createVerifier(), store = createMemoryStore(), now = Date.now(), consume = true }) {
  const policyProblems = validatePolicy(policy);
  if (policyProblems.length) {
    return { ok: false, verdict: 'invalid', checks: [check('policy', 'Policy is valid', 'fail', policyProblems.join('; '))], attestation: null, id: null, policy };
  }

  const parsed = parseInput(input);
  if (parsed.error) {
    return { ok: false, verdict: 'invalid', checks: [check('structure', 'Attestation is well formed', 'fail', parsed.error)], attestation: null, id: null, policy };
  }
  const att = parsed.value;

  const checks = [];
  const shapeProblems = validateShape(att);
  if (shapeProblems.length) {
    checks.push(check('structure', 'Attestation is well formed', 'fail', shapeProblems.slice(0, 4).join('; ')));
    return { ok: false, verdict: 'invalid', checks, attestation: null, id: null, policy };
  }
  checks.push(check('structure', 'Attestation is well formed', 'pass', 'All required fields present'));

  const id = attestationId(att);

  // --- Signature -----------------------------------------------------------
  const sig = verifier.verify(att);
  if (sig.valid) {
    checks.push(check('signature', 'Signature is authentic', 'pass', `Signed by ${sig.recovered}${verifier.mode === 'sandbox' ? ' (sandbox test key)' : ' (Primus attestor)'}`));
  } else if (sig.error) {
    checks.push(check('signature', 'Signature is authentic', 'fail', `Could not verify signature: ${sig.error}`));
  } else {
    checks.push(check('signature', 'Signature is authentic', 'fail', `Signer ${sig.recovered} is not the trusted attestor ${sig.expected}. The data was altered or signed by someone else.`));
  }

  // --- Attestor allow-list -------------------------------------------------
  if (policy.attestors && policy.attestors.length) {
    const allowed = new Set([verifier.expectedAttestor, ...policy.attestors].map((a) => a.toLowerCase()));
    const listed = (att.attestors || []).map((a) => String(a.attestorAddr || '').toLowerCase());
    const bad = listed.filter((a) => !allowed.has(a));
    if (bad.length) checks.push(check('attestor', 'Attestor is trusted', 'fail', `Untrusted attestor in proof: ${bad[0]}`));
    else checks.push(check('attestor', 'Attestor is trusted', 'pass', 'All attestors are on the allow-list'));
  } else {
    checks.push(check('attestor', 'Attestor is trusted', 'skip', 'No extra attestor list in policy'));
  }

  // --- Business rules ------------------------------------------------------
  checks.push(...evaluatePolicy(policy, att, { now }));

  // --- Replay --------------------------------------------------------------
  const replayOn = policy.replayProtection ?? true;
  const allOk = checks.every((c) => c.status !== 'fail');
  if (!replayOn) {
    checks.push(check('replay', 'Proof was not used before', 'skip', 'Replay protection disabled in policy'));
  } else if (store.has(id, now)) {
    checks.push(check('replay', 'Proof was not used before', 'fail', 'This exact proof was already accepted earlier (replay attempt)'));
  } else {
    checks.push(check('replay', 'Proof was not used before', 'pass', 'First time this proof is presented'));
    if (allOk && consume) store.add(id, { host: summarize(att).host, recipient: att.recipient }, now);
  }

  const ok = checks.every((c) => c.status !== 'fail');
  return { ok, verdict: ok ? 'accepted' : 'rejected', checks, attestation: summarize(att), id, policy, ageLabel: relativeTime(summarize(att).timestampMs, now) };
}

module.exports = { inspect };
