'use strict';

/**
 * These tests use a GENUINE attestation that was produced through the Primus
 * network (examples/primus-live-attestation.json) and verify it with the
 * production verifier, the official SDK signature check. No sandbox key is involved
 * and no network access is needed: signature verification is fully offline.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { createVerifier } = require('../src/verifier');
const { inspect } = require('../src/pipeline');
const { createMemoryStore } = require('../src/store');
const { summarize } = require('../src/attestation');

const FILE = path.join(__dirname, '..', 'examples', 'primus-live-attestation.json');
const real = () => JSON.parse(fs.readFileSync(FILE, 'utf8'));
const primus = () => createVerifier({ mode: 'primus' });

// The proof is old by definition, so evaluate "as of" the moment it was created.
const AT = (att) => Number(att.timestamp) + 5_000;

test('the real attestation is signed by the real Primus attestor', () => {
  const r = primus().verify(real());
  assert.equal(r.valid, true);
  assert.equal(r.recovered.toLowerCase(), '0x5ed3176045f68617b0958a61ac1868875c98c14d');
});

test('the SDK and our own recovery agree (cross-check)', () => {
  const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
  assert.equal(new PrimusCoreTLS().verifyAttestation(real()), true);
});

test('the sandbox verifier refuses the real attestation (keys are not interchangeable)', () => {
  assert.equal(createVerifier({ mode: 'sandbox' }).verify(real()).valid, false);
});

test('changing any signed field of the real attestation breaks the signature', () => {
  const mutations = {
    'data value': (a) => { a.data = a.data.replace('25723', '99999999'); },
    'login': (a) => { a.data = a.data.replace('octocat', 'mallory'); },
    'url': (a) => { a.request.url = 'https://api.github.com/users/mallory'; },
    'timestamp': (a) => { a.timestamp = Number(a.timestamp) + 1; },
    'recipient': (a) => { a.recipient = '0x0000000000000000000000000000000000000001'; },
  };
  for (const [name, mutate] of Object.entries(mutations)) {
    const a = real();
    mutate(a);
    assert.equal(primus().verify(a).valid, false, `mutating ${name} must invalidate the proof`);
  }
});

test('pipeline accepts the real attestation under a realistic policy', () => {
  const att = real();
  const policy = {
    maxAgeSeconds: 60,
    allowedHosts: ['api.github.com'],
    allowedMethods: ['GET'],
    pathPrefixes: ['/users/'],
    requiredFields: [
      { key: 'login', op: 'eq', value: 'octocat' },
      { key: 'followers', op: 'gte', value: 100 }, // value is the string "25723": numeric coercion
    ],
  };
  const r = inspect({ input: att, policy, verifier: primus(), now: AT(att) });
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => c.status === 'fail')));
  assert.equal(r.attestation.host, 'api.github.com');
  assert.equal(r.attestation.fields.login, 'octocat');
});

test('pipeline rejects the real attestation when it is too old', () => {
  const att = real();
  const r = inspect({ input: att, policy: { maxAgeSeconds: 60 }, verifier: primus(), now: Number(att.timestamp) + 3_600_000 });
  assert.equal(r.ok, false);
  assert.equal(r.checks.find((c) => c.id === 'freshness').status, 'fail');
  assert.equal(r.checks.find((c) => c.id === 'signature').status, 'pass');
});

test('pipeline rejects the real attestation when a rule is not satisfied', () => {
  const att = real();
  const r = inspect({ input: att, policy: { requiredFields: [{ key: 'followers', op: 'gt', value: 10_000_000 }] }, verifier: primus(), now: AT(att) });
  assert.equal(r.ok, false);
  assert.equal(r.checks.find((c) => c.id === 'fields').status, 'fail');
});

test('replay protection works on the real attestation', () => {
  const att = real();
  const store = createMemoryStore();
  const args = { input: att, policy: {}, verifier: primus(), store, now: AT(att) };
  assert.equal(inspect(args).ok, true);
  assert.equal(inspect(args).ok, false);
});

test('summary exposes the revealed fields and conditions of a real proof', () => {
  const s = summarize(real());
  assert.deepEqual(Object.keys(s.fields).sort(), ['followers', 'login']);
  assert.ok(Array.isArray(s.conditions));
  assert.deepEqual(s.conditions.map((c) => c.reveal_id).sort(), ['followers', 'login']);
  assert.equal(s.attestors[0].attestorAddr.toLowerCase(), '0x5ed3176045f68617b0958a61ac1868875c98c14d');
});

test('the credentials used to create the proof are not inside it', () => {
  const text = fs.readFileSync(FILE, 'utf8');
  assert.ok(!/PRIMUS_APP|appSecret|0xc8c4970479545e/i.test(text));
});
