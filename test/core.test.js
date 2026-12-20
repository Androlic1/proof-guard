'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { signSandbox, samples } = require('../src/sandbox');
const { createVerifier } = require('../src/verifier');
const { inspect } = require('../src/pipeline');
const { createMemoryStore } = require('../src/store');
const { evaluatePolicy, validatePolicy, hostAllowed } = require('../src/policy');
const { validateShape, parseInput, attestationId } = require('../src/attestation');
const { getByPath, toMillis } = require('../src/util');

const NOW = 1_800_000_000_000;
const sandbox = () => createVerifier({ mode: 'sandbox' });
const basePolicy = {
  maxAgeSeconds: 300,
  allowedHosts: ['api.github.com'],
  allowedMethods: ['GET'],
  requiredFields: [{ key: 'followers', op: 'gte', value: 100 }],
};
const proof = (over = {}) =>
  signSandbox({ url: 'https://api.github.com/users/octocat', fields: { login: 'octocat', followers: 500 }, timestamp: NOW - 10_000, ...over });
const status = (r, id) => r.checks.find((c) => c.id === id).status;

// ---------------------------------------------------------------- util
test('getByPath resolves nested, indexed and quoted paths', () => {
  const o = { a: { b: [{ c: 7 }] }, 'x-y': 1 };
  assert.equal(getByPath(o, '$.a.b[0].c'), 7);
  assert.equal(getByPath(o, 'a.b[0].c'), 7);
  assert.equal(getByPath(o, "$['x-y']"), 1);
  assert.equal(getByPath(o, '$.nope.deep'), undefined);
  assert.equal(getByPath(null, '$.a'), undefined);
});

test('toMillis accepts seconds and milliseconds', () => {
  assert.equal(toMillis(1_700_000_000), 1_700_000_000_000);
  assert.equal(toMillis(1_700_000_000_000), 1_700_000_000_000);
  assert.ok(Number.isNaN(toMillis('abc')));
  assert.ok(Number.isNaN(toMillis(0)));
});

// ---------------------------------------------------------------- attestation
test('validateShape accepts a well formed attestation', () => {
  assert.deepEqual(validateShape(proof()), []);
});

test('validateShape reports every kind of structural problem', () => {
  assert.ok(validateShape(null).length);
  assert.ok(validateShape([]).length);
  const broken = { ...proof(), recipient: 'nope', data: 'not json', signatures: [] };
  const problems = validateShape(broken).join(' ');
  assert.match(problems, /recipient/);
  assert.match(problems, /data/);
  assert.match(problems, /signatures/);
});

test('parseInput handles objects, JSON strings, base64 and garbage', () => {
  const p = proof();
  assert.equal(parseInput(p).value, p);
  assert.deepEqual(parseInput(JSON.stringify(p)).value, p);
  assert.deepEqual(parseInput(Buffer.from(JSON.stringify(p)).toString('base64')).value, p);
  assert.ok(parseInput('%%% not valid').error);
  assert.ok(parseInput('').error);
});

test('attestationId is stable and changes with the payload', () => {
  const p = proof();
  assert.equal(attestationId(p), attestationId(JSON.parse(JSON.stringify(p))));
  assert.notEqual(attestationId(p), attestationId(proof({ timestamp: NOW - 20_000 })));
});

// ---------------------------------------------------------------- verifier
test('sandbox verifier accepts a correctly signed proof', () => {
  const r = sandbox().verify(proof());
  assert.equal(r.valid, true);
  assert.equal(r.recovered.toLowerCase(), r.expected.toLowerCase());
});

test('verifier detects tampered data', () => {
  const p = proof();
  p.data = JSON.stringify({ login: 'octocat', followers: 99999999 });
  assert.equal(sandbox().verify(p).valid, false);
});

test('verifier detects a tampered request, timestamp and recipient', () => {
  for (const mutate of [
    (p) => (p.request.url = 'https://evil.example/'),
    (p) => (p.timestamp += 1),
    (p) => (p.recipient = '0x2222222222222222222222222222222222222222'),
  ]) {
    const p = proof();
    mutate(p);
    assert.equal(sandbox().verify(p).valid, false);
  }
});

test('verifier never throws on a malformed signature', () => {
  const p = proof();
  p.signatures = ['0x1234'];
  const r = sandbox().verify(p);
  assert.equal(r.valid, false);
  assert.ok(r.error);
});

test('the real Primus attestor does not trust the sandbox key', () => {
  const r = createVerifier({ mode: 'primus' }).verify(proof());
  assert.equal(r.valid, false);
  assert.notEqual(r.recovered.toLowerCase(), r.expected.toLowerCase());
});

test('an explicit attestor address overrides the default', () => {
  const sb = sandbox();
  const custom = createVerifier({ mode: 'primus', attestorAddress: sb.expectedAttestor });
  assert.equal(custom.verify(proof()).valid, true);
});

// ---------------------------------------------------------------- policy
test('validatePolicy accepts a good policy and rejects bad ones', () => {
  assert.deepEqual(validatePolicy(basePolicy), []);
  assert.ok(validatePolicy({ maxAgeSeconds: -1 }).length);
  assert.ok(validatePolicy({ allowedHosts: 'x' }).length);
  assert.ok(validatePolicy({ requiredFields: [{ key: 'a', op: 'boom', value: 1 }] }).length);
  assert.ok(validatePolicy({ requiredFields: [{ key: 'a', op: 'eq' }] }).length);
  assert.ok(validatePolicy({ recipient: '0x1' }).length);
  assert.ok(validatePolicy(null).length);
});

test('hostAllowed supports exact hosts and wildcards', () => {
  assert.ok(hostAllowed('api.github.com', ['api.github.com']));
  assert.ok(hostAllowed('API.GitHub.com', ['api.github.com']));
  assert.ok(hostAllowed('a.b.example.com', ['*.example.com']));
  assert.ok(!hostAllowed('example.com', ['*.example.com']));
  assert.ok(!hostAllowed('evilapi.github.com.attacker.io', ['api.github.com']));
});

test('field operators behave correctly', () => {
  const att = proof({ fields: { n: 10, s: 'hello world', t: ['x'], flag: true } });
  const run = (key, op, value) => evaluatePolicy({ requiredFields: [{ key, op, value }] }, att, { now: NOW }).find((c) => c.id === 'fields').status;
  assert.equal(run('n', 'gt', 9), 'pass');
  assert.equal(run('n', 'gt', 10), 'fail');
  assert.equal(run('n', 'gte', 10), 'pass');
  assert.equal(run('n', 'lt', 11), 'pass');
  assert.equal(run('n', 'lte', 9), 'fail');
  assert.equal(run('n', 'eq', '10'), 'pass');
  assert.equal(run('n', 'neq', 10), 'fail');
  assert.equal(run('s', 'startsWith', 'hello'), 'pass');
  assert.equal(run('s', 'endsWith', 'world'), 'pass');
  assert.equal(run('s', 'matches', '^hello\\s\\w+$'), 'pass');
  assert.equal(run('s', 'matches', '('), 'fail'); // invalid regex fails closed
  assert.equal(run('n', 'in', [1, 10]), 'pass');
  assert.equal(run('n', 'nin', [10]), 'fail');
  assert.equal(run('missing', 'exists'), 'fail');
  assert.equal(run('s', 'exists'), 'pass');
  assert.equal(run('s', 'gt', 1), 'fail'); // non numeric never satisfies numeric ops
});

test('freshness rejects old, future and timestamp-less proofs', () => {
  const f = (att) => evaluatePolicy({ maxAgeSeconds: 60 }, att, { now: NOW }).find((c) => c.id === 'freshness');
  assert.equal(f(proof({ timestamp: NOW - 30_000 })).status, 'pass');
  assert.equal(f(proof({ timestamp: NOW - 61_000 })).status, 'fail');
  assert.equal(f(proof({ timestamp: NOW + 10_000 })).status, 'pass'); // within default skew
  assert.equal(f(proof({ timestamp: NOW + 120_000 })).status, 'fail');
  assert.equal(f({ ...proof(), timestamp: 'x' }).status, 'fail');
});

test('source check enforces https, host, method and path', () => {
  const s = (policy, over) => evaluatePolicy(policy, proof(over), { now: NOW }).find((c) => c.id === 'source');
  assert.equal(s({}, {}).status, 'pass');
  assert.equal(s({}, { url: 'http://api.github.com/x' }).status, 'fail');
  assert.equal(s({ requireHttps: false }, { url: 'http://api.github.com/x' }).status, 'pass');
  assert.equal(s({ allowedHosts: ['a.com'] }, {}).status, 'fail');
  assert.equal(s({ allowedMethods: ['POST'] }, {}).status, 'fail');
  assert.equal(s({ pathPrefixes: ['/users/'] }, {}).status, 'pass');
  assert.equal(s({ pathPrefixes: ['/orgs/'] }, {}).status, 'fail');
});

test('recipient binding is case-insensitive', () => {
  const addr = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
  const att = proof({ recipient: addr });
  const r = (rec) => evaluatePolicy({ recipient: rec }, att, { now: NOW }).find((c) => c.id === 'recipient').status;
  assert.equal(r(addr.toLowerCase()), 'pass');
  assert.equal(r('0x1111111111111111111111111111111111111111'), 'fail');
});

// ---------------------------------------------------------------- pipeline
test('pipeline accepts a good proof', () => {
  const r = inspect({ input: proof(), policy: basePolicy, verifier: sandbox(), now: NOW });
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'accepted');
  assert.equal(status(r, 'signature'), 'pass');
  assert.equal(r.attestation.fields.followers, 500);
});

test('pipeline rejects tampered data on the signature check', () => {
  const p = proof();
  p.data = JSON.stringify({ login: 'octocat', followers: 1e9 });
  const r = inspect({ input: p, policy: basePolicy, verifier: sandbox(), now: NOW });
  assert.equal(r.ok, false);
  assert.equal(status(r, 'signature'), 'fail');
});

test('pipeline rejects proofs failing business rules even with a valid signature', () => {
  const r = inspect({ input: proof({ fields: { followers: 5 } }), policy: basePolicy, verifier: sandbox(), now: NOW });
  assert.equal(status(r, 'signature'), 'pass');
  assert.equal(status(r, 'fields'), 'fail');
  assert.equal(r.verdict, 'rejected');
});

test('pipeline reports invalid input as "invalid"', () => {
  assert.equal(inspect({ input: 'garbage', policy: {}, verifier: sandbox() }).verdict, 'invalid');
  assert.equal(inspect({ input: { hello: 1 }, policy: {}, verifier: sandbox() }).verdict, 'invalid');
  assert.equal(inspect({ input: proof(), policy: { maxAgeSeconds: 'x' }, verifier: sandbox() }).verdict, 'invalid');
});

test('replay protection blocks the second use of the same proof', () => {
  const store = createMemoryStore();
  const p = proof();
  const first = inspect({ input: p, policy: basePolicy, verifier: sandbox(), store, now: NOW });
  const second = inspect({ input: p, policy: basePolicy, verifier: sandbox(), store, now: NOW + 1000 });
  assert.equal(first.ok, true);
  assert.equal(second.ok, false);
  assert.equal(status(second, 'replay'), 'fail');
});

test('a rejected proof does not burn its replay id', () => {
  const store = createMemoryStore();
  const p = proof({ fields: { followers: 5 } });
  const bad = inspect({ input: p, policy: basePolicy, verifier: sandbox(), store, now: NOW });
  assert.equal(bad.ok, false);
  assert.equal(store.size, 0);
  const relaxed = inspect({ input: p, policy: { ...basePolicy, requiredFields: [] }, verifier: sandbox(), store, now: NOW });
  assert.equal(relaxed.ok, true);
});

test('dry-run (consume=false) never records the proof', () => {
  const store = createMemoryStore();
  inspect({ input: proof(), policy: basePolicy, verifier: sandbox(), store, now: NOW, consume: false });
  assert.equal(store.size, 0);
});

test('replay protection can be turned off in the policy', () => {
  const store = createMemoryStore();
  const p = proof();
  const pol = { ...basePolicy, replayProtection: false };
  assert.equal(inspect({ input: p, policy: pol, verifier: sandbox(), store, now: NOW }).ok, true);
  assert.equal(inspect({ input: p, policy: pol, verifier: sandbox(), store, now: NOW }).ok, true);
});

test('replay store expires old entries', () => {
  const store = createMemoryStore({ ttlMs: 1000 });
  store.add('abc', {}, 0);
  assert.equal(store.has('abc', 500), true);
  assert.equal(store.has('abc', 2000), false);
});

test('attestor allow-list rejects unknown attestors', () => {
  const p = proof();
  p.attestors = [{ attestorAddr: '0x3333333333333333333333333333333333333333', url: 'x' }];
  const r = inspect({ input: p, policy: { attestors: ['0x4444444444444444444444444444444444444444'] }, verifier: sandbox(), now: NOW });
  // The attestors array is not part of the signed digest, so the allow-list check is what catches this.
  assert.equal(status(r, 'attestor'), 'fail');
});

test('every bundled sample behaves as documented', () => {
  const s = samples(NOW);
  const pol = { maxAgeSeconds: 300, allowedHosts: ['api.github.com'], requiredFields: [{ key: 'followers', op: 'gte', value: 100 }], replayProtection: false };
  const run = (k) => inspect({ input: s[k].attestation, policy: pol, verifier: sandbox(), now: NOW });
  assert.equal(run('valid').ok, true);
  assert.equal(status(run('stale'), 'freshness'), 'fail');
  assert.equal(status(run('tampered'), 'signature'), 'fail');
  assert.equal(status(run('wrongHost'), 'source'), 'fail');
  assert.equal(status(run('lowValue'), 'fields'), 'fail');
});
