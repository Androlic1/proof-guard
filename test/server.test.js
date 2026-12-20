'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createApp } = require('../src/http-server');
const { proofGuard } = require('../src/guard');
const { createVerifier } = require('../src/verifier');
const { createMemoryStore, createFileStore } = require('../src/store');
const { signSandbox, samples } = require('../src/sandbox');

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function call(port, method, url, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    const req = http.request({ host: '127.0.0.1', port, method, path: url, headers: { ...(data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {}), ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json;
        try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

const policy = { maxAgeSeconds: 300, allowedHosts: ['api.github.com'], requiredFields: [{ key: 'followers', op: 'gte', value: 100 }] };
const fresh = (over = {}) => signSandbox({ url: 'https://api.github.com/users/octocat', fields: { login: 'octocat', followers: 500 }, timestamp: Date.now() - 5_000, ...over });

// ---------------------------------------------------------------- dashboard server
test('server: config, presets and samples endpoints', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());

  const cfg = await call(port, 'GET', '/api/config');
  assert.equal(cfg.status, 200);
  assert.equal(cfg.json.strict, false);
  assert.match(cfg.json.attestors.primus, /^0x[0-9a-fA-F]{40}$/);

  const presets = await call(port, 'GET', '/api/presets');
  assert.ok(presets.json.github.policy.maxAgeSeconds > 0);

  const s = await call(port, 'GET', '/api/samples');
  assert.deepEqual(Object.keys(s.json).sort(), ['live', 'lowValue', 'stale', 'tampered', 'valid', 'wrongHost']);
});

test('server: /api/verify accepts, then blocks the replay', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  const att = fresh();

  const first = await call(port, 'POST', '/api/verify', { body: { attestation: att, policy, trust: 'sandbox' } });
  assert.equal(first.status, 200);
  assert.equal(first.json.verdict, 'accepted');

  const second = await call(port, 'POST', '/api/verify', { body: { attestation: att, policy, trust: 'sandbox' } });
  assert.equal(second.json.verdict, 'rejected');
  assert.equal(second.json.checks.find((c) => c.id === 'replay').status, 'fail');
});

test('server: dry run does not consume the proof', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  const att = fresh();
  const body = { attestation: att, policy, trust: 'sandbox', consume: false };
  assert.equal((await call(port, 'POST', '/api/verify', { body })).json.verdict, 'accepted');
  assert.equal((await call(port, 'POST', '/api/verify', { body })).json.verdict, 'accepted');
});

test('server: the real Primus trust mode rejects sandbox proofs', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  const r = await call(port, 'POST', '/api/verify', { body: { attestation: fresh(), policy, trust: 'primus' } });
  assert.equal(r.json.verdict, 'rejected');
  assert.equal(r.json.checks.find((c) => c.id === 'signature').status, 'fail');
});

test('server: strict mode disables the sandbox completely', async (t) => {
  const app = createApp({ strict: true });
  const port = await listen(app.server);
  t.after(() => app.server.close());
  assert.equal((await call(port, 'GET', '/api/samples')).status, 404);
  const r = await call(port, 'POST', '/api/verify', { body: { attestation: fresh(), policy, trust: 'sandbox' } });
  assert.equal(r.status, 403);
  const guarded = await call(port, 'GET', '/api/protected', { headers: { 'x-primus-attestation': JSON.stringify(fresh()), 'x-trust': 'sandbox' } });
  assert.equal(guarded.status, 401); // sandbox header ignored, real attestor required
});

test('server: bad input is handled without crashing', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  assert.equal((await call(port, 'POST', '/api/verify', { body: '{not json' })).status, 400);
  const garbage = await call(port, 'POST', '/api/verify', { body: { attestation: 'garbage', policy: {} } });
  assert.equal(garbage.json.verdict, 'invalid');
  const huge = await call(port, 'POST', '/api/verify', { body: JSON.stringify({ attestation: 'x'.repeat(400_000) }) }).catch((e) => ({ status: 'closed', e }));
  assert.ok(huge.status === 413 || huge.status === 'closed');
  assert.equal((await call(port, 'GET', '/api/config')).status, 200); // still alive
  assert.equal((await call(port, 'GET', '/api/nope')).status, 404);
});

test('server: static files are served with security headers and no path traversal', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  const page = await call(port, 'GET', '/');
  assert.equal(page.status, 200);
  assert.match(page.text, /Proof Guard/);
  assert.equal(page.headers['x-content-type-options'], 'nosniff');
  assert.match(page.headers['content-security-policy'], /default-src 'self'/);
  for (const evil of ['/../package.json', '/%2e%2e/package.json', '/..%2fpackage.json', '/%2e%2e%2f%2e%2e%2fpackage.json']) {
    const r = await call(port, 'GET', evil);
    assert.notEqual(r.status, 200, evil);
    assert.ok(!/"proof-guard"/.test(r.text), `leaked via ${evil}`);
  }
});

test('server: history records activity and can be reset', async (t) => {
  const app = createApp();
  const port = await listen(app.server);
  t.after(() => app.server.close());
  await call(port, 'POST', '/api/verify', { body: { attestation: fresh(), policy, trust: 'sandbox' } });
  const h = await call(port, 'GET', '/api/history');
  assert.equal(h.json.history.length, 1);
  assert.equal(h.json.replayStoreSize, 1);
  await call(port, 'DELETE', '/api/history');
  const after = await call(port, 'GET', '/api/history');
  assert.equal(after.json.history.length, 0);
  assert.equal(after.json.replayStoreSize, 0);
});

// ---------------------------------------------------------------- middleware
test('middleware: 401 without proof, 200 with valid proof, 403 on policy failure', async (t) => {
  const verifier = createVerifier({ mode: 'sandbox' });
  const guard = proofGuard({ policy, verifier, store: createMemoryStore() });
  const server = http.createServer((req, res) => guard(req, res, () => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ hello: req.proof.fields.login }));
  }));
  const port = await listen(server);
  t.after(() => server.close());

  const none = await call(port, 'GET', '/');
  assert.equal(none.status, 401);
  assert.equal(none.json.error, 'proof_required');

  const ok = await call(port, 'GET', '/', { headers: { 'x-primus-attestation': JSON.stringify(fresh()) } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.hello, 'octocat');

  const lowFollowers = fresh({ fields: { login: 'x', followers: 1 } });
  const denied = await call(port, 'GET', '/', { headers: { 'x-primus-attestation': JSON.stringify(lowFollowers) } });
  assert.equal(denied.status, 403);
  assert.equal(denied.json.error, 'proof_rejected');

  const forged = fresh();
  forged.data = JSON.stringify({ login: 'octocat', followers: 1e9 });
  const bad = await call(port, 'GET', '/', { headers: { 'x-primus-attestation': JSON.stringify(forged) } });
  assert.equal(bad.status, 401);
});

test('middleware: accepts base64 headers and rejects replays', async (t) => {
  const guard = proofGuard({ policy, verifier: createVerifier({ mode: 'sandbox' }), store: createMemoryStore() });
  const server = http.createServer((req, res) => guard(req, res, () => { res.writeHead(204); res.end(); }));
  const port = await listen(server);
  t.after(() => server.close());
  const header = Buffer.from(JSON.stringify(fresh())).toString('base64');
  assert.equal((await call(port, 'GET', '/', { headers: { 'x-primus-attestation': header } })).status, 204);
  assert.equal((await call(port, 'GET', '/', { headers: { 'x-primus-attestation': header } })).status, 403);
});

test('middleware: works with an Express-style res.status().json()', () => {
  const guard = proofGuard({ policy, verifier: createVerifier({ mode: 'sandbox' }) });
  let out;
  const res = { status(code) { out = { code }; return this; }, json(body) { out.body = body; } };
  guard({ headers: {} }, res, () => assert.fail('must not call next'));
  assert.equal(out.code, 401);
});

test('middleware: a throwing onResult callback never breaks the request', () => {
  const guard = proofGuard({ policy, verifier: createVerifier({ mode: 'sandbox' }), onResult: () => { throw new Error('boom'); } });
  let nextCalled = false;
  guard({ headers: { 'x-primus-attestation': JSON.stringify(fresh()) } }, { writeHead() {}, end() {} }, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
});

// ---------------------------------------------------------------- file store
test('file store persists accepted proofs across restarts', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-')), 'replay.json');
  const a = createFileStore(file);
  a.add('abc123', { host: 'api.github.com' });
  const b = createFileStore(file);
  assert.equal(b.has('abc123'), true);
  assert.equal(b.list()[0].id, 'abc123');
  assert.equal(b.list()[0].host, 'api.github.com');
  b.clear();
  assert.equal(createFileStore(file).size, 0);
});

test('file store survives a corrupted file', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-')), 'replay.json');
  fs.writeFileSync(file, '{{{ not json');
  assert.equal(createFileStore(file).size, 0);
});

// ---------------------------------------------------------------- CLI
const CLI = path.join(__dirname, '..', 'src', 'cli.js');
const run = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });

test('cli: verify exit codes (0 accepted, 1 rejected, 2 invalid)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-'));
  const good = path.join(dir, 'good.json');
  const forged = path.join(dir, 'forged.json');
  const junk = path.join(dir, 'junk.json');
  const pol = path.join(dir, 'policy.json');
  fs.writeFileSync(good, JSON.stringify(fresh()));
  const f = fresh();
  f.data = JSON.stringify({ login: 'octocat', followers: 1e9 });
  fs.writeFileSync(forged, JSON.stringify(f));
  fs.writeFileSync(junk, 'this is not an attestation');
  fs.writeFileSync(pol, JSON.stringify(policy));

  const ok = run(['verify', good, '--policy', pol, '--trust', 'sandbox', '--dry-run']);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /ACCEPTED/);

  const bad = run(['verify', forged, '--policy', pol, '--trust', 'sandbox']);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /REJECTED/);

  assert.equal(run(['verify', junk, '--policy', pol, '--trust', 'sandbox']).status, 2);
  assert.equal(run(['verify', path.join(dir, 'missing.json')]).status, 2);
  assert.equal(run(['verify']).status, 2);
  assert.equal(run(['bogus']).status, 2);
});

test('cli: --json output and persistent replay database', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-'));
  const att = path.join(dir, 'a.json');
  const db = path.join(dir, 'seen.json');
  fs.writeFileSync(att, JSON.stringify(fresh()));
  const args = ['verify', att, '--preset', 'fresh', '--trust', 'sandbox', '--replay-db', db, '--json'];
  const first = run(args);
  assert.equal(first.status, 0);
  assert.equal(JSON.parse(first.stdout).verdict, 'accepted');
  const second = run(args);
  assert.equal(second.status, 1);
  assert.equal(JSON.parse(second.stdout).checks.find((c) => c.id === 'replay').status, 'fail');
});

test('cli: sandbox command creates a verifiable attestation', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-'));
  const out = path.join(dir, 'made.json');
  assert.equal(run(['sandbox', out, '--field', 'followers=250', '--field', 'login=ada']).status, 0);
  const made = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.deepEqual(JSON.parse(made.data), { followers: 250, login: 'ada' });
  assert.equal(run(['verify', out, '--preset', 'fresh', '--trust', 'sandbox', '--dry-run']).status, 0);
});

test('cli: presets print valid policies', () => {
  for (const name of ['github', 'airdrop', 'fresh']) {
    const r = run(['preset', name]);
    assert.equal(r.status, 0);
    assert.ok(JSON.parse(r.stdout));
  }
  assert.equal(run(['preset', 'nope']).status, 2);
});

test('samples endpoint data matches the sandbox module', () => {
  assert.equal(Object.keys(samples()).length, 6);
});
