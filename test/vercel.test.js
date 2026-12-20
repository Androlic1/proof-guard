'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const handler = require('../api/index.js');

function listen() {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => handler(req, res));
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
}

test('serverless entry point serves the same API as the local server', async () => {
  const s = await listen();
  const base = `http://127.0.0.1:${s.address().port}`;
  try {
    const cfg = await (await fetch(`${base}/api/config`)).json();
    assert.equal(cfg.name, 'proof-guard');
    const samples = await (await fetch(`${base}/api/samples`)).json();
    const r = await (await fetch(`${base}/api/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ attestation: samples.valid.attestation, trust: 'sandbox', policy: {}, consume: false }),
    })).json();
    assert.equal(r.verdict, 'accepted');
    assert.equal((await fetch(`${base}/api/nope`)).status, 404);
  } finally {
    s.close();
  }
});