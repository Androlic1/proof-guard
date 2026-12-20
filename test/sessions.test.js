'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/http-server');

async function boot() {
  const app = createApp();
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const call = async (p, { session, method = 'GET', body } = {}) => {
    const res = await fetch(base + p, {
      method,
      headers: { 'content-type': 'application/json', ...(session ? { 'x-demo-session': session } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
  return { app, call, close: () => app.server.close() };
}

test('visitors have isolated replay memory and activity', async () => {
  const { call, close } = await boot();
  try {
    const samples = (await call('/api/samples')).body;
    const payload = { attestation: samples.valid.attestation, trust: 'sandbox', policy: {}, consume: true };
    const a1 = await call('/api/verify', { method: 'POST', session: 'visitor-AAAAAAAA', body: payload });
    const a2 = await call('/api/verify', { method: 'POST', session: 'visitor-AAAAAAAA', body: payload });
    const b1 = await call('/api/verify', { method: 'POST', session: 'visitor-BBBBBBBB', body: payload });
    assert.equal(a1.body.verdict, 'accepted');
    assert.equal(a2.body.verdict, 'rejected', 'same visitor: replay is blocked');
    assert.equal(b1.body.verdict, 'accepted', 'other visitor: unaffected');

    const histA = (await call('/api/history', { session: 'visitor-AAAAAAAA' })).body.history;
    const histB = (await call('/api/history', { session: 'visitor-BBBBBBBB' })).body.history;
    assert.equal(histA.length, 2);
    assert.equal(histB.length, 1);

    await call('/api/history', { method: 'DELETE', session: 'visitor-AAAAAAAA' });
    assert.equal((await call('/api/history', { session: 'visitor-AAAAAAAA' })).body.history.length, 0);
    assert.equal((await call('/api/history', { session: 'visitor-BBBBBBBB' })).body.history.length, 1, 'clearing one visitor leaves the other');
  } finally {
    close();
  }
});

test('invalid session ids fall back to the shared default scope', async () => {
  const { call, close } = await boot();
  try {
    const samples = (await call('/api/samples')).body;
    const payload = { attestation: samples.valid.attestation, trust: 'sandbox', policy: {}, consume: true };
    assert.equal((await call('/api/verify', { method: 'POST', session: '../../etc', body: payload })).body.verdict, 'accepted');
    assert.equal((await call('/api/verify', { method: 'POST', body: payload })).body.verdict, 'rejected', 'bad id and no id share the default scope');
  } finally {
    close();
  }
});

test('protected API replay memory is per visitor too', async () => {
  const { app, call, close } = await boot();
  try {
    const base = `http://127.0.0.1:${app.server.address().port}`;
    const att = JSON.stringify((await call('/api/samples')).body.valid.attestation);
    const hit = async (session) => {
      const res = await fetch(`${base}/api/protected`, { headers: { 'x-primus-attestation': att, 'x-trust': 'sandbox', 'x-demo-session': session } });
      return res.status;
    };
    assert.equal(await hit('visitor-CCCCCCCC'), 200);
    assert.equal(await hit('visitor-CCCCCCCC'), 403, 'replay blocked for the same visitor');
    assert.equal(await hit('visitor-DDDDDDDD'), 200, 'other visitor is unaffected');
  } finally {
    close();
  }
});