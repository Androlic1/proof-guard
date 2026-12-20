'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeSecret, redact, attest } = require('../src/live');

test('normalizeSecret restores a dropped leading zero (odd length hex)', () => {
  assert.equal(normalizeSecret('0xabc'), '0x0abc');
  assert.equal(normalizeSecret('0xabcd'), '0xabcd');
  assert.equal(normalizeSecret('  0xabc  '), '0x0abc');
  assert.equal(normalizeSecret('plain-secret'), 'plain-secret');
  assert.equal(normalizeSecret(undefined), '');
});

test('redact removes secrets from any text, with and without 0x prefix', () => {
  const secret = '0xdeadbeefcafe';
  const text = `bad value "${secret}" and ${secret.slice(2)} again`;
  const out = redact(text, [secret]);
  assert.ok(!out.includes('deadbeef'));
  assert.match(out, /\*\*\*/);
  assert.equal(redact('nothing here', [undefined, '']), 'nothing here');
});

test('attest refuses to run without credentials and never touches the network', async () => {
  await assert.rejects(() => attest({ request: { url: 'https://example.com' }, resolves: [{ keyName: 'a', parsePath: '$.a' }] }, { env: { PRIMUS_APP_ID: '', PRIMUS_APP_SECRET: '' } }), /Missing PRIMUS_APP_ID/);
});

test('attest validates its configuration before doing anything', async () => {
  const env = { PRIMUS_APP_ID: '0x' + '1'.repeat(40), PRIMUS_APP_SECRET: '0x' + '2'.repeat(64) };
  await assert.rejects(() => attest({}, { env }), /request\.url/);
  await assert.rejects(() => attest({ request: { url: 'https://x.y' }, resolves: [] }, { env }), /resolves/);
});
