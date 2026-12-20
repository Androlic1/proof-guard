'use strict';

/* Proof Guard dashboard. Vanilla JS, no dependencies.
   All untrusted content (attestation fields) is inserted with textContent only. */

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];

function h(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return node;
}

const state = { config: null, presets: {}, samples: {}, trust: 'sandbox', report: null, sampleKey: null, presetKey: null, jsonMode: false, snip: 'express' };

const OPS = ['gte', 'gt', 'lte', 'lt', 'eq', 'neq', 'in', 'nin', 'exists', 'startsWith', 'endsWith', 'matches'];
const OP_LABEL = { gte: '≥', gt: '>', lte: '≤', lt: '<', eq: '=', neq: '≠', in: 'is one of', nin: 'is none of', exists: 'exists', startsWith: 'starts with', endsWith: 'ends with', matches: 'matches /regex/' };

const SESSION = (() => {
  try {
    let id = sessionStorage.getItem('pg-session');
    if (!id) { id = crypto.randomUUID().replace(/-/g, ''); sessionStorage.setItem('pg-session', id); }
    return id;
  } catch { return 'anon' + Math.random().toString(36).slice(2, 12); }
})();

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, headers: { ...(options.headers || {}), 'x-demo-session': SESSION } });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, body };
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('show'), 2200);
}

/* ------------------------------------------------------------------ tabs */
function showTab(name) {
  $$('.tab').forEach((t) => {
    const on = t.dataset.tab === name;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', String(on));
  });
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${name}`));
  if (name === 'activity') loadActivity();
  if (name === 'api') renderSnippet();
}
$$('.tab').forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));

/* ------------------------------------------------------------------ attestation input */
function parseAttestationText(text) {
  const raw = text.trim();
  if (!raw) return { empty: true };
  try {
    return { value: JSON.parse(raw) };
  } catch {
    /* maybe base64 */
  }
  try {
    return { value: JSON.parse(atob(raw)) };
  } catch {
    return { error: 'Not valid JSON' };
  }
}

function refreshAttState() {
  const el = $('#attState');
  const p = parseAttestationText($('#attInput').value);
  el.className = 'state';
  if (p.empty) {
    el.textContent = 'Waiting for input';
    el.classList.add('muted');
  } else if (p.error) {
    el.textContent = `✕ ${p.error}`;
    el.classList.add('bad');
  } else {
    let host = '';
    try { host = new URL(p.value.request.url).hostname; } catch { /* ignore */ }
    el.textContent = `✓ Valid JSON${host ? ' · ' + host : ''}`;
    el.classList.add('ok');
  }
}

function setAttestation(obj, key) {
  $('#attInput').value = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  state.sampleKey = key || null;
  $$('#sampleChips .chip').forEach((c) => c.classList.toggle('on', c.dataset.key === key));
  refreshAttState();
}

$('#attInput').addEventListener('input', () => {
  state.sampleKey = null;
  $$('#sampleChips .chip').forEach((c) => c.classList.remove('on'));
  refreshAttState();
});
$('#btnClearAtt').addEventListener('click', () => { setAttestation('', null); $('#attInput').focus(); });
$('#btnFormat').addEventListener('click', () => {
  const p = parseAttestationText($('#attInput').value);
  if (p.value) setAttestation(p.value, state.sampleKey); else toast('Nothing to format');
});

const drop = $('#drop');
['dragenter', 'dragover'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', async (ev) => {
  const file = ev.dataTransfer.files && ev.dataTransfer.files[0];
  if (!file) return;
  if (file.size > 200_000) return toast('File is too large for an attestation');
  setAttestation(await file.text(), null);
  toast(`Loaded ${file.name}`);
});

function renderTrust() {
  const strict = state.config.strict;
  $('#trustSandbox').disabled = strict;
  $('#trustSandbox').title = strict ? 'Disabled: server runs in strict mode' : 'Public test key for demos';
  $('#trustPrimus').classList.toggle('active', state.trust === 'primus');
  $('#trustSandbox').classList.toggle('active', state.trust === 'sandbox');
}
function setTrust(t) { state.trust = t; renderTrust(); }
$('#trustPrimus').addEventListener('click', () => setTrust('primus'));
$('#trustSandbox').addEventListener('click', () => setTrust('sandbox'));

function renderSamples() {
  const box = $('#sampleChips');
  box.replaceChildren();
  if (state.config.strict) {
    box.append(h('span', { class: 'muted' }, 'Strict mode: only real Primus proofs are accepted.'));
    return;
  }
  const tone = { valid: 'good', live: 'good', stale: 'mid', tampered: 'bad', wrongHost: 'bad', lowValue: 'mid' };
  for (const [key, s] of Object.entries(state.samples)) {
    box.append(h('button', { class: 'chip', type: 'button', 'data-key': key, title: s.description, onclick: () => pickSample(key, s) }, h('i', { class: tone[key] || 'mid' }), s.title));
  }
}

/** Load a sample. A stored real proof is old by nature, so its max age is relaxed (and restored afterwards). */
async function pickSample(key, s) {
  // Generated samples carry "now" timestamps: fetch a fresh copy so they never look stale just because the page was open a while.
  if (!s.relaxMaxAgeSeconds) {
    const fresh = await api('/api/samples');
    if (fresh.ok && fresh.body[key]) s = fresh.body[key];
  }
  if (state.jsonMode) setJsonMode(false);
  const ageInput = $('#fMaxAge');
  if (s.relaxMaxAgeSeconds) {
    if (state.savedMaxAge === undefined) state.savedMaxAge = ageInput.value;
    ageInput.value = s.relaxMaxAgeSeconds;
    toast('Stored real proof: max age relaxed to 1 year for this check');
  } else if (state.savedMaxAge !== undefined) {
    ageInput.value = state.savedMaxAge;
    state.savedMaxAge = undefined;
  }
  setAttestation(s.attestation, key);
  setTrust(s.trust || 'sandbox');
  // Trying a sample is a preview: it does not use up the proof, so you can click it again.
  verify({ dry: true });
}

/* ------------------------------------------------------------------ policy form */
function csv(v) { return v.split(',').map((s) => s.trim()).filter(Boolean); }

function ruleRow(rule = { key: '', op: 'gte', value: '' }) {
  const key = h('input', { type: 'text', placeholder: 'field, e.g. followers', value: rule.key, spellcheck: 'false', 'aria-label': 'Field' });
  const op = h('select', { 'aria-label': 'Operator' }, OPS.map((o) => h('option', { value: o, selected: o === rule.op }, OP_LABEL[o])));
  const shown = Array.isArray(rule.value) ? rule.value.join(', ') : rule.value ?? '';
  const val = h('input', { type: 'text', placeholder: 'value', value: shown, spellcheck: 'false', 'aria-label': 'Value' });
  const toggle = () => { val.style.visibility = op.value === 'exists' ? 'hidden' : 'visible'; };
  op.addEventListener('change', toggle);
  toggle();
  const row = h('div', { class: 'rule' }, key, op, val, h('button', { class: 'x', type: 'button', title: 'Remove rule', 'aria-label': 'Remove rule', onclick: () => { row.remove(); emptyRules(); } }, '×'));
  row.read = () => {
    const k = key.value.trim();
    if (!k) return null;
    const o = op.value;
    if (o === 'exists') return { key: k, op: o };
    const raw = val.value.trim();
    const coerce = (s) => (s !== '' && Number.isFinite(Number(s)) ? Number(s) : s);
    return { key: k, op: o, value: o === 'in' || o === 'nin' ? csv(raw).map(coerce) : coerce(raw) };
  };
  return row;
}

function emptyRules() {
  const list = $('#ruleList');
  $('.rules-empty', list)?.remove();
  if (!$$('.rule', list).length) list.append(h('div', { class: 'rules-empty' }, 'No rules: any proven data is accepted.'));
}

$('#btnAddRule').addEventListener('click', () => {
  $('#ruleList .rules-empty')?.remove();
  const row = ruleRow();
  $('#ruleList').append(row);
  $('input', row).focus();
});

function policyFromForm() {
  const p = {};
  const name = state.presetKey && state.presets[state.presetKey] ? state.presets[state.presetKey].policy.name : null;
  if (name) p.name = name;
  const age = $('#fMaxAge').value.trim();
  if (age !== '') p.maxAgeSeconds = Number(age);
  const hosts = csv($('#fHosts').value);
  if (hosts.length) p.allowedHosts = hosts;
  const methods = csv($('#fMethods').value).map((m) => m.toUpperCase());
  if (methods.length) p.allowedMethods = methods;
  const paths = csv($('#fPaths').value);
  if (paths.length) p.pathPrefixes = paths;
  const rec = $('#fRecipient').value.trim();
  if (rec) p.recipient = rec;
  const rules = $$('.rule').map((r) => r.read()).filter(Boolean);
  if (rules.length) p.requiredFields = rules;
  p.requireHttps = $('#fHttps').checked;
  p.replayProtection = $('#fReplay').checked;
  return p;
}

function policyToForm(p) {
  $('#fMaxAge').value = p.maxAgeSeconds ?? '';
  $('#fHosts').value = (p.allowedHosts || []).join(', ');
  $('#fMethods').value = (p.allowedMethods || []).join(', ');
  $('#fPaths').value = (p.pathPrefixes || []).join(', ');
  $('#fRecipient').value = p.recipient || '';
  $('#fHttps').checked = p.requireHttps ?? true;
  $('#fReplay').checked = p.replayProtection ?? true;
  const list = $('#ruleList');
  list.replaceChildren();
  (p.requiredFields || []).forEach((r) => list.append(ruleRow(r)));
  emptyRules();
}

function currentPolicy() {
  if (!state.jsonMode) return { policy: policyFromForm() };
  try {
    const policy = JSON.parse($('#policyJson').value);
    return { policy };
  } catch (e) {
    return { error: 'Policy JSON is invalid: ' + e.message };
  }
}

function setJsonMode(on) {
  if (on === state.jsonMode) return;
  if (on) {
    $('#policyJson').value = JSON.stringify(policyFromForm(), null, 2);
  } else {
    try { policyToForm(JSON.parse($('#policyJson').value)); } catch { toast('Fix the JSON first, the form can not load it'); return; }
  }
  state.jsonMode = on;
  $('#policyForm').classList.toggle('hidden', on);
  $('#policyJsonWrap').classList.toggle('hidden', !on);
  $('#modeForm').classList.toggle('active', !on);
  $('#modeJson').classList.toggle('active', on);
}
$('#modeForm').addEventListener('click', () => setJsonMode(false));
$('#modeJson').addEventListener('click', () => setJsonMode(true));
$('#policyJson').addEventListener('input', () => {
  const el = $('#policyState');
  try { JSON.parse($('#policyJson').value); el.textContent = '✓ Valid JSON'; el.className = 'state ok'; } catch (e) { el.textContent = '✕ ' + e.message; el.className = 'state bad'; }
});

function renderPresets() {
  const box = $('#presetCards');
  box.replaceChildren();
  for (const [key, p] of Object.entries(state.presets)) {
    box.append(h('button', { class: 'preset', type: 'button', 'data-key': key, onclick: () => applyPreset(key) }, h('b', {}, p.title), h('span', {}, p.description)));
  }
}
function applyPreset(key) {
  state.presetKey = key;
  $$('.preset').forEach((c) => c.classList.toggle('on', c.dataset.key === key));
  const policy = state.presets[key].policy;
  policyToForm(policy);
  if (state.jsonMode) $('#policyJson').value = JSON.stringify(policy, null, 2);
}

/* ------------------------------------------------------------------ verification */
let verifying = false;
async function verify(opts = {}) {
  if (verifying) return;
  const dry = opts.dry === true || $('#fDry').checked;
  const text = $('#attInput').value;
  if (!text.trim()) { toast('Paste or pick an attestation first'); $('#attInput').focus(); return; }
  const p = currentPolicy();
  if (p.error) { toast(p.error); return; }
  const parsed = parseAttestationText(text);
  verifying = true;
  const btn = $('#btnVerify');
  btn.disabled = true;
  try {
    const res = await api('/api/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ attestation: parsed.value ?? text, policy: p.policy, trust: state.trust, consume: !dry }),
    });
    if (!res.ok) { toast(res.body.message || `Request failed (${res.status})`); return; }
    state.report = res.body;
    renderReport(res.body);
    updateCount();
  } catch (e) {
    toast('Could not reach the server');
  } finally {
    verifying = false;
    btn.disabled = false;
  }
}
$('#btnVerify').addEventListener('click', () => verify());
document.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); verify(); } });

const ICON = { pass: '✓', fail: '✕', skip: '–' };
const TITLE = { accepted: 'Proof accepted', rejected: 'Proof rejected', invalid: 'Invalid input' };

function renderReport(r) {
  const card = $('#cardVerdict');
  card.className = `card verdict ${r.verdict}`;
  $('#verdictEmpty').classList.add('hidden');
  $('#verdictBody').classList.remove('hidden');

  const active = r.checks.filter((c) => c.status !== 'skip');
  const passed = active.filter((c) => c.status === 'pass').length;
  const frac = active.length ? passed / active.length : 0;
  const arc = $('#ringArc');
  arc.style.strokeDashoffset = '327';
  requestAnimationFrame(() => requestAnimationFrame(() => { arc.style.strokeDashoffset = String(327 * (1 - frac)); }));
  $('#ringIcon').textContent = r.ok ? '✓' : r.verdict === 'invalid' ? '!' : '✕';

  $('#verdictTitle').textContent = TITLE[r.verdict];
  const failed = r.checks.filter((c) => c.status === 'fail');
  $('#verdictSub').textContent = r.ok ? `All ${passed} active checks passed.` : failed.length === 1 ? `1 check failed: ${failed[0].label.toLowerCase()}.` : `${failed.length} checks failed.`;

  const meta = $('#verdictMeta');
  meta.replaceChildren();
  if (r.id) meta.append(h('span', { class: 'tag', title: 'Proof id used for replay protection' }, `id ${r.id.slice(0, 10)}`));
  meta.append(h('span', { class: 'tag' }, r.trust === 'sandbox' ? 'sandbox attestor' : 'Primus attestor'));
  if (r.ageLabel && r.attestation) meta.append(h('span', { class: 'tag' }, r.ageLabel));

  const list = $('#checks');
  list.replaceChildren();
  r.checks.forEach((c, i) => {
    list.append(h('li', { class: `check ${c.status}`, style: `animation-delay:${i * 70}ms` }, h('span', { class: 'ico' }, ICON[c.status]), h('div', {}, h('b', {}, c.label), h('span', {}, c.detail))));
  });

  const block = $('#dataBlock');
  if (r.attestation) {
    block.classList.remove('hidden');
    // Never present data as "proven" when the signature did not verify.
    const sigOk = (r.checks.find((c) => c.id === 'signature') || {}).status === 'pass';
    $('#dataTitle').textContent = sigOk ? 'Proven data' : 'Claimed data · NOT verified, do not trust';
    $('#dataTitle').style.color = sigOk ? '' : 'var(--fail)';
    const dl = $('#dataList');
    dl.replaceChildren();
    const entries = Object.entries(r.attestation.fields || {});
    if (!entries.length) dl.append(h('dt', {}, '—'), h('dd', {}, 'no fields'));
    for (const [k, v] of entries) dl.append(h('dt', {}, k), h('dd', {}, typeof v === 'object' ? JSON.stringify(v) : String(v)));
    const rl = $('#reqList');
    rl.replaceChildren();
    const a = r.attestation;
    for (const [k, v] of [['method', a.method], ['url', a.url], ['wallet', a.recipient], ['signed at', Number.isFinite(a.timestampMs) ? new Date(a.timestampMs).toISOString() : '—'], ['proof id', r.id]]) rl.append(h('dt', {}, k), h('dd', {}, v ?? '—'));
  } else {
    block.classList.add('hidden');
  }
}

$('#btnCopy').addEventListener('click', async () => {
  if (!state.report) return;
  try { await navigator.clipboard.writeText(JSON.stringify(state.report, null, 2)); toast('Report copied'); } catch { toast('Copy failed'); }
});
$('#btnDownload').addEventListener('click', () => {
  if (!state.report) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(state.report, null, 2)], { type: 'application/json' }));
  const a = h('a', { href: url, download: `proof-report-${(state.report.id || 'input').slice(0, 8)}.json` });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
});

/* ------------------------------------------------------------------ protected API tab */
function compactAttestation() {
  const p = parseAttestationText($('#attInput').value);
  return p.value ? JSON.stringify(p.value) : null;
}

async function callProtected(withProof) {
  const headers = {};
  if (withProof) {
    const att = compactAttestation();
    if (!att) return toast('Add an attestation on the Verify tab first');
    headers['x-primus-attestation'] = att;
    headers['x-trust'] = state.trust;
  }
  const started = performance.now();
  headers['x-demo-session'] = SESSION;
  const res = await fetch('/api/protected', { headers });
  const body = await res.json().catch(() => ({}));
  const ms = Math.round(performance.now() - started);
  $('#resp').classList.remove('hidden');
  const st = $('#respStatus');
  st.textContent = `${res.status} ${res.statusText || (res.ok ? 'OK' : '')}`.trim();
  st.className = `status ${res.ok ? 'ok' : 'bad'}`;
  $('#respTime').textContent = `${ms} ms`;
  $('#respBody').textContent = JSON.stringify(body, null, 2);
  updateCount();
}
$('#btnCall').addEventListener('click', () => callProtected(true));
$('#btnCallNone').addEventListener('click', () => callProtected(false));

const SNIPPETS = {
  express: () => `const express = require('express');
const { proofGuard } = require('proof-guard');

const app = express();

app.post('/claim',
  proofGuard({ policy: ${JSON.stringify(state.config?.demoPolicy ?? {}, null, 2).split('\n').join('\n  ')} }),
  (req, res) => res.json({ welcome: req.proof.fields.login })
);`,
  curl: () => `curl -i http://127.0.0.1:4317/api/protected \\
  -H "X-Primus-Attestation: $(cat attestation.json | tr -d '\\n')"`,
  cli: () => `# verify a file against a policy (exit code 0 = accepted)
proof-guard verify attestation.json --policy policy.json

# run this dashboard
proof-guard serve --port 4317`,
};
function renderSnippet() {
  $('#snippet').textContent = SNIPPETS[state.snip]();
  $$('[data-snip]').forEach((b) => b.classList.toggle('active', b.dataset.snip === state.snip));
}
$$('[data-snip]').forEach((b) => b.addEventListener('click', () => { state.snip = b.dataset.snip; renderSnippet(); }));
$('#btnCopySnippet').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('#snippet').textContent); toast('Snippet copied'); } catch { toast('Copy failed'); } });

/* ------------------------------------------------------------------ activity */
function ago(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
}
async function loadActivity() {
  const { body } = await api('/api/history');
  const list = $('#activityList');
  list.replaceChildren();
  $('#activityCount').textContent = body.history.length;
  $('#activitySub').textContent = body.history.length ? `${body.history.length} recent · ${body.replayStoreSize} proof${body.replayStoreSize === 1 ? '' : 's'} remembered for replay protection` : 'Nothing yet. Verify a proof to see it here.';
  if (!body.history.length) list.append(h('div', { class: 'empty-act' }, 'No activity yet'));
  for (const e of body.history) {
    list.append(h('div', { class: 'act' }, h('span', { class: `badge ${e.verdict}` }, e.verdict), h('div', {}, h('b', {}, e.id ? e.id.slice(0, 12) : 'unparsable input'), h('small', {}, [e.host || 'unknown source', e.via === 'api' ? 'via protected API' : 'via dashboard', ...(e.failed.length ? [`failed: ${e.failed.join(', ')}`] : [])].join(' · '))), h('time', {}, ago(e.at))));
  }
}
async function updateCount() {
  const { body } = await api('/api/history');
  $('#activityCount').textContent = body.history.length;
}
$('#btnClearHistory').addEventListener('click', async () => { await api('/api/history', { method: 'DELETE' }); toast('History and replay memory cleared'); loadActivity(); });

/* ------------------------------------------------------------------ boot */
async function boot() {
  const [cfg, presets] = await Promise.all([api('/api/config'), api('/api/presets')]);
  state.config = cfg.body;
  state.presets = presets.body;
  if (!state.config.strict) state.samples = (await api('/api/samples')).body;

  const pill = $('#modePill');
  pill.classList.add(state.config.strict ? 'strict' : 'sandbox');
  $('#modeText').textContent = state.config.strict ? 'Strict · Primus attestor only' : 'Demo · sandbox attestor enabled';
  $('#footAttestor').textContent = `attestor ${state.config.attestors.primus.slice(0, 8)}…${state.config.attestors.primus.slice(-4)}`;
  $('#demoPolicy').textContent = JSON.stringify(state.config.demoPolicy, null, 2);

  state.trust = state.config.strict ? 'primus' : 'sandbox';
  renderTrust();
  renderPresets();
  renderSamples();
  applyPreset('github');
  renderSnippet();

  // Deep links: /?sample=live  /?tab=api  /?tab=activity
  const q = new URLSearchParams(location.search);
  const wanted = q.get('sample');
  if (!state.config.strict && wanted && state.samples[wanted]) {
    await pickSample(wanted, state.samples[wanted]);
  } else if (!state.config.strict && state.samples.valid) {
    setAttestation(state.samples.valid.attestation, 'valid');
    await verify({ dry: true });
  }
  if (['api', 'activity'].includes(q.get('tab'))) showTab(q.get('tab'));
  updateCount();
}
boot().catch(() => toast('Could not load the dashboard data'));
