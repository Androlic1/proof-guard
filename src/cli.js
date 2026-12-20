#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const { inspect } = require('./pipeline');
const { createVerifier } = require('./verifier');
const { createFileStore, createMemoryStore } = require('./store');
const { presets } = require('./presets');
const { signSandbox } = require('./sandbox');

const USE_COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (USE_COLOR ? `\x1b[${code}m${s}\x1b[0m` : s);
const green = (s) => c('32', s);
const red = (s) => c('31', s);
const dim = (s) => c('2', s);
const bold = (s) => c('1', s);

const HELP = `
${bold('proof-guard')}  verify Primus zkTLS attestations against a policy

${bold('Usage')}
  proof-guard verify <attestation.json> [options]
  proof-guard serve  [--port 4317] [--host 127.0.0.1] [--strict]
  proof-guard sandbox <out.json> [--url URL] [--field k=v ...]   create a demo attestation (test key)
  proof-guard attest --config <request.json> [--out file]        create a LIVE attestation (needs Primus credentials)
  proof-guard preset <github|airdrop|fresh>                      print a policy preset

${bold('verify options')}
  --policy <file>     policy JSON (default: freshness only, 5 min)
  --preset <name>     use a built-in policy preset
  --trust <mode>      primus (default) | sandbox
  --replay-db <file>  remember accepted proofs between runs (replay protection)
  --json              machine readable output
  --dry-run           do not record the proof as used

Exit code: 0 accepted, 1 rejected, 2 invalid input or usage.
`;

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const multi = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) flags[key] = true;
      else { (multi[key] ||= []).push(next); flags[key] = next; i++; }
    } else positional.push(a);
  }
  return { flags, positional, multi };
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, '')); // tolerate a UTF-8 BOM (Windows editors)
  } catch (e) {
    throw usageError(`Cannot read JSON from ${file}: ${e.message}`);
  }
}
function usageError(msg) { return Object.assign(new Error(msg), { usage: true }); }

function printReport(r, trust) {
  const head = r.ok ? green('✔ ACCEPTED') : r.verdict === 'invalid' ? red('✖ INVALID INPUT') : red('✖ REJECTED');
  console.log(`\n${head}  ${dim(r.id ? `proof ${r.id.slice(0, 12)} · ${trust} attestor` : '')}\n`);
  for (const k of r.checks) {
    const icon = k.status === 'pass' ? green('✔') : k.status === 'fail' ? red('✖') : dim('–');
    console.log(`  ${icon} ${k.status === 'skip' ? dim(k.label) : bold(k.label)}`);
    console.log(`    ${k.status === 'fail' ? red(k.detail) : dim(k.detail)}`);
  }
  if (r.attestation) {
    const sigOk = (r.checks.find((k) => k.id === 'signature') || {}).status === 'pass';
    console.log(`\n  ${dim('source')}  ${r.attestation.method} ${r.attestation.url}`);
    console.log(`  ${sigOk ? dim('data') + '   ' : red('claimed data (NOT verified, do not trust)')}  ${JSON.stringify(r.attestation.fields)}\n`);
  }
}

async function main(argv) {
  const { flags, positional, multi } = parseArgs(argv);
  const cmd = positional.shift();

  if (!cmd || cmd === 'help' || flags.help) return console.log(HELP);

  if (cmd === 'verify') {
    const file = positional[0];
    if (!file) throw usageError('Missing attestation file.');
    let policy = { maxAgeSeconds: 300, replayProtection: true };
    if (flags.preset) {
      if (!presets[flags.preset]) throw usageError(`Unknown preset "${flags.preset}". Options: ${Object.keys(presets).join(', ')}`);
      policy = presets[flags.preset].policy;
    }
    if (flags.policy) policy = readJson(flags.policy);
    const trust = flags.trust === 'sandbox' ? 'sandbox' : 'primus';
    const store = flags['replay-db'] && typeof flags['replay-db'] === 'string' ? createFileStore(path.resolve(flags['replay-db'])) : createMemoryStore();
    const r = inspect({ input: fs.readFileSync(file, 'utf8'), policy, verifier: createVerifier({ mode: trust }), store, consume: !flags['dry-run'] });
    if (flags.json) console.log(JSON.stringify(r, null, 2));
    else printReport(r, trust);
    process.exitCode = r.ok ? 0 : r.verdict === 'invalid' ? 2 : 1;
    return;
  }

  if (cmd === 'serve') {
    const { start } = require('./http-server');
    const port = flags.port ? Number(flags.port) : 4317;
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw usageError('Invalid --port');
    const app = await start({ port, host: typeof flags.host === 'string' ? flags.host : '127.0.0.1', strict: Boolean(flags.strict) });
    console.log(`\n${bold('Proof Guard')} running at ${green(app.url)}  ${app.strict ? dim('(strict: Primus attestor only)') : dim('(demo: sandbox attestor enabled, use --strict in production)')}\n`);
    return;
  }

  if (cmd === 'sandbox') {
    const out = positional[0];
    const fields = {};
    for (const kv of multi.field || []) {
      const i = kv.indexOf('=');
      if (i < 1) throw usageError(`--field expects key=value, got "${kv}"`);
      const raw = kv.slice(i + 1);
      fields[kv.slice(0, i)] = raw !== '' && Number.isFinite(Number(raw)) ? Number(raw) : raw;
    }
    const att = signSandbox({ url: typeof flags.url === 'string' ? flags.url : 'https://api.github.com/users/octocat', fields: Object.keys(fields).length ? fields : { login: 'octocat', followers: 21000 } });
    const text = JSON.stringify(att, null, 2);
    if (out) { fs.writeFileSync(out, text); console.log(`Wrote sandbox attestation to ${out} ${dim('(signed with the PUBLIC test key: verify with --trust sandbox)')}`); } else console.log(text);
    return;
  }

  if (cmd === 'attest') {
    if (!flags.config || flags.config === true) throw usageError('Missing --config <request.json>');
    const { attest } = require('./live');
    const att = await attest(readJson(flags.config));
    const text = JSON.stringify(att, null, 2);
    if (typeof flags.out === 'string') { fs.writeFileSync(flags.out, text); console.log(`Wrote live attestation to ${flags.out}`); } else console.log(text);
    return;
  }

  if (cmd === 'preset') {
    const p = presets[positional[0]];
    if (!p) throw usageError(`Unknown preset. Options: ${Object.keys(presets).join(', ')}`);
    return console.log(JSON.stringify(p.policy, null, 2));
  }

  throw usageError(`Unknown command "${cmd}". Run proof-guard --help.`);
}

main(process.argv.slice(2))
  .then(() => {
    // `serve` keeps running; every other command must exit even if the SDK left worker threads behind.
    if (process.argv[2] !== 'serve') process.stdout.write('', () => process.exit(process.exitCode || 0));
  })
  .catch((err) => {
    console.error(red(`Error: ${err.message}`));
    if (!err.usage && process.env.DEBUG) console.error(err.stack);
    process.exit(2);
  });
