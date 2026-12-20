# Proof Guard

**A verification gateway for [Primus](https://primuslabs.xyz) zkTLS attestations.**
A valid signature only tells you a proof is *authentic*. It does not tell you whether it is *good enough for your app*: is it fresh, from the right website, showing the right values, bound to the right wallet, and not already used? Proof Guard answers all of that in one call, explains every decision, and ships as a dashboard, a CLI and a drop-in middleware.

**Live demo:** https://proof-guard-swart.vercel.app  \n**Source:** https://github.com/Androlic1/proof-guard\n\n![Proof Guard accepting a real Primus attestation](docs/img/verify-accepted.png)

| | |
|---|---|
| **Real, not mocked** | Verified against a genuine attestation produced through the Primus network and signed by the production attestor (`0x5Ed3â€¦C14d`). See [Evidence](#evidence). |
| **Explained verdicts** | Eight named checks, each with a human readable reason, in the UI, CLI and API. |
| **Safe by default** | Fail-closed rules, replay protection, strict mode, no secrets in logs, hardened server. |
| **Zero-friction** | One small dependency set, works offline for verification, `npm install` works on any machine. |
| **66 automated tests** | Including tests on the real attestation and a mutation check that proves the tests catch broken verification. |

---

## Quick start

Requires **Node.js 18+**.

```bash
npm install
npm test            # 66 tests
npm start           # dashboard at http://127.0.0.1:4317
```

> `npm install` skips install scripts on purpose (see `.npmrc`): the Primus SDK tries to compile an *optional* native module that needs Python and a C++ toolchain. Proof Guard only uses the pure-JavaScript signature verification, so nothing is lost and installs work everywhere.

Open the dashboard and click **Real Primus proof**: a genuine attestation is verified against the production attestor.

## The checks

Every proof goes through the same pipeline. Each step produces `pass`, `fail` or `skip` with a reason.

| # | Check | What it proves |
|---|---|---|
| 1 | **Well formed** | The attestation has every field the SDK produces, with the right types. |
| 2 | **Signature is authentic** | Signer recovered from the signed digest equals the trusted attestor. Uses the SDK's own `encodeAttestation` and cross-checks the SDK's `verifyAttestation`; both must agree. |
| 3 | **Attestor is trusted** | Optional extra allow-list of attestor addresses. |
| 4 | **Proof is fresh** | Age is within `maxAgeSeconds` (and not from the future). |
| 5 | **Data source is allowed** | HTTPS, host (wildcards ok), method and path prefix. |
| 6 | **Bound to the expected wallet** | `recipient` equals the wallet you expect. |
| 7 | **Proven data satisfies the rules** | Field rules such as `followers >= 100`. |
| 8 | **Proof was not used before** | Replay protection. A proof is only *consumed* when every other check passed, so a rejected proof never burns its id. |

## Policies

```json
{
  "name": "GitHub reputation gate",
  "maxAgeSeconds": 300,
  "requireHttps": true,
  "allowedHosts": ["api.github.com"],
  "allowedMethods": ["GET"],
  "pathPrefixes": ["/users/"],
  "requiredFields": [
    { "key": "login", "op": "exists" },
    { "key": "followers", "op": "gte", "value": 100 }
  ],
  "replayProtection": true
}
```

| Key | Meaning |
|---|---|
| `maxAgeSeconds` | Maximum proof age. `maxFutureSkewSeconds` (default 60) tolerates clock drift. |
| `requireHttps` | Default `true`. |
| `allowedHosts` | Exact hosts or `*.example.com`. A wildcard never matches the bare domain. |
| `allowedMethods`, `pathPrefixes` | Restrict the proven request. |
| `recipient` | Wallet the proof must be bound to (case-insensitive). |
| `attestors` | Extra trusted attestor addresses. |
| `requiredFields` | `[{ key, op, value }]` with `eq neq gt gte lt lte in nin exists startsWith endsWith matches`. Keys accept JSONPath-style (`$.a.b[0]`). Numeric operators coerce numeric strings (Primus returns `"25723"`). Invalid regexes and non-numbers **fail closed**. |
| `replayProtection` | Default `true`. |

More in [`examples/policies`](examples/policies).

## Use it as middleware

Works with Express, Connect or plain `http`.

```js
const express = require('express');
const { proofGuard } = require('proof-guard');

const app = express();

app.post('/claim',
  proofGuard({ policy: { maxAgeSeconds: 120, allowedHosts: ['api.github.com'],
                         requiredFields: [{ key: 'followers', op: 'gte', value: 100 }] } }),
  (req, res) => res.json({ welcome: req.proof.fields.login }));
```

The proof travels in the `X-Primus-Attestation` header (JSON or base64 JSON). Responses: **401** no or forged proof, **403** authentic but rejected by policy, with the full list of checks in the body. In production pass a shared store (`createFileStore`, or your own object with `has/add`) so replays are blocked across restarts and instances.

## CLI

```bash
proof-guard verify attestation.json --policy policy.json   # exit 0 accepted, 1 rejected, 2 invalid
proof-guard verify attestation.json --preset github --replay-db seen.json --json
proof-guard serve --port 4317            # dashboard (demo mode)
proof-guard serve --strict               # production: only the real Primus attestor
proof-guard sandbox out.json --field followers=250   # demo attestation, public test key
proof-guard attest --config examples/github-user.request.json --out proof.json   # LIVE proof
```

## Deploy

* **Vercel** (demo): import the repo. `vercel.json` and `api/index.js` are already set up; the dashboard is served statically and the API runs as one serverless function. State is per warm instance, so use it as a demo.
* **Docker** (production default is `--strict`): `docker build -t proof-guard . && docker run -p 4317:4317 proof-guard`
* **CI**: `.github/workflows/ci.yml` runs the tests on Node 18, 20 and 22.

## Creating live attestations

```bash
cp .env.example .env        # fill PRIMUS_APP_ID and PRIMUS_APP_SECRET from https://dev.primuslabs.xyz
npm run attest -- --config examples/github-user.request.json --out proof.json
npm run verify -- proof.json --preset github     # run it soon: the preset allows proofs up to 5 minutes old
```

Each app gets a free quota of proofs from Primus. Verification itself needs no credentials and no network.

## Evidence

* [`examples/primus-live-attestation.json`](examples/primus-live-attestation.json) is a **genuine** attestation produced through the Primus network (GitHub profile of `octocat`). It is checked into the repo, contains no credentials, and is verified offline by the test-suite with the **production** verifier.
* `test/real-proof.test.js` asserts that the real proof verifies, that changing *any* signed field (data, login, url, timestamp, recipient) breaks the signature, that the sandbox key and the production key are not interchangeable, and that policy, freshness and replay behave correctly on real data.
* A mutation check was run by deliberately breaking signature verification: the suite failed (7 and 4 tests for two different breakages) and passed again after restoring the code.

## Architecture

```
            â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ Proof Guard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
 attestationâ”‚ parse â†’ shape â†’ signature â†’ attestor â†’  â”‚ verdict + 8 explained checks
 â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–ºâ”‚ freshness â†’ source â†’ wallet â†’ fields â†’  â”‚â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â–º
   policy   â”‚ replay (consume only if all passed)     â”‚   dashboard Â· CLI Â· middleware
            â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                           â”‚
               Primus SDK (encodeAttestation, verifyAttestation, attestor address)
```

| File | Role |
|---|---|
| `src/pipeline.js` | Orchestrates all checks and builds the report. |
| `src/verifier.js` | Signature check (production attestor, or the sandbox key for demos). |
| `src/policy.js` | Pure, side-effect free rules engine. |
| `src/store.js` | Replay memory (in-memory or atomic JSON file). |
| `src/guard.js` | Express/Connect/`http` middleware. |
| `src/http-server.js` | Dependency-free HTTP server and API for the dashboard. |
| `src/live.js` | Live attestation through the SDK. |
| `public/` | The dashboard (vanilla JS, no build step, no external requests). |

## Security notes

* **Sandbox attestor.** Demos use a *public* test key. `proof-guard serve --strict` (and `npm run start:strict`) removes it entirely; the API then answers 403 for sandbox trust.
* **What the signature covers.** recipient, request, response resolves, data, conditions, timestamp and addition params. The `attestors` array is *not* signed, so treat the attestor allow-list as defence in depth and rely on the signature check.
* **Trust anchor.** The production verifier trusts the Primus attestor address shipped in the official SDK. Pin the SDK version you audited.
* **Fail closed.** Unknown operators, bad regexes, missing fields, non-numeric values in numeric rules and unparsable timestamps all reject.
* **Server hardening.** Binds to `127.0.0.1` by default, 256 KB body limit, strict CSP, `nosniff`, no CORS, path-traversal protected static files, all untrusted content rendered with `textContent`.
* **Secrets.** `.env` is git-ignored, and error messages from live attestation are scrubbed of credentials.

## Known limitations

* Replay memory is per process unless you use a shared store. The public demo keeps a separate memory per visitor.
* `npm audit` reports advisories in transitive dependencies of the Primus SDK and ethers v5 (for example the `ws` WebSocket library). Proof Guard never opens a WebSocket or an RPC connection, it only recovers signatures offline, so those code paths are not reachable here.
* Timestamps are those reported by the attestor; use `maxAgeSeconds` accordingly.
* Targets the attestation format of the Primus core SDK. Live proofs were tested with `proxytls`; `mpctls` produces the same structure but was not exercised here. On-chain verification is out of scope.
* The Developer Hub showed an app secret with an odd number of hex digits (a dropped leading zero) which the SDK rejects; `src/live.js` restores it automatically.

## Project layout

```
src/        engine, server, CLI
public/     dashboard
test/       core, server, middleware, CLI, live-config and real-proof tests
examples/   real attestation, request config, policies
docs/       screenshots and the PDF overview
```

MIT licensed.
