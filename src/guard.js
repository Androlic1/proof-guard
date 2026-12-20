'use strict';

const { inspect } = require('./pipeline');
const { createVerifier } = require('./verifier');
const { createMemoryStore } = require('./store');

/**
 * Drop-in middleware (Express, Connect, or plain `http`) that only lets a
 * request through when it carries a valid zkTLS proof satisfying `policy`.
 *
 *   app.post('/claim', proofGuard({ policy }), (req, res) => res.json(req.proof));
 *
 * The proof is read from the `X-Primus-Attestation` header (JSON or base64 JSON)
 * or from `req.body.attestation`. On success `req.proof` holds the verified
 * fields; on failure the response is 401 (no/invalid proof) or 403 (policy).
 */
function proofGuard({ policy = {}, verifier = createVerifier(), store = createMemoryStore(), header = 'x-primus-attestation', onResult } = {}) {
  return function proofGuardMiddleware(req, res, next) {
    const raw = (req.headers && req.headers[header]) || (req.body && req.body.attestation);

    if (!raw) {
      return reply(res, 401, { error: 'proof_required', message: `Send a Primus attestation in the "${header}" header.` });
    }

    const result = inspect({ input: raw, policy, verifier, store });
    if (onResult) {
      try {
        onResult(result, req);
      } catch {
        /* user callback must never break the request */
      }
    }

    if (result.ok) {
      req.proof = { id: result.id, fields: result.attestation.fields, source: result.attestation.url, recipient: result.attestation.recipient, timestamp: result.attestation.timestampMs };
      return next();
    }

    const status = result.verdict === 'invalid' || result.checks.some((c) => c.id === 'signature' && c.status === 'fail') ? 401 : 403;
    return reply(res, status, {
      error: 'proof_rejected',
      message: result.checks.filter((c) => c.status === 'fail').map((c) => `${c.label}: ${c.detail}`).join(' | '),
      checks: result.checks,
    });
  };
}

function reply(res, status, body) {
  if (typeof res.status === 'function' && typeof res.json === 'function') return res.status(status).json(body);
  const text = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(text) });
  res.end(text);
}

module.exports = { proofGuard };
