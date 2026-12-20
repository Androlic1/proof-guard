'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { inspect } = require('./pipeline');
const { createVerifier } = require('./verifier');
const { createMemoryStore } = require('./store');
const { proofGuard } = require('./guard');
const { samples, SANDBOX_ADDRESS } = require('./sandbox');
const { presets } = require('./presets');
const pkg = require('../package.json');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon',
};
const MAX_BODY = 256 * 1024;

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
};

function send(res, status, body, headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(text),
    'cache-control': 'no-store',
    ...SECURITY_HEADERS,
    ...headers,
  });
  res.end(text);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('Request body too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Body is not valid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

/**
 * @param {{strict?: boolean, store?: object, demoPolicy?: object}} [options]
 *   strict: only the real Primus attestor is trusted (sandbox key disabled).
 */
function createApp(options = {}) {
  const strict = Boolean(options.strict);
  const verifiers = { primus: createVerifier({ mode: 'primus' }), sandbox: strict ? null : createVerifier({ mode: 'sandbox' }) };
  const demoPolicy = options.demoPolicy || presets.github.policy;

  // Every visitor of the dashboard gets an isolated replay memory and activity log, so several people
  // can try the same proof at once without affecting each other. The scope comes from an opaque
  // random id the dashboard keeps in sessionStorage; without it everything shares the "default" scope.
  const scopes = new Map();
  const MAX_SCOPES = 500;
  function scopeFor(req) {
    const raw = String(req.headers['x-demo-session'] || '');
    const id = /^[A-Za-z0-9_-]{8,64}$/.test(raw) ? raw : 'default';
    let s = scopes.get(id);
    if (s) {
      scopes.delete(id); // refresh LRU order
      scopes.set(id, s);
      return s;
    }
    if (scopes.size >= MAX_SCOPES) scopes.delete(scopes.keys().next().value);
    const history = [];
    const store = id === 'default' && options.store ? options.store : createMemoryStore();
    const protectedStore = createMemoryStore();
    const record = (result, via) => {
      history.unshift({
        at: Date.now(),
        via,
        id: result.id,
        verdict: result.verdict,
        host: result.attestation ? result.attestation.host : null,
        failed: result.checks.filter((c) => c.status === 'fail').map((c) => c.label),
      });
      if (history.length > 50) history.pop();
    };
    const protectedHandlers = Object.fromEntries(
      Object.entries(verifiers)
        .filter(([, v]) => v)
        .map(([k, v]) => [k, proofGuard({ policy: demoPolicy, verifier: v, store: protectedStore, onResult: (r) => record(r, 'api') })]),
    );
    s = { history, store, protectedStore, record, protectedHandlers };
    scopes.set(id, s);
    return s;
  }
  const defaultScope = scopeFor({ headers: {} });

  async function api(req, res, url) {
    const route = `${req.method} ${url.pathname}`;
    const scope = scopeFor(req);

    if (route === 'GET /api/config') {
      return send(res, 200, {
        name: pkg.name,
        version: pkg.version,
        strict,
        attestors: { primus: verifiers.primus.expectedAttestor, sandbox: strict ? null : SANDBOX_ADDRESS },
        demoPolicy,
      });
    }
    if (route === 'GET /api/presets') return send(res, 200, presets);
    if (route === 'GET /api/samples') {
      if (strict) return send(res, 404, { error: 'samples_disabled', message: 'Sandbox samples are disabled in strict mode.' });
      return send(res, 200, samples());
    }
    if (route === 'GET /api/history') return send(res, 200, { history: scope.history, replayStoreSize: scope.store.size });

    if (route === 'DELETE /api/history') {
      scope.history.length = 0;
      scope.store.clear();
      scope.protectedStore.clear();
      return send(res, 200, { ok: true });
    }

    if (route === 'POST /api/verify') {
      const body = await readJson(req);
      const trust = body.trust === 'sandbox' ? 'sandbox' : 'primus';
      if (trust === 'sandbox' && strict) return send(res, 403, { error: 'sandbox_disabled', message: 'Server is running in strict mode.' });
      const result = inspect({
        input: body.attestation,
        policy: body.policy || {},
        verifier: verifiers[trust],
        store: scope.store,
        consume: body.consume !== false,
      });
      scope.record(result, 'dashboard');
      return send(res, 200, { ...result, trust });
    }

    if (url.pathname === '/api/protected') {
      // A real endpoint protected by the middleware, used by the "Protected API" tab.
      const trust = req.headers['x-trust'] === 'sandbox' && !strict ? 'sandbox' : 'primus';
      if (req.method !== 'GET' && req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' });
      return scope.protectedHandlers[trust](req, res, () => {
        send(res, 200, {
          access: 'granted',
          message: 'Proof verified. This response is only visible to holders of a valid proof.',
          proof: req.proof,
        });
      });
    }

    return send(res, 404, { error: 'not_found' });
  }
  function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method_not_allowed' });
    const rel = url.pathname === '/' ? 'index.html' : decodeURIComponent(url.pathname).replace(/^[/\\]+/, '');
    const file = path.resolve(PUBLIC_DIR, rel);
    if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) return send(res, 403, { error: 'forbidden' });
    fs.readFile(file, (err, data) => {
      if (err) return send(res, 404, { error: 'not_found' });
      res.writeHead(200, {
        'content-type': MIME[path.extname(file)] || 'application/octet-stream',
        'content-length': data.length,
        'cache-control': 'no-cache',
        ...SECURITY_HEADERS,
      });
      res.end(req.method === 'HEAD' ? undefined : data);
    });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname.startsWith('/api/')) return await api(req, res, url);
      return serveStatic(req, res, url);
    } catch (err) {
      const status = err.status || 500;
      if (!res.headersSent) send(res, status, { error: status === 500 ? 'internal_error' : 'bad_request', message: status === 500 ? 'Unexpected server error' : err.message });
    }
  });

  return { server, store: defaultScope.store, history: defaultScope.history, strict };
}

function start({ port = 4317, host = '127.0.0.1', strict = false } = {}) {
  const app = createApp({ strict });
  return new Promise((resolve) => app.server.listen(port, host, () => resolve({ ...app, url: `http://${host}:${app.server.address().port}` })));
}

module.exports = { createApp, start };
