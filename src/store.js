'use strict';

const fs = require('node:fs');
const path = require('node:path');

/**
 * Replay store: remembers attestation ids that were already accepted so the
 * same proof cannot be presented twice. Entries older than `ttlMs` are pruned
 * (a proof older than the policy's max age would be rejected anyway).
 */
function createMemoryStore({ ttlMs = 7 * 86_400_000, max = 10_000 } = {}) {
  const seen = new Map(); // id -> { at, meta }
  function prune(now) {
    for (const [id, v] of seen) if (now - v.at > ttlMs) seen.delete(id);
    while (seen.size > max) seen.delete(seen.keys().next().value);
  }
  return {
    has(id, now = Date.now()) {
      prune(now);
      return seen.has(id);
    },
    add(id, meta = {}, now = Date.now()) {
      seen.set(id, { at: now, meta });
      prune(now);
    },
    list() {
      return [...seen.entries()].map(([id, v]) => ({ id, at: v.at, ...v.meta })).sort((a, b) => b.at - a.at);
    },
    clear() {
      seen.clear();
    },
    get size() {
      return seen.size;
    },
  };
}

/** Same interface, persisted to a JSON file (atomic write). */
function createFileStore(file, options = {}) {
  const mem = createMemoryStore(options);
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const { id, at, ...meta } of raw) mem.add(id, meta, at);
  } catch {
    /* first run or unreadable file: start empty */
  }
  function flush() {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(mem.list()));
    fs.renameSync(tmp, file);
  }
  return {
    has: mem.has,
    add(id, meta, now) {
      mem.add(id, meta, now);
      flush();
    },
    list: mem.list,
    clear() {
      mem.clear();
      flush();
    },
    get size() {
      return mem.size;
    },
  };
}

module.exports = { createMemoryStore, createFileStore };
