'use strict';

// Vercel entry point: the same HTTP app as `npm start`, mounted as a serverless function.
// State (replay memory, activity log) lives per warm instance, which is fine for a demo.
// For production use `proof-guard serve --strict` with a shared store.
const { createApp } = require('../src/http-server');

const app = createApp({ strict: process.env.PROOF_GUARD_STRICT === '1' });

module.exports = (req, res) => app.server.emit('request', req, res);