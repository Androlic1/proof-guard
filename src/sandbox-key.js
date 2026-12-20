'use strict';

const { ethers } = require('ethers');

/**
 * PUBLIC TEST KEY. It exists so demos and tests can create signed attestations
 * without network access or Primus credentials. It is derived from a public
 * string, so anyone can sign with it: NEVER trust the sandbox attestor in
 * production. The server's `--strict` mode disables it entirely.
 */
const SANDBOX_PRIVATE_KEY = ethers.utils.id('proof-guard sandbox attestor :: public test key, never trust in production');
const SANDBOX_ADDRESS = new ethers.Wallet(SANDBOX_PRIVATE_KEY).address;

module.exports = { SANDBOX_PRIVATE_KEY, SANDBOX_ADDRESS };
