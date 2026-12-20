'use strict';

const { ethers } = require('ethers');
const { SANDBOX_ADDRESS } = require('./sandbox-key');

/**
 * Signature verification for Primus attestations.
 *
 *  - "primus"  : the real attestor. Uses the official SDK `verifyAttestation`
 *                and cross-checks it against our own signer recovery.
 *  - "sandbox" : a public, documented test key used for demos and tests ONLY.
 *
 * The digest is built with the SDK's own `encodeAttestation`, so what we verify
 * is exactly what the attestor signed.
 */

let sdkCache;
function loadSdk() {
  if (sdkCache) return sdkCache;
  const { PrimusCoreTLS } = require('@primuslabs/zktls-core-sdk');
  const utils = require('@primuslabs/zktls-core-sdk/dist/utils');
  const env = require('@primuslabs/zktls-core-sdk/dist/config/env');
  sdkCache = { instance: new PrimusCoreTLS(), encodeAttestation: utils.encodeAttestation, primusAddress: env.PADO_ADDRESS };
  return sdkCache;
}

function recoverSigner(att) {
  const sdk = loadSdk();
  const digest = sdk.encodeAttestation(att);
  return ethers.utils.recoverAddress(digest, att.signatures[0]);
}

function same(a, b) {
  return typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
}

/**
 * @param {{mode?: 'primus'|'sandbox', attestorAddress?: string}} [options]
 */
function createVerifier(options = {}) {
  const mode = options.mode || 'primus';
  if (mode !== 'primus' && mode !== 'sandbox') throw new Error(`Unknown verifier mode: ${mode}`);

  return {
    mode,
    get expectedAttestor() {
      if (options.attestorAddress) return options.attestorAddress;
      return mode === 'sandbox' ? SANDBOX_ADDRESS : loadSdk().primusAddress;
    },
    /** @returns {{valid: boolean, recovered: string|null, expected: string, error?: string}} */
    verify(att) {
      const expected = this.expectedAttestor;
      try {
        const recovered = recoverSigner(att);
        let valid = same(recovered, expected);
        if (mode === 'primus' && !options.attestorAddress) {
          // Cross-check with the official SDK implementation; both must agree.
          valid = valid && loadSdk().instance.verifyAttestation(att) === true;
        }
        return { valid, recovered, expected };
      } catch (err) {
        return { valid: false, recovered: null, expected, error: String(err && err.message ? err.message : err).split('\n')[0].slice(0, 200) };
      }
    },
  };
}

module.exports = { createVerifier, recoverSigner };
