'use strict';

/** Policy presets shown in the dashboard. Each is a plain, valid policy object. */
const presets = {
  github: {
    title: 'GitHub reputation gate',
    description: 'Only accept fresh proofs of a GitHub profile with at least 100 followers.',
    policy: {
      name: 'GitHub reputation gate',
      maxAgeSeconds: 300,
      requireHttps: true,
      allowedHosts: ['api.github.com'],
      allowedMethods: ['GET'],
      pathPrefixes: ['/users/'],
      requiredFields: [{ key: 'followers', op: 'gte', value: 100 }],
      replayProtection: true,
    },
  },
  airdrop: {
    title: 'Airdrop eligibility',
    description: 'Proof must be bound to one wallet and show a balance above a threshold.',
    policy: {
      name: 'Airdrop eligibility',
      maxAgeSeconds: 600,
      allowedHosts: ['api.github.com', '*.example-exchange.com'],
      recipient: '0x1111111111111111111111111111111111111111',
      requiredFields: [
        { key: 'login', op: 'exists' },
        { key: 'followers', op: 'gt', value: 10 },
      ],
      replayProtection: true,
    },
  },
  fresh: {
    title: 'Freshness only',
    description: 'Accept any authentic proof, as long as it is less than two minutes old.',
    policy: { name: 'Freshness only', maxAgeSeconds: 120, replayProtection: true },
  },
};

module.exports = { presets };
