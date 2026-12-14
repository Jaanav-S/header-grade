'use strict';

const { parseCsp, scriptSources, allowsInlineScripts, isWildcard } = require('./csp');

const WEIGHTS = { high: 20, medium: 10, low: 5 };
const MIN_HSTS = 15552000; // 180 days
const SAFE_REFERRERS = new Set([
  'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin',
]);

function normalize(headers) {
  const out = {};
  const entries = headers instanceof Map || typeof headers.entries === 'function'
    ? [...headers.entries()]
    : Object.entries(headers);
  for (const [name, value] of entries) {
    const key = name.toLowerCase();
    out[key] = out[key] ? [].concat(out[key], value) : value;
  }
  return out;
}
