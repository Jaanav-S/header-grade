'use strict';

const { parseCsp, scriptSources, allowsInlineScripts, isWildcard } = require('./csp');

const WEIGHTS = { high: 20, medium: 10, low: 5 };
const MIN_HSTS = 15552000; // 180 days
const SAFE_REFERRERS = new Set([
  'no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin',
]);
