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

function parseRawHeaders(text) {
  const headers = {};
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([\w-]+):\s*(.*)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    headers[key] = headers[key] ? [].concat(headers[key], match[2]) : match[2];
  }
  return headers;
}

function first(value) {
  return Array.isArray(value) ? value[0] : value;
}

function result(id, ok, severity, message, fix) {
  return { id, ok, severity, message, fix: ok ? null : fix };
}
