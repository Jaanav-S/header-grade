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

function checkCsp(h) {
  const value = first(h['content-security-policy']);
  if (!value) {
    return [result('csp', false, 'high', 'No Content-Security-Policy',
      "Start with: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")];
  }
  const d = parseCsp(value);
  const scripts = scriptSources(d);
  return [
    result('csp-scripts', !!scripts && !allowsInlineScripts(scripts), 'high',
      scripts ? "script sources allow 'unsafe-inline'" : 'no script-src or default-src',
      "Remove 'unsafe-inline' and use nonces or hashes for inline scripts"),
    result('csp-eval', !(scripts || []).includes("'unsafe-eval'"), 'medium', "script sources allow 'unsafe-eval'",
      "Remove 'unsafe-eval'; replace eval()/new Function() in your code"),
    result('csp-wildcard', !isWildcard(scripts), 'high', 'scripts may load from any host',
      'List the exact hosts you load scripts from'),
    result('csp-object', (d.get('object-src') || scriptSources(d) || []).join(' ') === "'none'", 'medium',
      "object-src is not 'none'", "Add object-src 'none'"),
    result('csp-base', d.has('base-uri'), 'low', 'base-uri is not restricted', "Add base-uri 'self'"),
  ];
}

function checkHsts(h, isHttps) {
  const value = first(h['strict-transport-security']);
  if (!value) {
    return result('hsts', !isHttps, 'high', 'No Strict-Transport-Security',
      'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains');
  }
  const maxAge = Number((value.match(/max-age=(\d+)/i) || [])[1] || 0);
  const ok = maxAge >= MIN_HSTS && /includesubdomains/i.test(value);
  return result('hsts', ok, 'medium', `HSTS is weak (max-age=${maxAge}${/includesubdomains/i.test(value) ? '' : ', no includeSubDomains'})`,
    'Use max-age=31536000 or more and includeSubDomains');
}

function checkFraming(h) {
  const csp = parseCsp(first(h['content-security-policy']));
  const xfo = (first(h['x-frame-options']) || '').toUpperCase();
  const ok = csp.has('frame-ancestors') || xfo === 'DENY' || xfo === 'SAMEORIGIN';
  return result('framing', ok, 'medium', 'Page can be framed by other sites (clickjacking)',
    "Add frame-ancestors 'self' to the CSP, or X-Frame-Options: DENY");
}

function checkSimple(h) {
  const referrer = (first(h['referrer-policy']) || '').split(',').pop().trim().toLowerCase();
  return [
    result('nosniff', (first(h['x-content-type-options']) || '').toLowerCase() === 'nosniff', 'medium',
      'X-Content-Type-Options is not nosniff', 'Add: X-Content-Type-Options: nosniff'),
    result('referrer', SAFE_REFERRERS.has(referrer), 'low', 'Referrer-Policy may leak full URLs',
      'Add: Referrer-Policy: strict-origin-when-cross-origin'),
    result('permissions', !!h['permissions-policy'], 'low', 'No Permissions-Policy',
      'Add a Permissions-Policy disabling features you don\'t use, e.g. camera=(), microphone=()'),
    result('coop', !!h['cross-origin-opener-policy'], 'low', 'No Cross-Origin-Opener-Policy',
      'Add: Cross-Origin-Opener-Policy: same-origin'),
  ];
}

function checkCookies(h) {
  const cookies = [].concat(h['set-cookie'] || []);
  return cookies.map((cookie) => {
    const name = cookie.split('=')[0].trim();
    const missing = ['Secure', 'HttpOnly', 'SameSite'].filter((flag) => !new RegExp(`;\\s*${flag}`, 'i').test(cookie));
    return result(`cookie:${name}`, missing.length === 0, missing.includes('Secure') ? 'medium' : 'low',
      `Cookie ${name} is missing ${missing.join(', ')}`, `Set ${missing.join('; ')} on ${name}`);
  });
}

function checkDisclosure(h) {
  const leaks = ['server', 'x-powered-by', 'x-aspnet-version']
    .filter((name) => h[name] && /\d/.test(first(h[name])))
    .map((name) => `${name}: ${first(h[name])}`);
  return result('disclosure', leaks.length === 0, 'low', `Software versions disclosed (${leaks.join('; ')})`,
    'Remove version numbers from Server / X-Powered-By');
}

function audit(headers, { https = true } = {}) {
  const h = normalize(headers);
  return [
    ...checkCsp(h),
    checkHsts(h, https),
    checkFraming(h),
    ...checkSimple(h),
    ...checkCookies(h),
    checkDisclosure(h),
  ];
}

function grade(results) {
  const total = results.reduce((sum, r) => sum + WEIGHTS[r.severity], 0);
  const lost = results.filter((r) => !r.ok).reduce((sum, r) => sum + WEIGHTS[r.severity], 0);
  const score = total ? Math.round(100 * (total - lost) / total) : 100;
  const letter = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';
  return { score, letter };
}

module.exports = { audit, grade, normalize, parseRawHeaders };
