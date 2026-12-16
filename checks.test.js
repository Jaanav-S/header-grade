'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { parseCsp, allowsInlineScripts } = require('./csp');
const { audit, grade, parseRawHeaders } = require('./checks');

const STRONG = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Set-Cookie': 'session=abc; Path=/; Secure; HttpOnly; SameSite=Lax',
};

const failed = (results) => results.filter((r) => !r.ok).map((r) => r.id);

test('parseCsp keeps the first occurrence of a directive', () => {
  const d = parseCsp("script-src 'self'; script-src *; img-src data:");
  assert.deepStrictEqual(d.get('script-src'), ["'self'"]);
  assert.deepStrictEqual(d.get('img-src'), ['data:']);
});

test('unsafe-inline is neutralised by a nonce', () => {
  assert.ok(allowsInlineScripts(["'self'", "'unsafe-inline'"]));
  assert.ok(!allowsInlineScripts(["'self'", "'unsafe-inline'", "'nonce-xyz'"]));
});

test('a strong configuration gets an A', () => {
  const results = audit(STRONG);
  assert.deepStrictEqual(failed(results), []);
  assert.strictEqual(grade(results).letter, 'A');
});

test('no headers at all gets an F', () => {
  const results = audit({});
  assert.ok(failed(results).includes('csp') && failed(results).includes('hsts'));
  assert.strictEqual(grade(results).letter, 'F');
});

test('weak CSP is flagged', () => {
  const results = audit({ ...STRONG, 'Content-Security-Policy': "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'" });
  for (const id of ['csp-scripts', 'csp-eval', 'csp-wildcard', 'csp-object']) {
    assert.ok(failed(results).includes(id), id);
  }
});

test('short HSTS is flagged', () => {
  assert.ok(failed(audit({ ...STRONG, 'Strict-Transport-Security': 'max-age=300' })).includes('hsts'));
});

test('missing HSTS is fine over plain http', () => {
  const { 'Strict-Transport-Security': _, ...rest } = STRONG;
  assert.ok(!failed(audit(rest, { https: false })).includes('hsts'));
});

test('cookie flags', () => {
  const results = audit({ ...STRONG, 'Set-Cookie': ['a=1; Secure; HttpOnly; SameSite=Strict', 'b=2; Path=/'] });
  assert.deepStrictEqual(failed(results), ['cookie:b']);
});

test('version disclosure', () => {
  assert.ok(failed(audit({ ...STRONG, Server: 'nginx/1.18.0' })).includes('disclosure'));
  assert.ok(!failed(audit({ ...STRONG, Server: 'nginx' })).includes('disclosure'));
});

test('parseRawHeaders handles repeated headers', () => {
  const h = parseRawHeaders('HTTP/1.1 200 OK\nSet-Cookie: a=1\nset-cookie: b=2\nX-Frame-Options: DENY\n');
  assert.deepStrictEqual(h['set-cookie'], ['a=1', 'b=2']);
  assert.strictEqual(h['x-frame-options'], 'DENY');
});
