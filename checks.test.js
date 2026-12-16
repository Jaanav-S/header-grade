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
