#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { audit, grade, parseRawHeaders } = require('./checks');

async function loadHeaders(args) {
  const fileIndex = args.indexOf('--file');
  if (fileIndex !== -1) {
    return { headers: parseRawHeaders(fs.readFileSync(args[fileIndex + 1], 'utf8')), https: true, source: args[fileIndex + 1] };
  }
  const url = args.find((a) => /^https?:\/\//.test(a));
  if (!url) throw new Error('usage: node cli.js <url> | --file headers.txt [--json]');
  const response = await fetch(url, { redirect: 'follow', method: 'GET' });
  const headers = { ...Object.fromEntries(response.headers) };
  const cookies = response.headers.getSetCookie ? response.headers.getSetCookie() : [];
  if (cookies.length) headers['set-cookie'] = cookies;
  return { headers, https: response.url.startsWith('https:'), source: response.url };
}
