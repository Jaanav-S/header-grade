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

function printReport(source, results, { score, letter }) {
  console.log(`${source}\nGrade ${letter} (${score}/100)\n`);
  for (const r of results) {
    const mark = r.ok ? 'PASS' : r.severity.toUpperCase().padEnd(6);
    console.log(`[${mark.padEnd(6)}] ${r.ok ? r.id : r.message}`);
    if (!r.ok) console.log(`         fix: ${r.fix}`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  try {
    const { headers, https, source } = await loadHeaders(args);
    const results = audit(headers, { https });
    const summary = grade(results);
    if (args.includes('--json')) console.log(JSON.stringify({ source, ...summary, results }, null, 2));
    else printReport(source, results, summary);
    process.exitCode = summary.letter <= 'B' ? 0 : 1;
  } catch (err) {
    console.error(err.message);
    process.exitCode = 2;
  }
}

main();
