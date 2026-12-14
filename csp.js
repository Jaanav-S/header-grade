'use strict';

// Parse a Content-Security-Policy value into a Map of directive -> source list.
function parseCsp(value) {
  const directives = new Map();
  for (const part of (value || '').split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    // Per the spec, only the first occurrence of a directive counts.
    if (!directives.has(name)) directives.set(name, tokens.slice(1));
  }
  return directives;
}

// The sources that actually govern scripts: script-src, falling back to default-src.
function scriptSources(directives) {
  return directives.get('script-src') || directives.get('default-src') || null;
}

function allowsInlineScripts(sources) {
  if (!sources) return true;
  const hasNonceOrHash = sources.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
  // 'unsafe-inline' is ignored by browsers when a nonce or hash is present.
  return sources.includes("'unsafe-inline'") && !hasNonceOrHash;
}

function isWildcard(sources) {
  return (sources || []).some((s) => s === '*' || s === 'http:' || s === 'https:' || s === 'data:');
}

module.exports = { parseCsp, scriptSources, allowsInlineScripts, isWildcard };
