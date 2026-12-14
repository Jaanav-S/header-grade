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
