#!/usr/bin/env node
/**
 * validate-kql.js - authoritative parse + semantic check of every .kql file with Microsoft's Kusto.Language.
 * Files under defender-xdr/ use the Defender XDR profile; everything else the Sentinel profile.
 * Requires `npm ci`. Static only: nothing is executed. Ported from repo C.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { ROOT, loadSchemas, toGlobals, analyse } = require('./lib/kusto');

function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else if (e.name.endsWith('.kql')) out.push(p);
  }
  return out.sort();
}

const schemas = loadSchemas();
const globals = { sentinel: toGlobals(schemas.sentinel), 'defender-xdr': toGlobals(schemas['defender-xdr']) };
let errorCount = 0;
let files = 0;
for (const dir of ['queries', 'detections']) {
  for (const file of walk(path.join(ROOT, dir))) {
    files++;
    const rel = path.relative(ROOT, file).split(path.sep).join('/');
    const profile = rel.includes('defender-xdr/') ? 'defender-xdr' : 'sentinel';
    const { errors, warnings } = analyse(fs.readFileSync(file, 'utf8'), globals[profile]);
    console.log(`${errors.length ? 'FAIL' : 'ok  '}  ${profile.padEnd(13)} ${rel}`);
    for (const e of errors) console.log(`        ${e.code} line ${e.line}:${e.col}  ${e.message}`);
    for (const w of warnings) console.log(`        warning ${w.code} line ${w.line}:${w.col}  ${w.message}`);
    errorCount += errors.length;
  }
}
console.log(`\n${files} files, ${errorCount} errors (Kusto.Language static analysis; not executed)`);
process.exit(errorCount ? 1 : 0);
