/**
 * lib/kusto.js - wrapper around Microsoft's Kusto.Language parser (npm: @kusto/language-service-next).
 * Parses and semantically analyses a query against the schemas in schemas/. Does not execute anything.
 * Ported from repo C; reads schemas/extra-tables.json (per-platform tables) instead of defender-xdr-extra.json.
 */
'use strict';
const fs = require('fs');
const path = require('path');
require('@kusto/language-service-next/bridge.min.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.min.js');
/* global Kusto */

const ROOT = path.resolve(__dirname, '..', '..');

function loadSchemas() {
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'schemas', 'tables.json'), 'utf8')).tables;
  const extra = JSON.parse(fs.readFileSync(path.join(ROOT, 'schemas', 'extra-tables.json'), 'utf8'));
  const sentinel = JSON.parse(JSON.stringify(base));
  const xdr = JSON.parse(JSON.stringify(base));
  for (const t of extra.timestampOverlay.appliesTo) Object.assign(xdr[t], extra.timestampOverlay.column);
  for (const [name, def] of Object.entries(extra.tables)) {
    for (const p of def.platforms || ['sentinel', 'defender-xdr']) {
      const target = p === 'sentinel' ? sentinel : xdr;
      target[name] = Object.assign(target[name] || {}, def.columns);
    }
  }
  return { sentinel, 'defender-xdr': xdr };
}

function toGlobals(tables) {
  const S = Kusto.Language.Symbols;
  const symbols = Object.entries(tables).map(([name, columns]) => {
    const schema = '(' + Object.entries(columns).map(([c, t]) => `['${c}']: ${t}`).join(', ') + ')';
    return new S.TableSymbol.$ctor7(name, schema, null);
  });
  const db = new S.DatabaseSymbol.$ctor3('workspace', null, symbols, false);
  return Kusto.Language.GlobalState.Default.WithDatabase(db);
}

function lineCol(text, offset) {
  const before = text.slice(0, offset);
  return { line: before.split('\n').length, col: offset - before.lastIndexOf('\n') };
}

function analyse(text, globals) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(text, globals);
  const diagnostics = code.GetDiagnostics();
  const errors = [];
  const warnings = [];
  for (let i = 0; i < diagnostics.Count; i++) {
    const d = diagnostics.getItem(i);
    const item = { code: d.Code, message: d.Message, ...lineCol(text, d.Start) };
    (d.Severity === 'Error' ? errors : warnings).push(item);
  }
  return { errors, warnings };
}

module.exports = { ROOT, loadSchemas, toGlobals, analyse };
