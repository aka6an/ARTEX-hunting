#!/usr/bin/env python3
"""kqlcheck.py - dependency-free static checks for KQL hunting queries.

What it checks (per file):
  E-SYNTAX   unbalanced brackets, unterminated strings
  E-TABLE    a table that is not in schemas/ for the file's platform
  E-COLUMN   an identifier that is neither a column of a referenced table, a name the query defines,
             nor a KQL keyword/function (catches typos and columns from the wrong table)
  E-TIME     Timestamp used in a Sentinel query (Sentinel copies of XDR tables use TimeGenerated)
  E-AGG      a summarize item that contains no aggregation function (Kusto rejects it)
  E-SERIAL   prev()/next()/row_number() without an earlier sort/order/serialize
  E-TYPE     a string column compared with a number literal, or an int column with a string literal
  W-COALESCE coalesce() over column_ifexists() of a typed AzureDiagnostics column (_g/_d/_b/_t)
             without tostring(): fails when the column exists with a different type
  W-TERM     has/has_any/!has with a literal that starts or ends with punctuation ('.env', '[200~')
  W-INLINE   a // comment after code on the same line (breaks runners that join lines)
  E-RULE     detection files: Defender custom detections must return Timestamp, DeviceId and ReportId
             and must not filter on Timestamp; Sentinel rules must not set their own ago() lookback
             longer than 14 days

It is NOT Microsoft's Kusto parser. For authoritative parsing run `npm test` (tools/validate-kql.js,
which uses Microsoft's Kusto.Language package). This tool exists so that CI and reviewers without
Node.js still get table, column and common-mistake checks. Both run in CI.

Usage:
  python tools/kqlcheck.py                       # check queries/ and detections/ in this repo
  python tools/kqlcheck.py --platform sentinel FILE...   # check arbitrary files
  python tools/kqlcheck.py --json report.json
Exit code 1 if any E-* finding.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KEYWORDS = set("""
let where project extend summarize by union join kind on inner leftouter rightouter fullouter leftanti
rightanti leftsemi rightsemi innerunique anti semi isfuzzy withsource order sort asc desc nulls first last
take limit top distinct mv-expand mv-apply to typeof datatable dynamic and or not in has has_any has_all
contains contains_cs startswith endswith matches regex between true false string int long real double
datetime timespan bool boolean guid decimal null count serialize project-away project-rename project-keep
project-reorder make-series parse parse-where evaluate render as invoke range step with of from hint
materialize toscalar outer bag_unpack pack_all getschema print search facet sample sample-distinct
lookup scan declare query_parameters set fork partition
""".split())

AGG_FUNCS = set("""
count countif dcount dcountif sum sumif avg avgif min max minif maxif make_set make_set_if make_list
make_list_if make_list_with_nulls make_bag make_bag_if arg_max arg_min take_any take_anyif any anyif
percentile percentiles percentilew percentilesw stdev stdevif stdevp variance varianceif variancep hll
hll_merge tdigest tdigest_merge buildschema count_distinct count_distinctif binary_all_and binary_all_or
binary_all_xor
""".split())

SERIAL_FUNCS = {"prev", "next", "row_number", "row_cumsum", "row_window_session"}
TYPED_SUFFIX = re.compile(r'column_ifexists\(\s*"[^"]*_(g|d|b|t)"')
RFC5737 = re.compile(r'"(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+"')
TIMESPAN = re.compile(r'\d+(\.\d+)?(d|h|m|s|ms|microseconds?|ticks?|days?|hours?|minutes?|seconds?)\b')


def load_schemas():
    base = json.loads((ROOT / "schemas" / "tables.json").read_text(encoding="utf-8"))["tables"]
    extra = json.loads((ROOT / "schemas" / "extra-tables.json").read_text(encoding="utf-8"))
    sentinel = {t: dict(cols) for t, cols in base.items()}
    xdr = {t: dict(cols) for t, cols in base.items()}
    overlay = extra["timestampOverlay"]
    for t in overlay["appliesTo"]:
        xdr.setdefault(t, {}).update(overlay["column"])
    for name, spec in extra["tables"].items():
        for p in spec.get("platforms", ["sentinel", "defender-xdr"]):
            target = sentinel if p == "sentinel" else xdr
            target.setdefault(name, {}).update(spec["columns"])
    return {"sentinel": sentinel, "defender-xdr": xdr}


# ---------------------------------------------------------------- tokenizer
class Tok:
    __slots__ = ("kind", "val", "line", "col")

    def __init__(self, kind, val, line, col):
        self.kind, self.val, self.line, self.col = kind, val, line, col

    def __repr__(self):
        return f"{self.kind}:{self.val}@{self.line}"


HYPHEN_OPS = {"mv", "project", "make", "parse", "top", "sample"}


def tokenize(text):
    toks, errors = [], []
    i, line, col, n = 0, 1, 1, len(text)
    code_on_line = False

    def adv(k):
        nonlocal i, line, col
        for ch in text[i:i + k]:
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1
        i += k

    while i < n:
        c = text[i]
        if c == "\n":
            code_on_line = False
            adv(1)
            continue
        if c.isspace():
            adv(1)
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            if code_on_line:
                toks.append(Tok("inline_comment", text[i:j], line, col))
            adv(j - i)
            continue
        code_on_line = True
        start_line, start_col = line, col
        if text.startswith("```", i):
            j = text.find("```", i + 3)
            if j < 0:
                errors.append(("E-SYNTAX", line, "unterminated ``` string"))
                break
            toks.append(Tok("str", text[i + 3:j], start_line, start_col))
            adv(j + 3 - i)
            continue
        verbatim = c == "@" and i + 1 < n and text[i + 1] in "\"'"
        obfus = c in "hH" and i + 1 < n and text[i + 1] in "\"'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
        if c in "\"'" or verbatim or obfus:
            q_at = i + 1 if (verbatim or obfus) else i
            q = text[q_at]
            j = q_at + 1
            buf = []
            ok = False
            while j < n:
                ch = text[j]
                if ch == "\n" and not verbatim:
                    break
                if not verbatim and ch == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if ch == q:
                    if verbatim and j + 1 < n and text[j + 1] == q:
                        buf.append(q)
                        j += 2
                        continue
                    ok = True
                    break
                buf.append(ch)
                j += 1
            if not ok:
                errors.append(("E-SYNTAX", start_line, "unterminated string literal"))
                adv(j - i)
                continue
            toks.append(Tok("str", "".join(buf), start_line, start_col))
            adv(j + 1 - i)
            continue
        m = TIMESPAN.match(text, i)
        if m and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            toks.append(Tok("num", m.group(0), start_line, start_col))
            adv(m.end() - i)
            continue
        m = re.compile(r"\d+(\.\d+)?([eE][+-]?\d+)?").match(text, i)
        if m:
            toks.append(Tok("num", m.group(0), start_line, start_col))
            adv(m.end() - i)
            continue
        m = re.compile(r"\$?[A-Za-z_][A-Za-z0-9_]*").match(text, i)
        if m:
            word = m.group(0)
            end = m.end()
            if word in HYPHEN_OPS and end < n and text[end] == "-":
                m2 = re.compile(r"-[a-z]+").match(text, end)
                if m2:
                    word += m2.group(0)
                    end = m2.end()
            toks.append(Tok("id", word, start_line, start_col))
            adv(end - i)
            continue
        for op in ("!contains", "!has_any", "!has", "!startswith", "!endswith", "!in~", "!in", "==", "!=", "=~", "!~",
                   "<=", ">=", "..", "=>", "in~"):
            if text.startswith(op, i):
                toks.append(Tok("op", op, start_line, start_col))
                adv(len(op))
                break
        else:
            toks.append(Tok("op", c, start_line, start_col))
            adv(1)
    return toks, errors


# ---------------------------------------------------------------- analysis
def check_balance(toks):
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for t in toks:
        if t.kind != "op":
            continue
        if t.val in "([{":
            stack.append(t)
        elif t.val in ")]}":
            if not stack or stack[-1].val != pairs[t.val]:
                return [("E-SYNTAX", t.line, f"unmatched '{t.val}'")]
            stack.pop()
    return [("E-SYNTAX", s.line, f"unclosed '{s.val}'") for s in stack]


def code_tokens(toks):
    return [t for t in toks if t.kind != "inline_comment"]


def defined_names(toks):
    names = set()
    for k, t in enumerate(toks):
        if t.kind != "id":
            continue
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        prv = toks[k - 1] if k > 0 else None
        if nxt is not None and nxt.kind == "op" and nxt.val == "=":
            names.add(t.val)
        if prv is not None and prv.kind == "id" and prv.val == "let":
            names.add(t.val)
        if prv is not None and prv.val == "=" and k >= 2 and toks[k - 2].val == "withsource":
            names.add(t.val)
        if nxt is not None and nxt.kind == "op" and nxt.val == ":" and prv is not None and prv.val in ("(", ","):
            names.add(t.val)  # datatable(Col:type) and let f = (x:string)
    # (A, B) = arg_max(...)
    for k, t in enumerate(toks):
        if t.kind == "op" and t.val == ")" and k + 1 < len(toks) and toks[k + 1].val == "=":
            j = k - 1
            group = []
            while j >= 0 and toks[j].val != "(":
                if toks[j].kind == "id":
                    group.append(toks[j].val)
                elif toks[j].val != ",":
                    group = []
                    break
                j -= 1
            names.update(group)
    return names


def tables_used(toks, schema):
    used = []
    for k, t in enumerate(toks):
        if t.kind == "id" and t.val in schema:
            prv = toks[k - 1] if k > 0 else None
            if prv is not None and prv.val == ".":
                continue
            used.append(t.val)
    return sorted(set(used))


def find_unknown_tables(toks, schema, defined, all_tables):
    """Identifiers that sit where a table would sit (start of a pipeline) and are unknown."""
    out = []
    for k, t in enumerate(toks):
        if t.kind != "id" or t.val in schema or t.val in defined or t.val in KEYWORDS:
            continue
        prv = toks[k - 1] if k > 0 else None
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        starts_pipeline = prv is None or prv.val in (";", "(", ",") or (prv.kind == "id" and prv.val in ("union",))
        if not starts_pipeline:
            continue
        if nxt is not None and nxt.val in ("|", ")", ",", ";") or nxt is None:
            if re.match(r"^[A-Z][A-Za-z0-9]+$", t.val) and (t.val.endswith(("Logs", "Events", "Info", "Activity", "Alert", "Log", "Evidence")) or t.val in all_tables):
                out.append(("E-TABLE", t.line, f"table '{t.val}' is not available on this platform (schemas/)"))
    return out


def summarize_items(toks):
    """Yield (line, item_tokens) for every aggregate item of every summarize."""
    for k, t in enumerate(toks):
        if t.kind == "id" and t.val == "summarize":
            depth = 0
            item, j = [], k + 1
            # skip hints like summarize hint.strategy=shuffle
            while j < len(toks):
                x = toks[j]
                if x.val in "([{" and x.kind == "op":
                    depth += 1
                elif x.val in ")]}" and x.kind == "op":
                    if depth == 0:
                        break
                    depth -= 1
                if depth == 0 and (x.val == "|" or x.val == ";" or (x.kind == "id" and x.val == "by")):
                    break
                if depth == 0 and x.val == ",":
                    yield t.line, item
                    item = []
                else:
                    item.append(x)
                j += 1
            if item:
                yield t.line, item


def check_aggregates(toks):
    out = []
    for line, item in summarize_items(toks):
        if not item:
            continue
        if item[0].kind == "id" and item[0].val.startswith("hint"):
            continue
        has_agg = any(x.kind == "id" and x.val in AGG_FUNCS and i + 1 < len(item) and item[i + 1].val == "("
                      for i, x in enumerate(item))
        if not has_agg:
            text = " ".join(x.val for x in item)
            out.append(("E-AGG", item[0].line, f"summarize item has no aggregation function: '{text[:60]}'"))
    return out


def check_serial(toks):
    out = []
    # split into top-level statements by ';'
    seen_sort = False
    for k, t in enumerate(toks):
        if t.val == ";":
            seen_sort = False
        if t.kind == "id" and t.val in ("sort", "order", "serialize"):
            seen_sort = True
        if t.kind == "id" and t.val in SERIAL_FUNCS and k + 1 < len(toks) and toks[k + 1].val == "(" and not seen_sort:
            out.append(("E-SERIAL", t.line, f"{t.val}() needs serialized input: add sort/order/serialize before it"))
    return out


def check_types(toks, schema, used):
    out = []
    coltypes = {}
    for tb in used:
        for c, ty in schema[tb].items():
            coltypes.setdefault(c, set()).add(ty)
    for k, t in enumerate(toks):
        if t.kind != "id" or t.val not in coltypes:
            continue
        if k > 0 and toks[k - 1].val == ".":
            continue
        types = coltypes[t.val]
        if k + 2 >= len(toks):
            continue
        op, lit = toks[k + 1], toks[k + 2]
        lits = []
        if op.val in ("==", "!=") and lit.kind in ("num", "str"):
            lits = [lit]
        elif op.val in ("in", "!in") and lit.val == "(":
            j = k + 3
            while j < len(toks) and toks[j].val != ")":
                if toks[j].kind in ("num", "str"):
                    lits.append(toks[j])
                j += 1
        for lt in lits:
            if types == {"string"} and lt.kind == "num" and not TIMESPAN.fullmatch(lt.val):
                out.append(("E-TYPE", t.line, f"{t.val} is a string column but is compared with number {lt.val}"))
                break
            if types <= {"int", "long", "real"} and lt.kind == "str":
                out.append(("E-TYPE", t.line, f"{t.val} is numeric but is compared with string \"{lt.val}\""))
                break
    return out


def check_columns(toks, schema, used, defined, platform):
    out = []
    known = set()
    for tb in used:
        known.update(schema[tb].keys())
    reported = set()
    for k, t in enumerate(toks):
        if t.kind != "id":
            continue
        v = t.val
        prv = toks[k - 1] if k > 0 else None
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        if prv is not None and prv.val == ".":
            continue  # dynamic property path
        if nxt is not None and nxt.val == "(":
            continue  # function call
        if v in KEYWORDS or v in defined or v in schema or v.startswith("$"):
            continue
        if v.lower() in KEYWORDS:
            continue
        if v in known:
            continue
        if nxt is not None and nxt.val == "." and prv is not None and prv.val in ("hint",):
            continue
        if re.fullmatch(r"hint", v):
            continue
        if v not in reported:
            reported.add(v)
            if v == "Timestamp" and platform == "sentinel":
                out.append(("E-TIME", t.line, "Timestamp is not a column in Log Analytics; use TimeGenerated"))
            elif v == "TimeGenerated" and platform == "defender-xdr":
                out.append(("W-TIME", t.line, "TimeGenerated in Defender XDR: works only in the unified portal with Sentinel; prefer Timestamp"))
            else:
                where = ", ".join(used) if used else "no known table"
                out.append(("E-COLUMN", t.line, f"'{v}' is not a column of [{where}] and is not defined in the query"))
    return out


def check_misc(text, toks, rel, platform):
    out = []
    for t in toks:
        if t.kind == "inline_comment":
            out.append(("W-INLINE", t.line, "comment after code on the same line; runners that join lines will comment out the rest of the query"))
    ct = code_tokens(toks)
    for k, t in enumerate(ct):
        if t.kind == "op" and t.val in ("!has",) or (t.kind == "id" and t.val in ("has", "has_any", "has_all")):
            j = k + 1
            lits = []
            if j < len(ct) and ct[j].kind == "str":
                lits = [ct[j]]
            elif j < len(ct) and ct[j].val == "(":
                j += 1
                while j < len(ct) and ct[j].val != ")":
                    if ct[j].kind == "str":
                        lits.append(ct[j])
                    j += 1
            for lt in lits:
                s = lt.val
                if s and (not s[0].isalnum() or not s[-1].isalnum()) and s.strip("*") == s:
                    out.append(("W-TERM", lt.line, f"has/has_any matches whole terms; '{s}' starts or ends with punctuation, so confirm the match or use contains/endswith"))
                    break
    # coalesce over typed column_ifexists
    for m in re.finditer(r"coalesce\s*\(", text):
        depth, j = 1, m.end()
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        body = text[m.end():j - 1]
        for cm in TYPED_SUFFIX.finditer(body):
            before = body[:cm.start()]
            if not before.rstrip().endswith("tostring("):
                line = text[:m.start()].count("\n") + 1
                out.append(("W-COALESCE", line, "coalesce() mixes a typed AzureDiagnostics column (_g/_d/_b/_t) with strings; wrap it in tostring()"))
                break
    if rel and "detections/" in rel:
        body = "\n".join(l for l in text.splitlines() if not l.strip().startswith("//"))
        if platform == "defender-xdr":
            for col in ("Timestamp", "DeviceId", "ReportId"):
                if not re.search(r"\b" + col + r"\b", body):
                    out.append(("E-RULE", 1, f"custom detection must return {col}"))
            if re.search(r"Timestamp\s*(>|>=)\s*ago\(", body):
                out.append(("E-RULE", 1, "custom detection should not filter Timestamp; the rule frequency sets the window"))
        else:
            for m in re.finditer(r"ago\((\d+)d\)", body):
                if int(m.group(1)) > 14:
                    out.append(("E-RULE", 1, "Sentinel scheduled rules cannot look back more than 14 days"))
    for m in RFC5737.finditer(text):
        line = text[:m.start()].count("\n") + 1
        out.append(("I-PLACEHOLDER", line, f"documentation-range placeholder address {m.group(0)}: replace before use"))
        break
    return out


def platform_of(rel):
    return "defender-xdr" if ("defender-xdr" in rel or "/xdr/" in rel or rel.startswith("xdr/")) else "sentinel"


def check_text(text, platform, schemas, rel=""):
    schema = schemas[platform]
    all_tables = set(schemas["sentinel"]) | set(schemas["defender-xdr"])
    toks, errs = tokenize(text)
    findings = list(errs)
    ct = code_tokens(toks)
    findings += check_balance(ct)
    defined = defined_names(ct)
    used = tables_used(ct, schema)
    findings += find_unknown_tables(ct, schema, defined, all_tables)
    if not any(f[0] == "E-SYNTAX" for f in findings):
        findings += check_aggregates(ct)
        findings += check_serial(ct)
        findings += check_types(ct, schema, used)
        findings += check_columns(ct, schema, used, defined, platform)
    findings += check_misc(text, toks, rel, platform)
    return {"tables": used, "findings": [{"code": c, "line": l, "message": m} for c, l, m in findings]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--platform", choices=["sentinel", "defender-xdr", "auto"], default="auto")
    ap.add_argument("--json")
    ap.add_argument("--quiet", action="store_true", help="only print files with findings")
    args = ap.parse_args(argv)
    schemas = load_schemas()
    files = [Path(f) for f in args.files] or sorted(p for d in ("queries", "detections") for p in (ROOT / d).rglob("*.kql"))
    report, errors, warnings = [], 0, 0
    for f in files:
        try:
            rel = str(f.resolve().relative_to(ROOT)).replace("\\", "/")
        except ValueError:
            rel = str(f).replace("\\", "/")
        platform = platform_of(rel) if args.platform == "auto" else args.platform
        res = check_text(f.read_text(encoding="utf-8"), platform, schemas, rel)
        res.update(file=rel, platform=platform)
        report.append(res)
        e = sum(1 for x in res["findings"] if x["code"].startswith("E-"))
        w = sum(1 for x in res["findings"] if x["code"].startswith("W-"))
        errors += e
        warnings += w
        if res["findings"] or not args.quiet:
            print(f"{'FAIL' if e else 'ok  '}  {platform:<13} {rel}")
            for x in res["findings"]:
                print(f"        {x['code']:<13} line {x['line']:>3}  {x['message']}")
    print(f"\n{len(files)} files, {errors} errors, {warnings} warnings (static checks only; queries were not executed)")
    if args.json:
        Path(args.json).write_text(json.dumps({"files": report, "errors": errors, "warnings": warnings}, indent=2) + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
