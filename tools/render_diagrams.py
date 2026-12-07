#!/usr/bin/env python3
"""render_diagrams.py - draw the repository's diagrams (PNG + SVG) with matplotlib.

Usage: python tools/render_diagrams.py         (writes images/*.png and images/*.svg)
Every number drawn here is from a cited source (see docs/fact-check.md) or is labelled illustrative.
Requires matplotlib (not needed for any other tool in this repository).
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "images"
OUT.mkdir(exist_ok=True)

NAVY, TEAL, AMBER, RED, GREY, INK, LIGHT = "#1F3A5F", "#138D90", "#E8A33D", "#C0392B", "#8A94A6", "#1B1F24", "#F4F6F8"
SENT, XDR = "#2E6FD8", "#7B4FC9"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "svg.fonttype": "none"})


def box(ax, x, y, w, h, title, body="", fc=LIGHT, ec=NAVY, tc=INK, title_size=10.5, body_size=8.6, lw=1.4, r=0.02):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0.004,rounding_size={r}", fc=fc, ec=ec, lw=lw))
    if body:
        ax.text(x + w / 2, y + h * 0.70, title, ha="center", va="center", fontsize=title_size, fontweight="bold", color=tc)
        ax.text(x + w / 2, y + h * 0.34, body, ha="center", va="center", fontsize=body_size, color=tc, linespacing=1.35)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=title_size, fontweight="bold", color=tc)


def arrow(ax, x1, y1, x2, y2, color=NAVY, style="-|>", lw=1.4, ls="-", rad=0.0):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=13, color=color, lw=lw,
                                 linestyle=ls, connectionstyle=f"arc3,rad={rad}"))


def canvas(w, h, title, subtitle=""):
    fig = plt.figure(figsize=(w, h), dpi=150)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    ax.text(0.02, 0.955, title, fontsize=16, fontweight="bold", color=INK, va="top")
    if subtitle:
        ax.text(0.02, 0.895, subtitle, fontsize=10, color="#4A5568", va="top")
    return fig, ax


def save(fig, name):
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"{name}.{ext}", facecolor="white")
    plt.close(fig)
    print("wrote images/" + name + ".png/.svg")


def footer(ax, text):
    ax.text(0.02, 0.012, text, fontsize=7.8, color="#5A6474", va="bottom")


# 1 ------------------------------------------------------------------ architecture
def architecture():
    fig, ax = canvas(13, 6.6, "How ARTEX works - and where defenders can see it",
                     "ARTEX runs on the operator's server. Nothing from ARTEX itself lands on your hosts: you hunt its effects.")
    ax.add_patch(FancyBboxPatch((0.20, 0.17), 0.40, 0.66, boxstyle="round,pad=0.004,rounding_size=0.02", fc="#FBFBFD", ec=GREY, lw=1.2, ls="--"))
    ax.text(0.40, 0.80, "ARTEX server (attacker-controlled)", ha="center", fontsize=10, color="#4A5568", fontweight="bold")
    box(ax, 0.02, 0.55, 0.15, 0.17, "Operator", "sets scope and goal\nsteers at decision\npoints (VAPOR PANDA)", fc="#EEF2F7")
    box(ax, 0.23, 0.60, 0.16, 0.15, "Web console", "Next.js, default\nport 8787", fc="white")
    box(ax, 0.42, 0.60, 0.16, 0.15, "Goals + planner", "turn goal into\nshort 'intents'", fc="white")
    box(ax, 0.23, 0.38, 0.35, 0.16, "Worker agents (3 by default)", "claim intents, run real tools in a shell,\nretry ~3 times, write results back", fc="#FFF6E8", ec=AMBER)
    box(ax, 0.23, 0.20, 0.16, 0.13, "Graph / PostgreSQL", "assets, facts,\nfindings", fc="white")
    box(ax, 0.42, 0.20, 0.16, 0.13, "Reporter agent", "write-up + PoC", fc="white")
    box(ax, 0.23, 0.07, 0.35, 0.085, "LLM pool with failover", "any provider or self-hosted model; switches on ban or quota", fc="#EEF2F7", body_size=8)
    arrow(ax, 0.17, 0.64, 0.23, 0.67)
    arrow(ax, 0.39, 0.675, 0.42, 0.675)
    arrow(ax, 0.50, 0.60, 0.46, 0.54)
    arrow(ax, 0.31, 0.38, 0.31, 0.33, style="<|-|>")
    arrow(ax, 0.50, 0.38, 0.50, 0.33)
    arrow(ax, 0.405, 0.17, 0.405, 0.155, style="<|-|>", ls="--", color=GREY)
    box(ax, 0.64, 0.38, 0.13, 0.16, "Stock tools", "nmap, curl, wget,\nnuclei, ffuf, sqlmap,\nPlaywright/Chromium", fc="white", ec=AMBER)
    arrow(ax, 0.58, 0.46, 0.64, 0.46, color=AMBER)
    targets = [("Web apps & APIs", "IIS, App Service,\nApp Gateway, WAF", 0.70),
               ("Entra ID sign-ins", "users + service principals", 0.545),
               ("Graph, ARM, Key Vault", "audit, activity, vault logs", 0.39),
               ("Servers", "Defender for Endpoint", 0.235)]
    for t, b, y in targets:
        box(ax, 0.82, y, 0.165, 0.12, t, b, fc="#EAF6F6", ec=TEAL, body_size=8)
        arrow(ax, 0.77, 0.46, 0.82, y + 0.06, color=TEAL, rad=0.0)
    ax.text(0.905, 0.84, "Your environment", ha="center", fontsize=10, fontweight="bold", color=TEAL)
    ax.text(0.905, 0.17, "results steer the next action", ha="center", fontsize=8, color="#4A5568", style="italic")
    footer(ax, "Sources: Microsoft Threat Intelligence 25 Nov 2026 (architecture, tools, failover); ThreatDefence source-code review (3 workers, port 8787, ~3 retries); "
               "CrowdStrike 29 Oct 2026 (operator steering).")
    save(fig, "01-artex-architecture")


# 2 ------------------------------------------------------------------ attack chain and coverage
def chain():
    fig, ax = canvas(14, 7.2, "ARTEX attack chain: what each stage leaves, and the hunt that sees it",
                     "Blue = Microsoft Sentinel hunt, purple = Defender XDR hunt, D = scheduled detection. Stages are a composite, not a fixed order.")
    stages = [
        ("1 Reconnaissance", "path bursts, source maps,\ncanary 404, default UAs", "Web/WAF logs", ["1A", "3A", "3B", "3D", "D2"]),
        ("2 Credential attack", "1-second spray rhythm,\nsecret errors 7000215/222", "Entra sign-ins", ["2A", "2C", "4A", "4A-xdr"]),
        ("3 Initial access", "success from sprayer IP,\n2xx writes after errors", "Sign-ins, web logs", ["2B", "3C", "1C", "D1", "D3"]),
        ("4 Privilege", "app credential + role,\napp self-assigns GA", "AuditLogs, Graph", ["4B", "4E", "4G", "D4"]),
        ("5 Discovery", "Graph 401/403 bursts,\nARM validate sweeps", "Graph, AzureActivity", ["4C", "4F", "5B", "5C"]),
        ("6 Secrets & data", "bulk SecretGet, blob and\nfile downloads", "Key Vault, Storage, M365", ["5A", "5A-alt", "5A-xdr", "5D", "5E"]),
        ("7 Server foothold", "web process -> shells,\nscript files in web dirs", "Defender for Endpoint", ["6A", "6B", "6C", "6F", "6G", "D5", "D6"]),
        ("8 Callback & spread", "webhook.site, RATs,\nKerberoast, DCSync", "Endpoint, Defender for Identity", ["6D", "6E", "1E", "7A", "7B", "7C"]),
    ]
    xdr_ids = {"4A-xdr", "5A-xdr", "6A", "6B", "6C", "6D", "6E", "6F", "6G", "1E", "7A", "7B", "7C", "D5", "D6"}
    w, gap = 0.108, 0.0115
    for i, (t, b, src, hunts) in enumerate(stages):
        x = 0.02 + i * (w + gap)
        col = RED if i < 4 else NAVY
        box(ax, x, 0.62, w, 0.18, t, b, fc="white", ec=col, title_size=9.6, body_size=7.9)
        if i < len(stages) - 1:
            arrow(ax, x + w, 0.71, x + w + gap, 0.71, color=GREY)
        ax.text(x + w / 2, 0.585, src, ha="center", va="top", fontsize=7.8, color="#4A5568", style="italic")
        for k, h in enumerate(hunts):
            y = 0.49 - k * 0.058
            c = XDR if h in xdr_ids else SENT
            ax.add_patch(FancyBboxPatch((x + 0.018, y), w - 0.036, 0.044, boxstyle="round,pad=0.003,rounding_size=0.01", fc=c, ec=c))
            ax.text(x + w / 2, y + 0.022, h, ha="center", va="center", color="white", fontsize=8.8, fontweight="bold")
    ax.text(0.02, 0.835, "From the outside in", color=RED, fontsize=9.5, fontweight="bold")
    ax.text(0.02 + 4 * (w + gap), 0.835, "Once inside", color=NAVY, fontsize=9.5, fontweight="bold")
    footer(ax, "Stage behaviours: Microsoft 21 Oct, 6 Nov and 25 Nov 2026; FBI FLASH-20261113-001; ThreatDefence. Hunt IDs match files in queries/ and detections/.")
    save(fig, "02-attack-chain-coverage")


# 3 ------------------------------------------------------------------ runbook flow
def workflow():
    fig, ax = canvas(13.5, 5.6, "The hunt runbook: cheap, high-confidence checks first, behavioural hunts after",
                     "Each step lists its hunts. Pivot queries (1B for IPs, 3C for web clients) are used whenever a step produces a suspect.")
    steps = [("0", "Log coverage", "0A 0B"), ("1", "Indicators &\ncampaign sweep", "1A-1E"), ("2", "Password\nspray", "2A-2C"),
             ("3", "Web\nreconnaissance", "3A-3D"), ("4", "Workload\nidentity", "4A-4G"), ("5", "Cloud control\nplane & data", "5A-5E"),
             ("6", "Server post-\nexploitation", "6A-6G"), ("7", "Alert\ncorrelation", "7A-7C"), ("8", "Triage &\nrespond", "states + score")]
    w, gap = 0.098, 0.0105
    for i, (n, t, h) in enumerate(steps):
        x = 0.02 + i * (w + gap)
        fc = "#EEF2F7" if i in (0, 8) else "white"
        ec = AMBER if i == 0 else (RED if i == 8 else NAVY)
        ax.add_patch(FancyBboxPatch((x, 0.42), w, 0.30, boxstyle="round,pad=0.004,rounding_size=0.02", fc=fc, ec=ec, lw=1.5))
        ax.text(x + w / 2, 0.665, n, ha="center", va="center", color="white", fontweight="bold", fontsize=11,
                bbox=dict(boxstyle="circle,pad=0.35", fc=ec, ec=ec))
        ax.text(x + w / 2, 0.555, t, ha="center", va="center", fontsize=9.2, fontweight="bold", color=INK, linespacing=1.2)
        ax.text(x + w / 2, 0.455, h, ha="center", va="center", fontsize=8.4, color="#4A5568")
        if i < len(steps) - 1:
            arrow(ax, x + w, 0.57, x + w + gap, 0.57, color=GREY)
    ax.add_patch(FancyBboxPatch((0.13, 0.17), 0.64, 0.12, boxstyle="round,pad=0.004,rounding_size=0.02", fc="#FFF6E8", ec=AMBER, lw=1.2))
    ax.text(0.45, 0.23, "Pivots:  1B everything a suspect IP touched   |   3C hourly timeline of a suspect web client   |   4E token -> Graph changes",
            ha="center", va="center", fontsize=9, color=INK)
    for i in (1, 2, 3, 4):
        x = 0.02 + i * (w + gap) + w / 2
        arrow(ax, x, 0.42, x, 0.29, color=AMBER, ls="--", lw=1.1)
    ax.text(0.02, 0.33, "Step 0 gate: a missing table is a blind spot, not a clean result.", fontsize=9, color=AMBER, fontweight="bold")
    box(ax, 0.80, 0.08, 0.185, 0.27, "Step 8 outcome", "\n\nsuspected -> corroborated\n-> confirmed\n\ncontain at 8+ points, or\n2 evidence types in 3 h", fc="#FDEDEC", ec=RED, body_size=8.2)
    footer(ax, "Order follows repo C's runbook; steps 1 (campaign sweep), 4 (token and multi-stage correlation) and 5 (data access) add repo B's hunts.")
    save(fig, "03-hunt-workflow")


# 4 ------------------------------------------------------------------ speed infographic
def speed():
    fig = plt.figure(figsize=(13, 6.2), dpi=150)
    fig.text(0.02, 0.955, "Why tempo is the signal: verified numbers from ARTEX intrusions", fontsize=16, fontweight="bold", color=INK, va="top")
    fig.text(0.02, 0.895, "Each figure is quoted from the source named under it. Nothing here is modelled or estimated.", fontsize=10, color="#4A5568", va="top")
    cards = [("5 min", "AI agent: GitHub search for client\nsecrets -> data taken from Key Vault", "Microsoft, 25 Nov 2026"),
             ("< 3 h", "initial targeting -> privileged access\nin multiple Storm-0940 intrusions", "Microsoft, 21 Oct 2026"),
             ("2,900/min", "peak failed sign-ins; 151,000+ in total;\n~98% were lockout responses", "Microsoft, 21 Oct 2026"),
             ("2,250+", "tenants Storm-0940 ATTEMPTED to sign in to\n(attempts - not confirmed compromises)", "Microsoft, 21 Oct 2026")]
    for i, (big, txt, src) in enumerate(cards):
        x = 0.02 + i * 0.245
        a = fig.add_axes([x, 0.50, 0.225, 0.33])
        a.axis("off")
        a.add_patch(FancyBboxPatch((0.01, 0.01), 0.98, 0.98, boxstyle="round,pad=0.0,rounding_size=0.06", fc=LIGHT, ec=NAVY, lw=1.2, transform=a.transAxes, clip_on=False))
        a.text(0.5, 0.72, big, ha="center", va="center", fontsize=26, fontweight="bold", color=RED if i < 3 else NAVY)
        a.text(0.5, 0.36, txt, ha="center", va="center", fontsize=9, color=INK, linespacing=1.35)
        a.text(0.5, 0.08, src, ha="center", va="center", fontsize=7.8, color="#5A6474", style="italic")
    ax = fig.add_axes([0.25, 0.10, 0.70, 0.28])
    vals = [40, 1500]
    ax.barh([1, 0], vals, color=[GREY, RED], height=0.55)
    ax.set_yticks([1, 0], ["Human hands-on-keyboard\n(typical, up to)", "ARTEX-driven\n(could exceed)"], fontsize=9.5)
    for y, v in zip([1, 0], vals):
        ax.text(v + 15, y, f"{v:,} commands / hour", va="center", fontsize=10, fontweight="bold", color=INK)
    ax.set_xlim(0, 1900)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_xlabel("commands per hour", fontsize=9)
    fig.text(0.02, 0.24, "Operator tempo", fontsize=12, fontweight="bold", color=INK)
    fig.text(0.02, 0.19, "CrowdStrike's Adam Meyers\nto CyberScoop, 30 Oct 2026", fontsize=8, color="#5A6474", style="italic")
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"04-tempo-numbers.{ext}", facecolor="white")
    plt.close(fig)
    print("wrote images/04-tempo-numbers.png/.svg")


# 5 ------------------------------------------------------------------ spray rhythm (illustrative)
def rhythm():
    import random
    random.seed(7)
    fig, ax = plt.subplots(figsize=(12, 4.2), dpi=150)
    human = sorted(random.uniform(0, 60) for _ in range(9))
    agent = [i * 1.0 + random.uniform(-0.08, 0.08) for i in range(61)]
    ax.vlines(human, 1.6, 2.4, color=GREY, lw=2.2)
    ax.vlines(agent, 0.1, 0.9, color=RED, lw=2.0)
    ax.set_yticks([0.5, 2.0], ["Agent loop\n(ARTEX spray)", "People\n(mistyped passwords)"], fontsize=10)
    ax.set_xlabel("seconds (one source address, one minute)")
    ax.set_xlim(-1, 61)
    ax.set_ylim(-0.1, 2.7)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title("Why hunt 2A uses the median gap between failures", loc="left", fontsize=14, fontweight="bold", color=INK, pad=24)
    ax.text(0, 2.82, "ILLUSTRATION, not measured data. Reported pattern: bursts of 20-60 min at a ~1 s median gap, new user agent per burst (Wiz via ThreatDefence).",
            fontsize=8.5, color="#4A5568", transform=ax.transData)
    ax.text(61, 2.45, "9 failures, uneven gaps", ha="right", fontsize=9, color="#4A5568")
    ax.text(61, 0.95, "61 failures, ~1 s apart", ha="right", fontsize=9, color=RED, fontweight="bold")
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"05-spray-rhythm.{ext}", facecolor="white")
    plt.close(fig)
    print("wrote images/05-spray-rhythm.png/.svg")


# 6 ------------------------------------------------------------------ signal durability
def durability():
    fig, ax = canvas(12.5, 6.0, "Which ARTEX signals survive an operator who changes things",
                     "Hunt every layer, but weight the bottom of the stack: behaviour is what a renamed build or new proxy cannot hide.")
    layers = [
        ("Published IPs", "rotate within minutes; hosting addresses\nget reassigned (FBI)", "1C 1E", "#F5B7B1", 0.62),
        ("Agent-chosen strings", "artex-pentest/1.0, artx5v, ArtexProbe -\npicked at run time, not in the code", "1A 6E", "#F8C471", 0.52),
        ("Code defaults", "norma/0.4 page reader, spa-api-recon,\ncanary 404 path - need a rebuild to change", "1A 3A D2", "#F9E79F", 0.42),
        ("Behaviour", "1 s spray rhythm, path bursts, credential + role\nin 1 h, web-process shells, bulk SecretGet", "2A 3B 4A 4B 5A 6A D1-D6", "#A9DFBF", 0.32),
    ]
    for i, (t, b, h, c, frac) in enumerate(layers):
        y = 0.66 - i * 0.145
        half = frac / 2
        ax.add_patch(FancyBboxPatch((0.36 - half, y), frac, 0.12, boxstyle="round,pad=0.003,rounding_size=0.015", fc=c, ec="white", lw=2))
        ax.text(0.36, y + 0.06, t, ha="center", va="center", fontsize=11, fontweight="bold", color=INK)
        ax.text(0.69, y + 0.08, b, ha="left", va="center", fontsize=8.6, color=INK, wrap=True)
        ax.text(0.69, y + 0.022, "Hunts: " + h, ha="left", va="center", fontsize=8.6, color=NAVY, fontweight="bold")
    ax.annotate("", xy=(0.03, 0.22), xytext=(0.03, 0.80), arrowprops=dict(arrowstyle="-|>", color=TEAL, lw=2))
    ax.text(0.045, 0.50, "harder to change", rotation=90, va="center", color=TEAL, fontsize=9, fontweight="bold")
    ax.text(0.36, 0.17, "Microsoft: \"The most reliable and durable signal of ARTEX activity is behavioral.\"", ha="center", fontsize=9, style="italic", color="#4A5568")
    footer(ax, "Sources: Microsoft 25 Nov 2026; ThreatDefence source-code review (what is in code vs chosen at run time); FBI FLASH-20261113-001.")
    save(fig, "06-signal-durability")


# 7 ------------------------------------------------------------------ triage states
def triage():
    fig, ax = canvas(13, 5.4, "Triage: evidence state decides the action, the score only orders the queue",
                     "States from repo B; points from repo C (author judgment, tune locally). A confirmed privileged change escalates regardless of score.")
    st = [("Suspected", "one behaviour or indicator\n(e.g. 2A spray, 1A UA)", "#FEF5E7", AMBER, "Keep as a lead,\ntune the hunt"),
          ("Corroborated", "independent telemetry ties it to\nan identity or host (2 sources)", "#FDEBD0", "#D68910", "Open an incident\n(5-7 points)"),
          ("Confirmed", "unauthorised access, change or\nexecution established", "#FADBD8", RED, "Contain now\n(8+ points, or 2 evidence\ntypes within 3 h)")]
    for i, (t, b, fc, ec, act) in enumerate(st):
        x = 0.04 + i * 0.32
        box(ax, x, 0.46, 0.26, 0.28, t, b, fc=fc, ec=ec, title_size=13, body_size=9)
        box(ax, x + 0.03, 0.17, 0.20, 0.17, act, "", fc="white", ec=ec, title_size=9.4)
        arrow(ax, x + 0.13, 0.46, x + 0.13, 0.34, color=ec)
        if i < 2:
            arrow(ax, x + 0.26, 0.60, x + 0.32, 0.60, color=GREY, lw=2)
    footer(ax, "Before escalating: check the authorised penetration-test schedule - ARTEX is a dual-use tool. Preserve logs before retention removes them.")
    save(fig, "07-triage-states")


# 8 ------------------------------------------------------------------ validation pipeline
def validation():
    fig, ax = canvas(13, 5.0, "How this repository is validated - and where validation stops",
                     "Green ran in this build. Amber runs in CI or on a workstation with Node.js. Red can only happen in your tenant.")
    items = [("schemas/", "Microsoft table reference\n+ hand-kept XDR tables", LIGHT, NAVY, 0.02),
             ("kqlcheck.py", "tables, columns, types,\naggregates, time column", "#E9F7EF", "#1E8449", 0.215),
             ("unit tests", "defect fixtures, manifest,\nrunner safety, links", "#E9F7EF", "#1E8449", 0.41),
             ("ARM build", "converted XDR hunts re-\nchecked; rules disabled", "#E9F7EF", "#1E8449", 0.605),
             ("Kusto.Language", "Microsoft parser via npm\n(validate-kql.js)", "#FEF5E7", AMBER, 0.80)]
    for t, b, fc, ec, x in items:
        box(ax, x, 0.48, 0.175, 0.24, t, b, fc=fc, ec=ec, body_size=8.6)
    for x in (0.195, 0.39, 0.585, 0.78):
        arrow(ax, x, 0.60, x + 0.02, 0.60, color=GREY)
    box(ax, 0.215, 0.12, 0.56, 0.2, "Not covered by static checks", "run_sentinel_smoke.py execution in your workspace  |  thresholds vs a normal week\n"
        "false-positive rate  |  ingestion delay  |  sovereign-cloud table availability", fc="#FDEDEC", ec=RED, body_size=8.6)
    arrow(ax, 0.69, 0.48, 0.60, 0.32, color=RED, ls="--")
    save(fig, "08-validation-pipeline")


# 9 ------------------------------------------------------------------ scorecard
def scorecard():
    data = json.loads((ROOT / "docs" / "review-scores.json").read_text(encoding="utf-8"))
    crit = data["criteria"]
    repos = data["repos"]
    import numpy as np
    fig, ax = plt.subplots(figsize=(12.5, 5.6), dpi=150)
    x = np.arange(len(crit))
    wbar = 0.26
    colors = [RED, AMBER, TEAL]
    for i, r in enumerate(repos):
        pct = [r["scores"][c["key"]] / c["weight"] * 100 for c in crit]
        bars = ax.bar(x + (i - 1) * wbar, pct, wbar, label=f"{r['label']} - {sum(r['scores'].values())}/100", color=colors[i])
        for b, c in zip(bars, crit):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.2, f"{r['scores'][c['key']]}", ha="center", fontsize=7.8)
    ax.set_xticks(x, [f"{c['name']}\n(of {c['weight']})" for c in crit], fontsize=9)
    ax.set_ylabel("% of available points")
    ax.set_ylim(0, 112)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.10), ncol=3, frameon=False, fontsize=9.5)
    fig.suptitle("Repository scorecard by criterion (numbers on bars are points)", x=0.02, ha="left", fontsize=14, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    for ext in ("png", "svg"):
        fig.savefig(OUT / f"09-repository-scorecard.{ext}", facecolor="white")
    plt.close(fig)
    print("wrote images/09-repository-scorecard.png/.svg")


if __name__ == "__main__":
    architecture()
    chain()
    workflow()
    speed()
    rhythm()
    durability()
    triage()
    validation()
    scorecard()
