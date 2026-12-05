"""Self-contained frosted-glass HTML report (no external fonts, scripts or images)."""

from __future__ import annotations

import json

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Certificate Inventory Report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --paper: #fbf4e6; --paper-line: rgba(90, 60, 30, .18); --seal: #c8452c;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f8a66; --good-bg: rgba(31, 154, 114, .14); --bad: #b83c24; --bad-bg: rgba(226, 88, 58, .14); --warn: #94590b; --warn-bg: rgba(200, 130, 20, .15);
  --crit: #9e1f12; --crit-bg: rgba(170, 30, 15, .16); --low: #3f6a8a; --low-bg: rgba(63, 106, 138, .14);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --paper: #4a3b2c; --paper-line: rgba(255, 230, 200, .14); --seal: #ff7a55;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6b5a; --crit-bg: rgba(255, 90, 70, .2); --low: #8cc4ec; --low-bg: rgba(140, 196, 236, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --paper: #4a3b2c; --paper-line: rgba(255, 230, 200, .14); --seal: #ff7a55;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6b5a; --crit-bg: rgba(255, 90, 70, .2); --low: #8cc4ec; --low-bg: rgba(140, 196, 236, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; overflow-x: hidden }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
code { font-family: var(--f-num); font-size: 12px }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .frame { right: 8%; top: 10%; width: 26%; height: 30%; border-radius: 4px; border: 10px solid var(--wood-2); box-shadow: inset 0 0 0 2px var(--wood), 0 18px 30px -12px var(--shadow);
  background: radial-gradient(circle at 78% 74%, var(--seal) 0 18px, transparent 19px), repeating-linear-gradient(180deg, transparent 0 22px, var(--paper-line) 22px 24px) 0 30% / 100% 50% no-repeat, var(--paper) }
.room .ribbon { right: calc(8% + 26% * .17); top: calc(10% + 30% * .66); width: 14px; height: 46px; background: var(--seal); transform: rotate(14deg); opacity: .85 }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 440px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink); border-radius: var(--r-pill); padding: 6px 12px; cursor: pointer; display: inline-flex; align-items: center; gap: 6px }
.theme svg { width: 14px; height: 14px }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }

.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .5 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .8 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.critical { background: var(--crit-bg); color: var(--crit) }
.pill.high, .pill.bad { background: var(--bad-bg); color: var(--bad) }
.pill.medium, .pill.warn { background: var(--warn-bg); color: var(--warn) }
.pill.low { background: var(--low-bg); color: var(--low) }
.pill.good { background: var(--good-bg); color: var(--good) }
.pill.flat, .pill.info { background: var(--card); color: var(--ink-2) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 12px }
.row-head h2 { margin: 0 }

.fc { display: grid; grid-template-columns: minmax(120px, 220px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.fc .row:hover .name, .fc .row:focus-visible .name { color: var(--me) }
.fc .row:focus-visible { outline: none }
.ftrack { position: relative; height: 24px; border-radius: 6px }
.fc .row:hover .ftrack { background: var(--card) }
.ftrack::before { content: ""; position: absolute; inset: 10px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 6px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c) }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
td small { color: var(--ink-2); display: block }
.scroll { overflow-x: auto }
.scroll table { min-width: 640px }
.scroll table.compact { min-width: 0 }

.filters { display: flex; flex-wrap: wrap; gap: 6px; align-items: center }
.fbtn { font: inherit; font-size: 12px; padding: 5px 11px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); cursor: pointer }
.fbtn[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.search { font: inherit; font-size: 13px; padding: 7px 12px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink); min-width: 220px }

.months { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 200px), 1fr)); gap: 12px }
.month { padding: 14px 16px; display: flex; flex-direction: column; gap: 8px; min-width: 0 }
.month h3 { margin: 0; font-size: 14px; font-weight: 600; display: flex; justify-content: space-between; align-items: baseline }
.month h3 span { font-family: var(--f-num); font-size: 12px; color: var(--ink-2) }
.month.expired { border-color: var(--bad) }
.month.empty { opacity: .55 }
.slot { display: flex; align-items: center; gap: 8px; font-size: 12.5px; min-width: 0 }
.slot i { flex: none; width: 9px; height: 9px; border-radius: 50%; background: var(--c) }
.slot .t { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap }
.slot .d { font-family: var(--f-num); font-size: 11.5px; color: var(--ink-2) }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--ink-2); flex-wrap: wrap }
.legend span { display: inline-flex; align-items: center; gap: 6px }
.legend i { width: 10px; height: 10px; border-radius: 50%; background: var(--c) }
.strip { position: relative; height: 54px; border-radius: 12px; background: var(--card); overflow: hidden }
.strip .m { position: absolute; top: 0; bottom: 0; border-left: 1px dashed var(--ink-3); font-size: 10.5px; color: var(--ink-3); padding: 2px 4px }
.strip .dot { position: absolute; top: 24px; width: 12px; height: 12px; margin-left: -6px; border-radius: 50%; background: var(--c); border: 2px solid var(--card-hi) }
.strip .today { position: absolute; top: 0; bottom: 0; width: 2px; background: var(--me) }

.steps { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 6px; max-width: 72ch }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 10px }

[data-tip], [data-f], [data-c] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(340px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s; overflow-wrap: anywhere }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }
.tip hr { border: 0; border-top: 1px solid currentColor; opacity: .2; margin: 7px 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible, input:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card, .tip { transition: none } .card.lift:hover { transform: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .name { grid-column: 1 / -1 } .tile .big { font-size: 24px } .dock button { padding: 9px 10px; font-size: 12.5px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="frame"></i><i class="ribbon"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>CI</b><span>cert-inventory</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="midline"></span></div>
    <span class="chip num" data-tip="data" tabindex="0" id="genchip"></span>
    <button type="button" class="theme" id="themeBtn" aria-label="Switch light or dark theme"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg><span id="themeLbl">Dark</span></button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="calendar">Calendar</button>
  <button type="button" data-view="owners">Owners</button>
  <button type="button" data-view="inventory">Inventory</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script type="application/json" id="report-data">__DATA__</script>
<script>
const R = JSON.parse(document.getElementById("report-data").textContent);
const S = R.summary, NOW = new Date(R.generated);
const CERT = Object.fromEntries(R.certificates.map(c => [c.fingerprint, c]));
const SEVS = ["critical", "high", "medium", "low", "info"];
const SEVC = {critical: "var(--crit)", high: "var(--bad)", medium: "var(--warn)", low: "var(--low)", info: "var(--ink-3)"};
const TIPS = {
  who: `<span class="t">cert-inventory</span>Offline certificate inventory built from exported files and scan CSVs. Nothing was fetched from the network.`,
  data: `<span class="t">When</span>Report time (UTC). Days left are counted from this moment.`,
  sev: `<span class="t">Severity</span>critical: broken now. high: likely outage or real weakness. medium: fix this cycle. low: housekeeping.`,
  exp30: `<span class="t">Expiring within 30 days</span>Certificates still valid but inside the usual renewal window.`,
  dedupe: `<span class="t">Unique certificates</span>Copies of the same certificate in several files count once (SHA-256 of the DER).`,
  ics: `<span class="t">Calendar export</span>Run <code>cert-inventory calendar ... --ics renewals.ics</code> for one all-day reminder per certificate, 30 days before expiry.`,
  chain: `<span class="t">Chain</span>Issuer found inside the inputs by AKI/SKI, then by issuer DN. Signatures are not verified.`
};
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = k => `<span class="i" data-tip="${k}" tabindex="0" aria-label="What does this mean?">?</span>`;
const day = s => s.slice(0, 10);
const dcol = d => d < 0 ? "var(--crit)" : d <= 7 ? "var(--bad)" : d <= 30 ? "var(--warn)" : d <= 60 ? "var(--low)" : "var(--good)";
const pill = s => `<span class="pill ${s}">${s}</span>`;

function certTip(c) {
  return `<span class="t">${esc(c.name)}</span>${esc(c.subject)}<hr>
    Issuer: ${esc(c.issuer)}<br>Expires ${esc(day(c.not_after))} (${Math.round(c.days_left)} days)<br>
    Key: ${esc(c.key_algorithm)} ${esc(c.key_bits || "")} ${esc(c.key_curve || "")}<br>Signature: ${esc(c.signature_algorithm)}<br>
    Owner: ${esc(c.owner)}<br>Chain: ${esc(c.chain.join(" > "))}${c.chain_complete ? "" : " (incomplete)"}<hr>
    <span class="num">${esc(c.fingerprint.slice(0, 32))}...</span>`;
}
function findingTip(f) {
  return `<span class="t">${esc(f.title)}</span>${esc(f.explanation)}<hr><b>Detail:</b> ${esc(f.detail)}<hr><b>Fix:</b> ${esc(f.fix)}`;
}

function overview() {
  const bySev = S.by_severity, urgent = bySev.critical + bySev.high;
  const checks = Object.entries(S.by_check).map(([id, n]) => {
    const f = R.findings.find(x => x.check === id);
    return {id, n, sev: f.severity, title: f.title};
  }).sort((a, b) => SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev) || b.n - a.n);
  const max = Math.max(1, ...checks.map(c => c.n));
  const soon = R.certificates.filter(c => c.days_left <= 90).slice(0, 8);
  return `<div class="head"><div><h1>Certificate hygiene</h1>
    <p class="sub">${S.certificates} unique certificates from exported files, seen on ${S.endpoints} endpoints. ${S.findings} findings across ${Object.keys(S.by_check).length} checks.</p></div>
    <span class="tag">${esc(day(R.generated))}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Certificates ${info("dedupe")}</span><span class="big num">${S.certificates}</span><span class="note">${S.leaves} leaf, ${S.cas} CA, ${S.duplicates_merged} copies merged</span></div>
    <div class="card lift tile"><span class="lbl">Expired</span><span class="big num">${S.expired}</span>${S.expired ? pill("critical") : `<span class="pill good">none</span>`}</div>
    <div class="card lift tile"><span class="lbl">Expiring in 30 days ${info("exp30")}</span><span class="big num">${S.expiring_30d}</span><span class="pill medium">renew now</span></div>
    <div class="card lift tile"><span class="lbl">Critical + high ${info("sev")}</span><span class="big num">${urgent}<small>/${S.findings}</small></span><span class="pill ${urgent ? "high" : "good"}">${urgent ? "needs action" : "clear"}</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><div class="row-head"><h2>Findings by check ${info("sev")}</h2></div>
      <div class="fc">${checks.map(c => `<div class="row" data-tip="ck:${esc(c.id)}" tabindex="0" aria-label="${esc(c.title)}: ${c.n}">
        <div class="name">${esc(c.title)}<small>${esc(c.id)}</small></div>
        <div class="ftrack"><i class="fill" style="width:${(c.n / max * 100).toFixed(1)}%;--c:${SEVC[c.sev]}"></i></div>
        <div class="val num">${c.n}</div></div>`).join("")}</div>
      <p class="hint">Hover or tap a row for what it means and how to fix it.</p></section>
    <section class="card panel-card solid-read"><div class="row-head"><h2>Next 90 days</h2><span class="note">soonest first</span></div>
      <div class="scroll"><table class="compact"><thead><tr><th>Certificate</th><th>Owner</th><th class="n">Days left</th></tr></thead><tbody>
      ${soon.map(c => `<tr data-c="${c.fingerprint}" tabindex="0"><td>${esc(c.name)}<small>${esc(c.endpoints.slice(0, 2).join(", ") || "not seen in scans")}</small></td><td>${esc(c.owner)}</td>
        <td class="n num" style="color:${dcol(c.days_left)}">${Math.round(c.days_left)}</td></tr>`).join("") || `<tr><td colspan="3">Nothing expires in 90 days.</td></tr>`}
      </tbody></table></div></section>
  </div>`;
}

let sevFilter = "all";
function findings() {
  const rows = R.findings.map((f, i) => [f, i]).filter(([f]) => sevFilter === "all" || f.severity === sevFilter);
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Every finding has an id, a severity, the evidence, and a fix. Hover a row for the full explanation.</p></div>
    <span class="tag">${R.findings.length} total</span></div>
  <section class="card panel-card solid-read">
    <div class="row-head"><div class="filters" role="group" aria-label="Filter by severity">
      ${["all", ...SEVS].filter(s => s === "all" || S.by_severity[s]).map(s => `<button type="button" class="fbtn" data-sev="${s}" aria-pressed="${s === sevFilter}">${s}${s === "all" ? "" : " " + S.by_severity[s]}</button>`).join("")}
    </div></div>
    <div class="scroll"><table><thead><tr><th>Severity</th><th>Check</th><th>Certificate</th><th>Owner</th><th>Detail</th></tr></thead><tbody>
    ${rows.map(([f, i]) => `<tr data-f="${i}" tabindex="0"><td>${pill(f.severity)}</td><td><code>${esc(f.check)}</code></td>
      <td>${esc(f.name)}<small>${esc(f.hosts.slice(0, 2).join(", "))}${f.hosts.length > 2 ? " +" + (f.hosts.length - 2) : ""}</small></td>
      <td>${esc(f.owner)}</td><td>${esc(f.detail)}</td></tr>`).join("")}
    </tbody></table></div></section>`;
}

let calBy = "month";
function calendar() {
  const buckets = R.calendar[calBy];
  const horizon = calBy === "month" ? 365 : 120;
  const leaves = R.certificates.filter(c => c.days_left > -60 && c.days_left <= horizon);
  return `<div class="head"><div><h1>Expiry calendar</h1><p class="sub">When each certificate runs out, grouped by ${calBy}. Export the same dates as calendar reminders ${info("ics")}</p></div>
    <div class="filters" role="group" aria-label="Group by"><button type="button" class="fbtn" data-by="month" aria-pressed="${calBy === "month"}">By month</button><button type="button" class="fbtn" data-by="week" aria-pressed="${calBy === "week"}">By week</button></div></div>
  <section class="card panel-card"><div class="row-head"><h2>Timeline, next ${horizon} days</h2>
    <div class="legend"><span><i style="--c:var(--crit)"></i>expired</span><span><i style="--c:var(--bad)"></i>7 days</span><span><i style="--c:var(--warn)"></i>30</span><span><i style="--c:var(--low)"></i>60</span><span><i style="--c:var(--good)"></i>later</span></div></div>
    <div class="strip">${strip(leaves, horizon)}</div></section>
  <div class="months">${buckets.map(b => `<section class="card lift month ${b.key === "expired" ? "expired" : ""}">
      <h3>${esc(b.label)}<span>${b.certificates.length}</span></h3>
      ${b.certificates.map(fp => CERT[fp]).map(c => `<div class="slot" data-c="${c.fingerprint}" tabindex="0"><i style="--c:${dcol(c.days_left)}"></i><span class="t">${esc(c.name)}</span><span class="d">${esc(day(c.not_after).slice(5))}</span></div>`).join("")}
    </section>`).join("") || `<p>Nothing expires in the horizon.</p>`}</div>`;
}
function strip(list, horizon) {
  const lo = -30, span = horizon - lo, x = d => ((Math.max(lo, Math.min(horizon, d)) - lo) / span * 100).toFixed(2);
  const marks = [];
  for (let d = 0; d < horizon - 10; d += calBy === "month" ? 30 : 14) marks.push(`<span class="m num" style="left:${x(d)}%">+${d}d</span>`);
  return marks.join("") + `<span class="today" style="left:${x(0)}%" aria-hidden="true"></span>` +
    list.map(c => `<span class="dot" data-c="${c.fingerprint}" tabindex="0" style="left:${x(c.days_left)}%;--c:${dcol(c.days_left)}" aria-label="${esc(c.name)}"></span>`).join("");
}

function owners() {
  const max = Math.max(1, ...R.owners.map(o => o.certificates));
  return `<div class="head"><div><h1>Owners</h1><p class="sub">Who renews what. Owners come from the rules file (SAN, subject and host patterns); the first matching rule wins.</p></div></div>
  <div class="grid2">
    <section class="card panel-card"><h2>Certificates per owner</h2><div class="fc">${R.owners.map(o => `<div class="row" tabindex="0" data-tip="ow:${esc(o.owner)}">
      <div class="name">${esc(o.owner)}<small>${esc(o.contact || "no contact")}</small></div>
      <div class="ftrack"><i class="fill" style="width:${(o.certificates / max * 100).toFixed(1)}%;--c:${o.owner === "(unknown)" ? "var(--bad)" : "var(--good)"}"></i></div>
      <div class="val num">${o.certificates}</div></div>`).join("")}</div></section>
    <section class="card panel-card solid-read"><h2>Runbooks</h2><div class="scroll"><table><thead><tr><th>Owner</th><th class="n">Certs</th><th class="n">Findings</th><th>Next expiry</th></tr></thead><tbody>
      ${R.owners.map(o => `<tr><td>${esc(o.owner)}</td><td class="n num">${o.certificates}</td><td class="n num">${o.findings}</td><td class="num">${esc(o.next_expiry ? day(o.next_expiry) : "-")}</td></tr>`).join("")}
      </tbody></table></div><p class="hint">cert-inventory runbook writes one Markdown runbook per owner.</p></section>
  </div>`;
}

let query = "";
function inventory() {
  const q = query.toLowerCase();
  const rows = R.certificates.filter(c => !q || [c.name, c.subject, c.issuer, c.owner, c.fingerprint, ...c.san_dns, ...c.endpoints].join(" ").toLowerCase().includes(q));
  return `<div class="head"><div><h1>Inventory</h1><p class="sub">Unique certificates, soonest expiry first. Chain status ${info("chain")}</p></div>
    <input class="search" id="q" type="search" placeholder="Filter by name, owner, host, fingerprint" value="${esc(query)}" aria-label="Filter certificates"></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Certificate</th><th>Expires</th><th class="n">Days</th><th>Key</th><th>Owner</th><th>Chain</th><th>Seen on</th></tr></thead><tbody id="invrows">
  ${rows.map(c => `<tr data-c="${c.fingerprint}" tabindex="0"><td>${esc(c.name)}<small>${c.is_ca ? "CA" : "leaf"}${c.self_signed ? ", self-signed" : ""}</small></td>
    <td class="num">${esc(day(c.not_after))}</td><td class="n num" style="color:${dcol(c.days_left)}">${Math.round(c.days_left)}</td>
    <td>${esc(c.key_algorithm)} ${esc(c.key_bits || "")}<small>${esc(c.signature_algorithm)}</small></td><td>${esc(c.owner)}</td>
    <td>${c.chain_complete ? `<span class="pill good">complete</span>` : `<span class="pill medium">partial</span>`}</td>
    <td>${esc(c.endpoints.slice(0, 3).join(", ") || "-")}${c.endpoints.length > 3 ? ` +${c.endpoints.length - 3}` : ""}</td></tr>`).join("") || `<tr><td colspan="7">No match.</td></tr>`}
  </tbody></table></div></section>`;
}

const SEL = "[data-tip],[data-f],[data-c]";
let tipFor = null;
function tipHTML(el) {
  const t = el.dataset.tip;
  if (t && t.startsWith("ck:")) { const f = R.findings.find(x => x.check === t.slice(3)); return f ? `<span class="t">${esc(f.title)}</span>${esc(f.explanation)}<hr><b>Fix:</b> ${esc(f.fix)}` : "" }
  if (t && t.startsWith("ow:")) { const o = R.owners.find(x => x.owner === t.slice(3)); return o ? `<span class="t">${esc(o.owner)}</span>${o.certificates} certificates, ${o.findings} findings<br>${esc(o.contact || "no contact on file")}` : "" }
  if (t) return TIPS[t] || "";
  if (el.dataset.f) return findingTip(R.findings[+el.dataset.f]);
  if (el.dataset.c) return CERT[el.dataset.c] ? certTip(CERT[el.dataset.c]) : "";
  return "";
}
function showTip(el) {
  const html = tipHTML(el);
  if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const target = el.classList.contains("row") ? el.querySelector(".ftrack") || el : el;
  const r = target.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  let left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => {
  if (e.pointerType !== "mouse") return;
  const el = e.target.closest(SEL);
  if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
});
document.addEventListener("click", e => {
  const sev = e.target.closest("[data-sev]"), by = e.target.closest("[data-by]");
  if (sev) { sevFilter = sev.dataset.sev; return show("findings", true) }
  if (by) { calBy = by.dataset.by; return show("calendar", true) }
  const el = e.target.closest(SEL);
  if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
document.addEventListener("input", e => {
  if (e.target.id !== "q") return;
  query = e.target.value; const pos = e.target.selectionStart;
  show("inventory", true);
  const q = document.getElementById("q"); q.focus(); try { q.setSelectionRange(pos, pos) } catch (_) {}
});
addEventListener("scroll", hideTip, {passive: true});
addEventListener("resize", hideTip);

const root = document.documentElement, themeLbl = document.getElementById("themeLbl");
function effectiveDark() { return root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches }
function syncThemeLabel() { themeLbl.textContent = effectiveDark() ? "Light" : "Dark" }
function setTheme(t) { root.dataset.theme = t; try { localStorage.setItem("ci-theme", t) } catch (_) {} syncThemeLabel() }
(function initTheme() {
  let t = new URLSearchParams(location.search).get("theme");
  if (!t) { try { t = localStorage.getItem("ci-theme") } catch (_) {} }
  if (t === "dark" || t === "light") root.dataset.theme = t;
  syncThemeLabel();
})();
document.getElementById("themeBtn").addEventListener("click", () => setTheme(effectiveDark() ? "light" : "dark"));

document.getElementById("midline").textContent = `${S.certificates} certificates, ${S.findings} findings, ${S.expiring_30d} expiring in 30 days`;
document.getElementById("genchip").textContent = R.generated.slice(0, 16).replace("T", " ") + " UTC";

const VIEWS = {overview, findings, calendar, owners, inventory};
let current = "overview";
function show(name, keep) {
  hideTip();
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keep) { try { history.replaceState(null, "", location.search + "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""


def render_html(report: dict) -> str:
    data = json.dumps(report, separators=(",", ":"))
    # Keep the JSON inert inside <script>: no "</script>" or "<!--" can close or confuse it.
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return TEMPLATE.replace("__DATA__", data)
