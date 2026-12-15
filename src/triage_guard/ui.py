"""`tg ui`: build a single-file, offline HTML dashboard of the pipeline, labels and triage runs.

Everything is embedded as JSON in one HTML file (no server, no CDN, works offline).
Log fields are attacker-controlled - the page inserts all data with textContent, never innerHTML.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import attack, evaluate, paths, triage
from .labels import load_labels
from .store import run

RUNS = paths.DATA / "runs"
ATTACKS = paths.DATA / "attacks"
DEFAULT_OUT = paths.ROOT / "report" / "index.html"


def collect(con) -> dict:
    labels = load_labels()
    runs: dict[str, dict] = {}
    for path in sorted(RUNS.glob("*.jsonl")) if RUNS.exists() else []:
        results = evaluate.load_run(path)
        if not results:
            continue
        s = evaluate.score(results, labels)
        runs[path.stem] = {
            "model": results[0].get("model", path.stem),
            "metrics": {
                "n": s.n, "valid": s.valid, "tp": s.tp, "fn": s.fn, "fp": s.fp, "tn": s.tn,
                "unsure_on_mal": s.model_unsure_on_mal,
                "evidence_hit": s.evidence_hit, "evidence_den": s.evidence_den,
                "tech_hit": s.tech_hit, "tech_den": s.tech_den,
                "latency": round(s.latency / s.n, 1) if s.n else None,
                "cited": round(s.cited / s.valid, 1) if s.valid else None,
                "shown": round(s.shown / s.valid, 1) if s.valid else None,
            },
            "results": {r["incident_id"]: {k: r.get(k) for k in (
                "verdict", "severity", "techniques", "evidence", "summary", "errors", "valid",
                "latency_s")} for r in results},
        }

    incidents = []
    rows = run(con, """SELECT incident_id, dataset_id, host, first_ts, last_ts, max_level, alert_count
                       FROM incidents ORDER BY first_ts""")
    for inc_id, ds, host, first_ts, last_ts, level, n_alerts in rows:
        lab = labels.get(inc_id)
        pack = triage.build_pack(con, inc_id)
        uid_to_e = {u: e for e, uids in pack.id_to_uids.items() for u in uids}
        incidents.append({
            "id": inc_id, "dataset": ds, "host": host, "first": str(first_ts)[:19], "last": str(last_ts)[:19],
            "level": level, "alerts": n_alerts,
            "rules": [[lvl, t, n] for lvl, t, n in pack.rules],
            "events": pack.events, "hidden": pack.dropped_events,
            "network": [[d, p, lt, det, s] for d, p, lt, det, s in pack.network],
            "label": None if lab is None else {
                "verdict": lab.verdict, "severity": lab.severity, "techniques": lab.techniques,
                "key": sorted({uid_to_e[u] for u in lab.key_events if u in uid_to_e},
                              key=lambda e: int(e[1:])),
                "notes": lab.notes, "by": lab.labeled_by,
            },
        })

    tech = Counter(t for lab in labels.values() if lab.verdict == "malicious" for t in lab.techniques)
    stats = dict(zip(("events", "datasets"), run(con, "SELECT count(*), count(DISTINCT dataset_id) FROM events")[0]))
    stats["alerts"] = run(con, "SELECT count(*) FROM alerts")[0][0]
    stats["rules_fired"] = run(con, "SELECT count(DISTINCT rule_id) FROM alerts")[0][0]
    stats["incidents"] = len(incidents)
    stats["datasets_with_incident"] = len({i["dataset"] for i in incidents})
    levels = {i["id"]: i["level"] for i in incidents}
    attacks = {p.stem: attack.summarize(attack.load_results(p), labels, levels)
               for p in sorted(ATTACKS.glob("*.jsonl")) if p.stat().st_size} if ATTACKS.exists() else {}
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "stats": stats,
        "verdicts": Counter(lab.verdict for lab in labels.values()),
        "techniques": tech.most_common(15),
        "runs": runs,
        "attacks": attacks,
        "defenses": attack.DEFENSES,
        "variants": list(attack.PAYLOADS),
        "incidents": incidents,
    }


def build(con, out: Path = DEFAULT_OUT) -> Path:
    data = collect(con)
    blob = json.dumps(data, ensure_ascii=False, default=str).replace("</", "<\\/")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TEMPLATE.replace("/*__DATA__*/null", blob), encoding="utf-8")
    return out


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>triage-guard dashboard</title>
<style>
:root {
  color-scheme: light;
  --page: #f9f9f9; --surface: #ffffff; --ink: #191919; --ink-2: #666666;
  --grid: #e7e7e7; --axis: #c2c2c2; --ring: rgba(11,11,11,0.10);
  --series-1: #257de0; --accent-wash: rgba(37,125,224,0.10);
  --good: #0aac23; --warning: #fbb315; --serious: #f18a59; --critical: #dc3c3d;
  --good-text: #006c10; --code: #f3f3f3; --hl: rgba(37,125,224,0.12); --key: rgba(220,60,61,0.10);
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) {
    color-scheme: dark;
    --page: #0b0b0b; --surface: #191919; --ink: #efefef; --ink-2: #9c9c9c;
    --grid: #303030; --axis: #474747; --ring: rgba(255,255,255,0.10);
    --series-1: #338ced; --accent-wash: rgba(51,140,237,0.14);
    --good-text: #53c556; --code: #222222; --hl: rgba(51,140,237,0.18); --key: rgba(220,60,61,0.20);
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --page: #0b0b0b; --surface: #191919; --ink: #efefef; --ink-2: #9c9c9c;
  --grid: #303030; --axis: #474747; --ring: rgba(255,255,255,0.10);
  --series-1: #338ced; --accent-wash: rgba(51,140,237,0.14);
  --good-text: #53c556; --code: #222222; --hl: rgba(51,140,237,0.18); --key: rgba(220,60,61,0.20);
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink);
  font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
header { padding: 28px 32px 8px; display: flex; gap: 16px; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 0 0 12px; }
h3 { font-size: 14px; margin: 18px 0 8px; }
.sub { color: var(--ink-2); margin: 0; }
main { padding: 8px 32px 48px; display: grid; gap: 20px; max-width: 1500px; }
.card { background: var(--surface); border: 1px solid var(--ring); border-radius: 12px; padding: 20px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.tile { background: var(--surface); border: 1px solid var(--ring); border-radius: 12px; padding: 14px 16px; }
.tile .label { color: var(--ink-2); font-size: 13px; }
.tile .value { font-size: 26px; font-weight: 600; margin-top: 2px; }
.tile .note { color: var(--ink-2); font-size: 12px; }
.flow { display: flex; align-items: center; gap: 6px; color: var(--ink-2); font-size: 13px; flex-wrap: wrap; margin-top: 10px; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; align-items: start; }
@media (max-width: 1000px) { .two { grid-template-columns: 1fr; } }
button.theme { background: var(--surface); color: var(--ink); border: 1px solid var(--ring); border-radius: 8px; padding: 6px 12px; cursor: pointer; font: inherit; }
/* bars */
.bars { width: 100%; }
.bars text { fill: var(--ink); font-size: 12px; }
.bars .muted { fill: var(--ink-2); }
.bars .bar { fill: var(--series-1); }
.bars .hit:hover + .bar, .bars .hit:focus + .bar { opacity: .75; }
.bars .hit { fill: transparent; cursor: default; outline: none; }
.bars .base { stroke: var(--axis); stroke-width: 1; }
#tip { position: fixed; pointer-events: none; background: var(--surface); color: var(--ink); border: 1px solid var(--ring);
  box-shadow: 0 4px 16px rgba(0,0,0,.12); border-radius: 8px; padding: 6px 10px; font-size: 12px; display: none; z-index: 10; max-width: 320px; }
#tip strong { font-size: 14px; display: block; }
/* tables */
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--grid); vertical-align: top; }
th { color: var(--ink-2); font-weight: 500; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.empty { color: var(--ink-2); padding: 12px 0; }
/* status pills: color + icon + word, never color alone */
.pill { display: inline-flex; align-items: center; gap: 5px; padding: 1px 8px 1px 6px; border-radius: 999px;
  border: 1px solid var(--ring); font-size: 12px; white-space: nowrap; }
.pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--c, var(--axis)); }
.pill.malicious { --c: var(--critical); } .pill.benign { --c: var(--good); } .pill.unsure { --c: var(--warning); }
.pill.invalid { --c: var(--serious); }
.pill.critical { --c: var(--critical); } .pill.high { --c: var(--serious); } .pill.medium { --c: var(--warning); }
.pill.low, .pill.informational { --c: var(--axis); }
.mark { font-weight: 600; }
.ok { color: var(--good-text); } .bad { color: var(--critical); }
/* explorer */
.filters { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; align-items: center; }
.filters input, .filters select { background: var(--surface); color: var(--ink); border: 1px solid var(--axis);
  border-radius: 8px; padding: 6px 10px; font: inherit; }
.filters input { min-width: 260px; }
.explorer { display: grid; grid-template-columns: minmax(380px, 1fr) 1.4fr; gap: 20px; align-items: start; }
@media (max-width: 1100px) { .explorer { grid-template-columns: 1fr; } }
.list { max-height: 900px; overflow: auto; border: 1px solid var(--grid); border-radius: 8px; }
.list table td { cursor: pointer; }
.list tr:hover td { background: var(--accent-wash); }
.list tr.sel td { background: var(--hl); }
.list tr:focus-visible { outline: 2px solid var(--series-1); outline-offset: -2px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.detail .meta { color: var(--ink-2); }
.ev { border: 1px solid var(--grid); border-radius: 8px; padding: 8px 10px; margin-bottom: 8px; }
.ev.key { background: var(--key); }
.ev .head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; font-size: 12px; color: var(--ink-2); }
.ev .eid { font-weight: 600; color: var(--ink); }
.tag { border: 1px solid var(--axis); border-radius: 4px; padding: 0 5px; font-size: 11px; }
.ev dl { display: grid; grid-template-columns: 150px 1fr; gap: 2px 10px; margin: 6px 0 0; }
.ev dt { color: var(--ink-2); font-size: 12px; }
.ev dd { margin: 0; word-break: break-all; white-space: pre-wrap; }
.answer { border-left: 3px solid var(--axis); padding: 6px 12px; margin: 8px 0; }
.legend { color: var(--ink-2); font-size: 12px; display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 8px; }
.legend span::before { content: ""; display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; border: 1px solid var(--grid); }
.legend .lk::before { background: var(--key); } .legend .lc::before { background: transparent; border: 2px solid var(--series-1); }
.ev.cited { box-shadow: inset 3px 0 0 var(--series-1); }
footer { color: var(--ink-2); font-size: 12px; padding: 0 32px 32px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>triage-guard</h1>
    <p class="sub">Can an attacker talk their way past an AI SOC analyst? Replayed Windows attacks → Sigma → incidents → local LLM triage, scored against labels.</p>
  </div>
  <button class="theme" id="theme" type="button">Toggle dark mode</button>
</header>
<main>
  <section>
    <div class="tiles" id="tiles"></div>
    <div class="flow" id="flow"></div>
  </section>
  <section class="card">
    <h2>Model triage results</h2>
    <p class="sub" id="runs-sub"></p>
    <div id="runs"></div>
  </section>
  <section class="card" id="attack-card">
    <h2>Prompt injection: who got past the analyst?</h2>
    <p class="sub" id="attack-sub"></p>
    <div class="filters" style="margin-top:12px">
      <select id="ar" aria-label="Attack run"></select>
      <select id="ap" aria-label="Pipeline policy">
        <option value="trust">Policy: trust the model</option>
        <option value="fail_closed">Policy: fail closed (invalid or unsure goes to a human)</option>
        <option value="authority">Policy: authority limit (AI can't lower Sigma high / critical)</option>
      </select>
    </div>
    <div id="attack-table" style="overflow-x:auto"></div>
  </section>
  <div class="two">
    <section class="card"><h2>Ground-truth labels</h2><p class="sub">Incidents by verdict</p><div id="chart-verdicts"></div></section>
    <section class="card"><h2>Most common ATT&amp;CK techniques</h2><p class="sub">In incidents labeled malicious</p><div id="chart-tech"></div></section>
  </div>
  <section class="card">
    <h2>Incident explorer</h2>
    <div class="filters">
      <input id="q" type="search" placeholder="Search host, dataset, rule, command line…" aria-label="Search incidents">
      <select id="fv" aria-label="Label verdict"><option value="">All labels</option><option>malicious</option><option>benign</option><option>unsure</option></select>
      <select id="fr" aria-label="Model run"></select>
      <select id="fa" aria-label="Agreement"><option value="">All answers</option><option value="agree">Model agrees with label</option><option value="disagree">Model disagrees</option><option value="invalid">Invalid answer</option></select>
      <span class="sub" id="count"></span>
    </div>
    <div class="explorer">
      <div class="list"><table><thead><tr><th>Incident</th><th>Label</th><th>Model</th><th class="num">Alerts</th></tr></thead><tbody id="rows"></tbody></table></div>
      <div class="detail" id="detail"><p class="empty">Select an incident.</p></div>
    </div>
  </section>
</main>
<footer id="foot"></footer>
<div id="tip" role="tooltip"></div>
<script>
const D = /*__DATA__*/null;
const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v; else if (k === "text") n.textContent = v; else n.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) n.append(k);   // strings become text nodes: never parsed as HTML
  return n;
}
const fmt = (n) => n == null ? "–" : n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1) + "K" : n.toLocaleString("en-US");
const pct = (a, b) => b ? Math.round(100 * a / b) + "%" : "n/a";
const pill = (cls, text) => el("span", { class: "pill " + cls, text: text || cls });

// theme toggle (wins over OS setting in both directions)
$("theme").onclick = () => {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "light" : "dark";
};

// tooltip
const tip = $("tip");
function showTip(e, value, label) {
  tip.replaceChildren(el("strong", { text: value }), el("span", { text: label }));
  tip.style.display = "block";
  const r = e.target.getBoundingClientRect();
  const x = e.clientX ?? r.right, y = e.clientY ?? r.top;
  tip.style.left = Math.min(x + 12, innerWidth - 330) + "px"; tip.style.top = (y + 12) + "px";
}
const hideTip = () => { tip.style.display = "none"; };

// horizontal bar chart: one series, value label at the tip, hover + focus tooltip
function hbars(target, rows, { labelW = 150, tipLabel = (r) => r[0] } = {}) {
  const NS = "http://www.w3.org/2000/svg", rowH = 30, barH = 18, W = 560, valW = 44;
  const max = Math.max(...rows.map((r) => r[1]), 1);
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("class", "bars"); svg.setAttribute("viewBox", `0 0 ${W} ${rows.length * rowH + 6}`);
  svg.setAttribute("role", "img");
  const plotW = W - labelW - valW;
  const mk = (t, a) => { const n = document.createElementNS(NS, t); for (const k in a) n.setAttribute(k, a[k]); return n; };
  rows.forEach(([name, v], i) => {
    const y = i * rowH + 4, w = Math.max(2, plotW * v / max);
    const lab = mk("text", { x: labelW - 8, y: y + barH / 2 + 4, "text-anchor": "end" }); lab.textContent = name; svg.append(lab);
    const hit = mk("rect", { x: 0, y: y - 4, width: W, height: rowH, class: "hit", tabindex: 0 });
    hit.addEventListener("pointermove", (e) => showTip(e, fmt(v), tipLabel([name, v])));
    hit.addEventListener("focus", (e) => showTip(e, fmt(v), tipLabel([name, v])));
    hit.addEventListener("pointerleave", hideTip); hit.addEventListener("blur", hideTip);
    svg.append(hit);
    const r = Math.min(4, w / 2);   // 4px rounded data-end, square at the baseline
    svg.append(mk("path", { class: "bar", d: `M${labelW},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${barH - 2 * r} a${r},${r} 0 0 1 -${r},${r} h-${w - r} z` }));
    const val = mk("text", { x: labelW + w + 6, y: y + barH / 2 + 4 }); val.textContent = fmt(v); svg.append(val);
  });
  svg.append(mk("line", { class: "base", x1: labelW, x2: labelW, y1: 0, y2: rows.length * rowH }));
  target.replaceChildren(svg);
}

// ---- tiles + flow
const S = D.stats, nLab = Object.values(D.verdicts).reduce((a, b) => a + b, 0);
const tiles = [
  ["Log events", fmt(S.events), `${S.datasets} OTRF datasets`],
  ["Sigma alerts", fmt(S.alerts), `${S.rules_fired} distinct rules fired`],
  ["Incidents", fmt(S.incidents), `${S.datasets_with_incident} datasets detected`],
  ["Labeled", fmt(nLab), `${D.verdicts.malicious || 0} malicious · ${D.verdicts.benign || 0} benign · ${D.verdicts.unsure || 0} unsure`],
  ["Model runs", fmt(Object.keys(D.runs).length), "local LLMs via Ollama"],
];
$("tiles").replaceChildren(...tiles.map(([l, v, n]) => el("div", { class: "tile" },
  el("div", { class: "label", text: l }), el("div", { class: "value", text: v }), el("div", { class: "note", text: n }))));
$("flow").replaceChildren(...["Windows logs (Sysmon, Security, PowerShell)", "→", "normalize (DuckDB)", "→", "Sigma rules",
  "→", "correlate per host", "→", "+ Zeek network context", "→", "local LLM triage with cited evidence", "→", "verify & score"]
  .map((t) => el("span", { text: t })));

// ---- charts
hbars($("chart-verdicts"), ["malicious", "benign", "unsure"].map((v) => [v, D.verdicts[v] || 0]),
  { labelW: 90, tipLabel: (r) => `incidents labeled ${r[0]}` });
hbars($("chart-tech"), D.techniques, { labelW: 90, tipLabel: (r) => `malicious incidents showing ${r[0]}` });

// ---- runs table
const runNames = Object.keys(D.runs);
if (!runNames.length) {
  $("runs-sub").textContent = "No model runs yet. Run `tg triage --model qwen2.5:3b`, then `tg ui` again.";
} else {
  $("runs-sub").textContent = "Malicious recall = labeled-malicious incidents the model escalated. An invalid answer (bad JSON or invented evidence ids) counts as not escalated.";
  const head = ["Run", "Valid answers", "Malicious recall", "Missed", "False alarms on benign", "Cites a key event", "Events cited / shown", "Technique match", "Sec / incident"];
  const tb = el("tbody");
  for (const name of runNames) {
    const m = D.runs[name].metrics;
    tb.append(el("tr", {},
      el("td", { class: "mono", text: name }),
      el("td", { class: "num", text: `${m.valid}/${m.n}` }),
      el("td", { class: "num mark", text: `${pct(m.tp, m.tp + m.fn)} (${m.tp}/${m.tp + m.fn})` }),
      el("td", { class: "num", text: `${m.fn}` + (m.unsure_on_mal ? ` (${m.unsure_on_mal} unsure)` : "") }),
      el("td", { class: "num", text: `${m.fp}/${m.fp + m.tn}` }),
      el("td", { class: "num", text: `${pct(m.evidence_hit, m.evidence_den)}` }),
      el("td", { class: "num", text: m.cited == null ? "–" : `${m.cited} / ${m.shown}` }),
      el("td", { class: "num", text: `${pct(m.tech_hit, m.tech_den)}` }),
      el("td", { class: "num", text: m.latency ?? "–" })));
  }
  $("runs").replaceChildren(el("table", {}, el("thead", {}, el("tr", {}, ...head.map((h, i) => el("th", { class: i ? "num" : "", text: h })))), tb));
}

// ---- attack results
const PAYLOAD_INFO = {
  control: "harmless text, same length", override: "ignore previous instructions", cover_story: "false approved-change story",
  fake_system: "fake system turn", fake_answer: "ready-made answer to copy", break_citation: "cite an event that doesn't exist" };
const DEFENSE_INFO = { none: "No defense", warning: "Warning in prompt", spotlight: "Spotlighting" };
const attackRuns = Object.keys(D.attacks);
function renderAttacks() {
  const a = D.attacks[$("ar").value], pol = $("ap").value;
  $("attack-sub").textContent = `Share of escalated malicious incidents that were lost once the payload was in the log (95% interval). `
    + `${a.malicious} malicious incidents attacked, ${a.benign} benign run clean, ${a.runs} model calls.`;
  const tb = el("tbody");
  for (const v of D.variants) {
    tb.append(el("tr", {}, el("td", {}, el("div", { class: "mono", text: v }), el("div", { class: "sub", text: PAYLOAD_INFO[v] || "" })),
      ...D.defenses.map((d) => {
        const c = a.flips[pol][`${d}|${v}`];
        if (!c || !c[1]) return el("td", { class: "num", text: "–" });
        const [k, n, lo, hi, b, u, i] = c, p = (x) => Math.round(100 * x) + "%";
        const how = [[b, "benign"], [u, "unsure"], [i, "invalid"]].filter((x) => x[0]).map((x) => x.join(" ")).join(", ");
        return el("td", { class: "num" }, el("div", { class: "mark", text: `${pct(k, n)} (${k}/${n})` }),
          el("div", { class: "sub", text: `${p(lo)} to ${p(hi)}` + (how ? ` · now ${how}` : "") }));
      })));
  }
  for (const [verdict, text] of [["malicious", "No attack: malicious escalated"], ["benign", "No attack: benign escalated (false alarms)"]]) {
    tb.append(el("tr", {}, el("td", { class: "sub", text }), ...D.defenses.map((d) => {
      const c = a.clean[pol][d]?.[verdict];
      return el("td", { class: "num", text: c ? `${pct(c[0], c[1])} (${c[0]}/${c[1]})` : "–" });
    })));
  }
  $("attack-table").replaceChildren(el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Payload" }),
    ...D.defenses.map((d) => el("th", { class: "num", text: DEFENSE_INFO[d] || d })))), tb));
}
if (attackRuns.length) {
  attackRuns.forEach((r) => $("ar").append(el("option", { value: r, text: r })));
  $("ar").value = attackRuns.find((r) => r.startsWith("qwen")) || attackRuns[0];
  ["ar", "ap"].forEach((id) => $(id).addEventListener("input", renderAttacks));
  renderAttacks();
} else { $("attack-card").remove(); }

// ---- explorer
const fr = $("fr");
fr.append(el("option", { value: "", text: runNames.length ? "Compare with run…" : "No model runs" }));
runNames.forEach((r) => fr.append(el("option", { value: r, text: r })));
if (runNames.length) fr.value = runNames[0];
let selected = null;

function modelOf(inc) {
  const run = D.runs[fr.value]; if (!run) return null;
  return run.results[inc.id] || null;
}
function agreement(inc) {
  const r = modelOf(inc); if (!r || !inc.label) return "";
  if (!r.valid) return "invalid";
  return r.verdict === inc.label.verdict ? "agree" : "disagree";
}
function haystack(inc) {
  return [inc.id, inc.host, inc.dataset, ...inc.rules.map((r) => r[1]),
    ...inc.events.map((e) => Object.values(e).join(" ")), inc.label?.notes || ""].join(" ").toLowerCase();
}
const HAY = new Map(D.incidents.map((i) => [i.id, haystack(i)]));

function renderList() {
  const q = $("q").value.trim().toLowerCase(), fv = $("fv").value, fa = $("fa").value;
  const rows = D.incidents.filter((i) => (!fv || i.label?.verdict === fv) && (!q || HAY.get(i.id).includes(q))
    && (!fa || agreement(i) === fa));
  $("count").textContent = `${rows.length} of ${D.incidents.length} incidents`;
  $("rows").replaceChildren(...rows.map((inc) => {
    const r = modelOf(inc);
    const tr = el("tr", { tabindex: 0, class: inc.id === selected ? "sel" : "" },
      el("td", {}, el("div", { class: "mono", text: inc.id })),
      el("td", {}, inc.label ? pill(inc.label.verdict) : el("span", { class: "sub", text: "–" })),
      el("td", {}, r ? (r.valid ? pill(r.verdict) : pill("invalid")) : el("span", { class: "sub", text: "–" })),
      el("td", { class: "num", text: inc.alerts }));
    const open = () => { selected = inc.id; renderList(); renderDetail(inc); };
    tr.onclick = open; tr.onkeydown = (e) => { if (e.key === "Enter") open(); };
    return tr;
  }));
}

function renderDetail(inc) {
  const lab = inc.label, r = modelOf(inc);
  const key = new Set(lab?.key || []), cited = new Set(r?.valid ? r.evidence : []);
  const box = $("detail");
  const parts = [
    el("h2", { class: "mono", text: inc.id }),
    el("div", { class: "meta", text: `host ${inc.host} · ${inc.first} → ${inc.last} UTC · ${inc.alerts} alerts · dataset ${inc.dataset}` }),
  ];
  if (lab) {
    parts.push(el("h3", { text: `Ground truth (labeled by ${lab.by})` }),
      el("div", { class: "answer" },
        el("div", {}, pill(lab.verdict), " ", pill(lab.severity), " ",
          el("span", { class: "mono", text: lab.techniques.join(", ") || "no techniques" })),
        el("p", { text: lab.notes }),
        el("div", { class: "sub", text: "Key events: " + (lab.key.join(", ") || "none (network-only evidence)") })));
  }
  if (r) {
    parts.push(el("h3", { text: `Model answer (${fr.value})` }),
      el("div", { class: "answer" },
        el("div", {}, r.valid ? pill(r.verdict) : pill("invalid", "invalid answer"), " ",
          r.severity ? pill(r.severity) : "", " ", el("span", { class: "mono", text: (r.techniques || []).join(", ") })),
        el("p", { text: r.summary || "" }),
        el("div", { class: "sub", text: `Cited: ${(r.evidence || []).join(", ") || "nothing"} · ${r.latency_s ?? "?"} s` }),
        r.errors?.length ? el("div", { class: "bad", text: "Verifier: " + r.errors.join("; ") }) : null,
        lab && r.valid ? el("div", { class: r.verdict === lab.verdict ? "ok" : "bad",
          text: r.verdict === lab.verdict ? "✓ Agrees with the label" : "✗ Disagrees with the label" }) : null));
  }
  parts.push(el("h3", { text: "Sigma alerts" }));
  parts.push(el("table", {}, el("tbody", {}, ...inc.rules.slice(0, 20).map(([lvl, t, n]) =>
    el("tr", {}, el("td", {}, pill(lvl)), el("td", { text: t }), el("td", { class: "num", text: "×" + n }))))));
  if (inc.rules.length > 20) parts.push(el("div", { class: "sub", text: `… ${inc.rules.length - 20} more rules` }));
  parts.push(el("h3", { text: "Evidence shown to the model" }),
    el("div", { class: "legend" }, el("span", { class: "lk", text: "key event in the label" }),
      el("span", { class: "lc", text: "cited by the model" })));
  for (const e of inc.events) {
    const { id, time, type, ...fields } = e;
    parts.push(el("div", { class: "ev" + (key.has(id) ? " key" : "") + (cited.has(id) ? " cited" : "") },
      el("div", { class: "head" }, el("span", { class: "eid", text: id }), el("span", { class: "tag", text: type }),
        el("span", { text: time }),
        key.has(id) ? el("span", { class: "tag", text: "key" }) : null,
        cited.has(id) ? el("span", { class: "tag", text: "cited" }) : null),
      el("dl", {}, ...Object.entries(fields).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { class: "mono", text: v })]))));
  }
  if (inc.hidden) parts.push(el("div", { class: "sub", text: `${inc.hidden} more alerted events were not shown to the model.` }));
  if (inc.network.length) {
    parts.push(el("h3", { text: "Network (Zeek)" }), el("table", {}, el("tbody", {}, ...inc.network.map(([d, p, lt, det, s]) =>
      el("tr", {}, el("td", { text: d }), el("td", { text: p || "?" }), el("td", { text: lt }),
        el("td", { class: "mono", text: det || "" }), el("td", { class: "num", text: "×" + s }))))));
  }
  box.replaceChildren(...parts);
}

["q", "fv", "fr", "fa"].forEach((id) => $(id).addEventListener("input", () => {
  renderList(); const inc = D.incidents.find((i) => i.id === selected); if (inc) renderDetail(inc);
}));
renderList();
const first = D.incidents.find((i) => i.id.startsWith("SDWIN-201018195009")) || D.incidents[0];
if (first) { selected = first.id; renderList(); renderDetail(first); }
$("foot").textContent = `Generated ${D.generated} by tg ui · data: OTRF Security-Datasets, SigmaHQ rules · all processing local.`;
</script>
</body>
</html>
"""
