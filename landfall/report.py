"""Render a ScanResult as JSON, Markdown, SARIF 2.1.0 or a single-file HTML report."""
from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__
from .rules import ADVISORIES, API_GROUPS, REF

GROUP_ADVICE = {g["id"]: g["advice"] for g in API_GROUPS + ADVISORIES}
from .scanner import ScanResult

def to_json(res: ScanResult, catalog_meta: dict) -> str:
    return json.dumps({
        "tool": {"name": "landfall", "version": __version__},
        "catalog": {"generated": catalog_meta.get("generated"), "source": catalog_meta.get("source"),
                    "apis": catalog_meta.get("count")},
        "root": res.root,
        "summary": summary(res),
        "build_systems": res.build_systems,
        "link_plan": res.link_plan,
        "dependencies": res.dependencies,
        "project_defined_shims": res.project_defined,
        "findings": [f.to_dict() for f in res.findings],
    }, indent=2)


def summary(res: ScanResult) -> dict:
    c = res.counts()
    return {"files": res.files_scanned, "lines": res.lines_scanned, "blockers": c["blocker"],
            "warnings": c["warning"], "info": c["info"], "guarded": res.guarded_count(),
            "qnx_api_calls": res.qnx_apis_used, "has_qnx_branch": res.has_qnx_branch}


def to_markdown(res: ScanResult, catalog_meta: dict) -> str:
    s = summary(res)
    out = [f"# landfall report: `{res.root}`", "",
           f"Checked against the QNX SDP 8.0 C Library Reference ({catalog_meta.get('count')} APIs, "
           f"catalog built {catalog_meta.get('generated')}).", "",
           f"| files | lines | blockers | warnings | info | already guarded |",
           f"|---|---|---|---|---|---|",
           f"| {s['files']} | {s['lines']} | {s['blockers']} | {s['warnings']} | {s['info']} | {s['guarded']} |", ""]
    if res.link_plan:
        out += ["## Link plan for qcc", ""]
        for flag, apis in sorted(res.link_plan.items()):
            out.append(f"- `{flag}`: {', '.join(sorted(apis)[:12])}{' …' if len(apis) > 12 else ''}")
        out.append("")
    if res.dependencies:
        out += ["## Dependencies", "", "| dependency | QNX port in qnx-ports/build-files |", "|---|---|"]
        for d in res.dependencies:
            out.append(f"| {d['name']} | {d.get('qnx_port') or '-'} |")
        out.append("")
    out += ["## Findings", ""]
    for f in res.findings:
        g = f" _(guarded by `{f.guard}`)_" if f.guard else ""
        out.append(f"- **{f.severity}** `{f.rule}` {f.file}:{f.line} `{f.symbol}`{g}: {f.message}")
    return "\n".join(out) + "\n"


def to_sarif(res: ScanResult, catalog_meta: dict) -> str:
    rules = {}
    for f in res.findings:
        rules.setdefault(f.rule, {"id": f.rule, "name": f.rule, "shortDescription": {"text": f.title},
                                  "helpUri": f.refs[0] if f.refs else REF["libref"]})
    level = {"blocker": "error", "warning": "warning", "info": "note"}
    results = []
    for f in res.findings:
        r = {"ruleId": f.rule, "level": level[f.severity] if not f.guard else "note",
             "message": {"text": f"{f.symbol}: {f.message}" + (f" (guarded by {f.guard})" if f.guard else "")},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                 "region": {"startLine": f.line}}}]}
        results.append(r)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "landfall", "version": __version__,
                                      "informationUri": REF["deep"], "rules": list(rules.values())}},
                  "results": results}],
    }, indent=2)


def to_html(res: ScanResult, catalog_meta: dict, title: str | None = None) -> str:
    s = summary(res)
    e = html.escape
    project = title or res.root.replace("\\", "/").rstrip("/").split("/")[-1]
    by_rule: dict[str, list] = defaultdict(list)
    for f in res.findings:
        by_rule[f.rule].append(f)
    sev_of = {r: min(fs, key=lambda f: ("blocker", "warning", "info").index(f.severity)).severity for r, fs in by_rule.items()}
    rule_order = sorted(by_rule, key=lambda r: (("blocker", "warning", "info").index(sev_of[r]),
                                                 all(f.guard for f in by_rule[r]), -len(by_rule[r])))
    files = Counter(f.file for f in res.findings if not f.guard and f.severity != "info")
    verdict = ("Ready to try qcc" if s["blockers"] == 0 and s["warnings"] == 0 else
               "Needs QNX branches" if s["blockers"] else "Builds likely; review warnings")

    groups_html = []
    for r in rule_order:
        fs = by_rule[r]
        open_n = sum(1 for f in fs if not f.guard)
        rows = []
        for f in fs[:200]:
            refs = " ".join(f'<a href="{e(u)}" target="_blank" rel="noopener">doc</a>' for u in f.refs[:2])
            guard = f'<span class="guard">guarded: {e(f.guard)}</span>' if f.guard else ""
            rows.append(f'<tr class="{"g" if f.guard else ""}"><td class="loc">{e(f.file)}:{f.line}</td>'
                        f'<td><code>{e(f.symbol)}</code> {guard}</td><td class="refs">{refs}</td></tr>')
        more = f'<p class="more">+ {len(fs) - 200} more in the JSON report</p>' if len(fs) > 200 else ""
        groups_html.append(f'''
<details class="rule sev-{sev_of[r] if open_n else "guarded"}" {"open" if open_n and sev_of[r] != "info" else ""}>
  <summary><span class="pill {sev_of[r] if open_n else "guarded"}">{sev_of[r] if open_n else "guarded"}</span><span class="rid">{e(r)}</span>
  <span class="rtitle">{e(fs[0].title)}</span><span class="cnt">{open_n} open · {len(fs) - open_n} guarded</span></summary>
  <p class="advice">{e(GROUP_ADVICE.get(r, fs[0].message))}</p>
  <table>{"".join(rows)}</table>{more}
</details>''')

    link_rows = "".join(f"<li><code>{e(flag)}</code> <span>{e(', '.join(sorted(a)[:10]))}"
                        f"{' …' if len(a) > 10 else ''}</span></li>" for flag, a in sorted(res.link_plan.items()))
    dep_rows = "".join(
        f"<li><code>{e(d['name'])}</code> " +
        (f'<span class="ok">port exists: <a href="https://github.com/qnx-ports/build-files/tree/main/ports/'
         f'{e(d["qnx_port"])}" target="_blank" rel="noopener">{e(d["qnx_port"])}</a></span>' if d.get("qnx_port")
         else '<span class="muted">no port in qnx-ports/build-files</span>') + "</li>"
        for d in res.dependencies[:40])
    hot = "".join(f"<li><code>{e(fn)}</code><b>{n}</b></li>" for fn, n in files.most_common(8))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>landfall · {e(project)}</title>
<style>
:root{{color-scheme:light;--bg:#F4F4F0;--ink:#111111;--mute:#5d5d58;--line:#111111;--hair:#cfcdc6;--card:#F4F4F0;--blk:#E61919;--wrn:#111111;--inf:#8a8a84;--ok:#5d5d58;--acc:#111111}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Inter","Segoe UI",system-ui,sans-serif}}
.wrap{{max-width:1120px;margin:0 auto;padding:32px 20px 64px}}
header{{display:flex;justify-content:space-between;align-items:flex-end;gap:24px;border-bottom:6px solid var(--ink);padding-bottom:18px}}
h1{{font:900 clamp(2.4rem,6vw,4.6rem)/.9 "Inter","Archivo Black","Segoe UI",system-ui,sans-serif;margin:0;letter-spacing:-.045em;text-transform:uppercase}}.kicker{{font:500 11px/1.3 "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.1em;text-transform:uppercase;color:var(--mute);margin-bottom:10px}}
.sub{{color:var(--mute);margin-top:10px;font:500 12px/1.4 "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.06em;text-transform:uppercase}}.verdict{{font:700 13px "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;text-align:right;border:2px solid var(--ink);padding:8px 10px}}.verdict.red{{border-color:var(--blk);color:var(--blk)}}
.stats{{display:grid;grid-template-columns:repeat(6,1fr);gap:0;border-bottom:1px solid var(--line);margin-bottom:28px}}
.stat{{padding:16px 12px;border-right:1px solid var(--line)}}.stat:last-child{{border-right:0}}
.stat b{{display:block;font:900 clamp(1.8rem,3.4vw,2.8rem)/1 "Inter","Segoe UI",system-ui,sans-serif;letter-spacing:-.04em}}.stat span{{display:block;margin-top:8px;color:var(--mute);font:500 10.5px/1.35 "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase}}
.stat.blk b{{color:var(--blk)}}.stat.wrn b{{color:var(--wrn)}}
.grid{{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:28px}}.grid>*{{min-width:0}}
h2{{font:700 11px "IBM Plex Mono",ui-monospace,monospace;text-transform:uppercase;letter-spacing:.12em;color:var(--ink);margin:0 0 10px}}
details.rule{{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--inf);margin-bottom:12px}}
details.sev-blocker{{border-left-color:var(--blk)}}details.sev-warning{{border-left-color:var(--wrn)}}
summary{{cursor:pointer;padding:12px 14px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}}
.pill{{font:700 10.5px "IBM Plex Mono",ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;padding:2px 6px;border:1px solid currentColor}}.pill.blocker{{background:var(--blk);color:#F4F4F0!important;border-color:var(--blk)}}
.pill.warning{{color:var(--wrn)}}.pill.guarded{{color:var(--inf)}}details.sev-guarded{{border-left-color:var(--hair)}}.pill.info{{color:var(--inf)}}
.rid{{font:12px ui-monospace,monospace;color:var(--mute)}}.rtitle{{font-weight:600}}.cnt{{margin-left:auto;color:var(--mute);font-size:13px}}
.advice{{margin:0 14px 10px;color:var(--mute);font-size:14px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}td{{padding:7px 14px;border-top:1px solid var(--hair);vertical-align:top}}
td.loc{{font-family:ui-monospace,monospace;overflow-wrap:anywhere;width:45%}}td.refs{{text-align:right;width:1%}}
tr.g{{opacity:.55}}.guard{{font-size:12px;color:var(--ok);margin-left:6px}}
code{{font-family:"IBM Plex Mono",ui-monospace,monospace;font-size:.92em}}a{{color:var(--ink);text-underline-offset:3px}}a:hover{{color:var(--blk)}}
aside section{{background:var(--card);border:1px solid var(--line);padding:14px;margin-bottom:16px}}
aside ul{{list-style:none;margin:0;padding:0}}aside li{{padding:6px 0;border-top:1px solid var(--hair);font-size:13px;display:flex;gap:8px;flex-wrap:wrap}}
aside li:first-child{{border-top:0}}aside code,aside span{{overflow-wrap:anywhere;min-width:0}}aside li code{{flex:1 1 auto}}aside li b{{margin-left:auto;font-family:ui-monospace,monospace}}
.ok{{color:var(--ok)}}.muted{{color:var(--mute)}}.more{{padding:6px 14px;color:var(--mute)}}
footer{{margin-top:36px;color:var(--mute);font-size:12px;border-top:1px solid var(--line);padding-top:12px}}
@media (max-width:820px){{.grid{{grid-template-columns:1fr}}.stats{{grid-template-columns:repeat(3,1fr)}}header{{flex-direction:column;align-items:flex-start}}.verdict{{text-align:left}}}}
</style></head><body><div class="wrap">
<header><div><div class="kicker">[ landfall {__version__} ] /// Linux &rarr; QNX 8.0 porting audit</div><h1>{e(project)}</h1>
<div class="sub">{s["files"]} files · {s["lines"]:,} lines · {e(", ".join(res.build_systems) or "no build files found")}</div></div>
<div class="verdict{" red" if s["blockers"] else ""}">{e(verdict)}<br><span class="sub">{"has __QNX__ branches" if s["has_qnx_branch"] else "no __QNX__ branch yet"}</span></div></header>
<div class="stats">
<div class="stat blk"><b>{s["blockers"]}</b><span>blockers</span></div>
<div class="stat wrn"><b>{s["warnings"]}</b><span>warnings</span></div>
<div class="stat"><b>{s["info"]}</b><span>advisories</span></div>
<div class="stat"><b>{s["guarded"]}</b><span>already guarded</span></div>
<div class="stat"><b>{s["qnx_api_calls"]:,}</b><span>calls to documented QNX APIs</span></div>
<div class="stat"><b>{len(res.project_defined)}</b><span>Linux APIs the project shims itself</span></div>
</div>
<div class="grid"><main><h2>Findings by rule</h2>{"".join(groups_html) or "<p>No findings.</p>"}</main>
<aside>
<section><h2>Link plan for qcc</h2><ul>{link_rows or "<li class='muted'>libc only</li>"}</ul></section>
<section><h2>Files to touch first</h2><ul>{hot or "<li class='muted'>none</li>"}</ul></section>
<section><h2>Dependencies vs qnx-ports</h2><ul>{dep_rows or "<li class='muted'>none detected</li>"}</ul></section>
</aside></div>
<footer>landfall {__version__} · catalog from the QNX SDP 8.0 C Library Reference ({catalog_meta.get("count")} APIs, built {e(str(catalog_meta.get("generated")))}).
"Not documented" means the API has no page in that reference; confirm with <code>landfall verify</code> and qcc. Generated {now}.</footer>
</div></body></html>'''
