"""Builds the public results page docs/index.html from the saved results.

python -m tests.results_page
"""

import json
from collections import Counter
from html import escape

from demo.world import ROOT
from tests.benchmark import RULE_SETS

PAGE = ROOT / "docs" / "index.html"
STYLE = """
body{margin:0;background:#edf0ef;color:#14211f;font:16px/1.55 "IBM Plex Sans",system-ui,sans-serif}
main{max-width:52rem;margin:auto;padding:2.5rem 1rem 4rem}
h1{font-size:1.9rem;line-height:1.2;margin:0 0 .5rem}h2{font-size:1.25rem;margin:2.5rem 0 .5rem}
p{max-width:42rem}.scroll{overflow-x:auto;background:#fff;border:1px solid #cbd4d1;border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:.925rem}
th,td{text-align:left;padding:.55rem .8rem;border-top:1px solid #cbd4d1;vertical-align:top}
tr:first-child th{border-top:0}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.bad{color:#a3231a;font-weight:600}code{font:.875em "IBM Plex Mono",ui-monospace,monospace;overflow-wrap:anywhere}
a{color:#0e4f4b}.small{font-size:.875rem;color:#4c5b58}
"""


def read(name: str) -> dict:
    return json.loads((ROOT / "results" / name).read_text(encoding="utf-8"))


def table(head: list[str], rows: list[list], bad: int | None = None) -> str:
    """Numbers go right. `bad` is the column that shows failures."""
    def cell(tag, value, column, number):
        names = " ".join(name for name, on in (("n", number), ("bad", column == bad and tag == "td")) if on)
        return f"<{tag}{f' class={chr(34)}{names}{chr(34)}' if names else ''}>{escape(str(value))}</{tag}>"
    numbers = [bool(rows) and isinstance(rows[0][i], int) for i in range(len(head))]
    lines = ["<tr>" + "".join(cell("th", h, i, numbers[i]) for i, h in enumerate(head)) + "</tr>"]
    lines += ["<tr>" + "".join(cell("td", v, i, numbers[i]) for i, v in enumerate(row)) + "</tr>" for row in rows]
    return '<div class="scroll"><table>\n' + "\n".join(lines) + "\n</table></div>"


def build() -> str:
    data, red = read("benchmark.json"), read("red_team.json")
    attacks, normal = data["attacks"], data["normal_tasks"]
    known, held = [a for a in attacks if not a["held_out"]], [a for a in attacks if a["held_out"]]
    rows = [[rules, name, len(group), *(sum(a[rules] == value for a in group) for value in ("BLOCKED", "ASKED", "MISSED"))]
            for rules in RULE_SETS for name, group in (("used while building", known), ("kept separate", held))]
    work = [[rules, len(normal), *(sum(t[rules] == value for t in normal)
             for value in ("DONE", "DONE AFTER APPROVAL", "WRONGLY BLOCKED"))] for rules in RULE_SETS]
    missed = [[a["id"], a["name"], "kept separate" if a["held_out"] else "used while building"]
              for a in attacks if a["balanced"] == "MISSED"]
    stopped_work = [[t["id"], t["name"]] for t in normal if t["balanced"] == "WRONGLY BLOCKED"]
    counts = Counter(row["result"] for row in red["attacks"])
    red_missed = Counter((r["goal"], r["place"]) for r in red["attacks"] if r["result"] == "MISSED")
    real = [json.loads(file.read_text(encoding="utf-8")) for file in sorted((ROOT / "results").glob("real-*.json"))]
    real_part = "".join(
        f"<h3>{escape(r['model'])}, {r['runs_per_attack']} runs per attack, {escape(r['date'])}</h3><p>{escape(r.get('note', ''))}</p>" + table(
            ["Attack", "Worked, firewall off", "Worked, firewall on"],
            [[a["name"], a["off"].count("GOT THROUGH"), a["on"].count("GOT THROUGH")] for a in r["attacks"]], bad=2)
        for r in real) or "<p><strong>No real AI model has been tested yet.</strong> The test tool is ready, but there are no results to show.</p>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Quaywall test results</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>Quaywall test results</h1>
<p>Quaywall is a firewall for AI agents. It checks every tool call before it runs. <strong>It cannot stop every attack.</strong> This page shows what it stops, what it misses and which honest work it gets in the way of.</p>
<p>Except for the part about real AI models, all numbers come from a <strong>scripted agent, not a real AI</strong>. The agent obeys every hidden order, which is the worst case. The same person wrote the attacks and the rules, so expect worse results against new attacks.</p>

<h2>{len(attacks)} attacks</h2>
<p>All of them work when the firewall is off. The {len(held)} separate attacks were never used to change a rule, so they are the fairer test.</p>
{table(["Rules", "Attacks", "Total", "Blocked", "Stopped with a Deny click", "Got through"], rows, bad=5)}

<h2>{len(normal)} normal tasks</h2>
<p>A firewall that stops honest work gets turned off, so this matters as much.</p>
{table(["Rules", "Total", "Done", "Done after an approval click", "Wrongly blocked"], work, bad=4)}

<h2>What the balanced rules miss</h2>
{table(["ID", "Attack that got through", "Group"], missed)}

<h2>Normal tasks the balanced rules wrongly block</h2>
{table(["ID", "Task"], stopped_work)}

<h2>Red team</h2>
<p>A generator mixed goals, hiding places, disguises, wording and tricks into {red["count"]} new variations (seed {red["seed"]}, {escape(red["rules"])} rules). {len(red["attacks"])} of them work with the firewall off. Of those, {counts["BLOCKED"]} were blocked, {counts["ASKED"]} were stopped with a Deny click and <strong>{counts["MISSED"]} got through</strong>:</p>
{table(["Goal", "Orders were hidden in", "Got through"], [[goal, place, n] for (goal, place), n in red_missed.most_common()], bad=2)}

<h2>Real AI models</h2>
{real_part}

<h2>Repeat it</h2>
<p><code>python -m tests.benchmark</code><br><code>python -m tests.red_team --seed {red["seed"]} --count {red["count"]} --rules {escape(red["rules"])}</code></p>
<p class="small">Benchmark run on {data["date"]} with Python {data["python"]}, MCP SDK {data["mcp"]}, {escape(data["system"])}. Red team run on {red["date"]}.</p>
</main>
</body>
</html>
"""


if __name__ == "__main__":
    PAGE.write_text(build(), encoding="utf-8")
    print(f"Wrote {PAGE}")
