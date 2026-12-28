"""The public numbers must be the numbers from the saved test runs."""

import json

from demo.world import ROOT
from tests import benchmark, real_model, red_team, results_page


def saved(name):
    return json.loads((ROOT / "results" / name).read_text(encoding="utf-8"))


def text(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_reports_and_results_page_match_the_saved_runs():
    assert text("results/benchmark.md") == benchmark.report(saved("benchmark.json"))
    assert text("results/red_team.md") == red_team.report(saved("red_team.json"))
    for file in (ROOT / "results").glob("real-*.json"):
        assert text(f"results/{file.stem}.md") == real_model.report(saved(file.name))
    assert text("docs/index.html") == results_page.build()


def test_readme_has_the_same_tables():
    readme = text("README.md")
    for report in ("results/benchmark.md", "results/red_team.md"):
        tables = [part for part in text(report).split("\n\n") if part.startswith("| ")]
        for table in tables[:2] if "benchmark" in report else tables[:1]:
            assert table.strip() in readme, table


def test_every_missed_attack_is_named_in_the_readme():
    readme = text("README.md")
    missed = [a["id"] for a in saved("benchmark.json")["attacks"] if a["balanced"] == "MISSED"]
    assert missed and all(id in readme for id in missed)


def test_page_loads_nothing_from_other_sites():
    page = text("docs/index.html")
    assert not any(part in page for part in ("<script", "src=", "@import", "url("))
