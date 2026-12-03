from pathlib import Path

import yaml

from detlint.lint import coverage, lint_rule, load_rules, main

RULES = Path(__file__).resolve().parents[1] / "rules"


def good():
    return yaml.safe_load((RULES / "encoded-powershell.yaml").read_text())


def test_repository_rules_are_valid():
    rules, errors = load_rules(RULES)
    assert errors == [] and len(rules) == 3


def test_missing_field():
    r = good()
    del r["response"]
    assert any("response" in e for e in lint_rule(r, "x"))


def test_bad_technique_and_tactic():
    r = good()
    r["mitre"] = [{"tactic": "hacking", "technique": "T59"}]
    errs = lint_rule(r, "x")
    assert any("tactic" in e for e in errs) and any("technique" in e for e in errs)


def test_requires_a_query():
    r = good()
    r["queries"] = {}
    assert any("query" in e for e in lint_rule(r, "x"))


def test_duplicate_ids(tmp_path):
    for n in ("a", "b"):
        (tmp_path / f"{n}.yaml").write_text((RULES / "encoded-powershell.yaml").read_text())
    _, errors = load_rules(tmp_path)
    assert any("duplicate" in e for e in errors)


def test_coverage_report_lists_techniques():
    rules, _ = load_rules(RULES)
    md = coverage(rules)
    assert "T1110.003 (DET-0001)" in md and "| exfiltration | - |" in md


def test_cli(tmp_path):
    assert main([str(RULES), "--coverage", str(tmp_path / "c.md")]) == 0
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "x.yaml").write_text("id: nope\n")
    assert main([str(tmp_path / "bad")]) == 1
