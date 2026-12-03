from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

REQUIRED = ["id", "title", "status", "severity", "author", "description", "mitre", "data_sources", "queries",
            "false_positives", "response"]
SEVERITIES = {"low", "medium", "high", "critical"}
STATUSES = {"experimental", "testing", "production", "deprecated"}
TACTICS = {"reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact"}
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
RULE_ID = re.compile(r"^DET-\d{4}$")


def lint_rule(rule: dict, name: str) -> list[str]:
    errs = [f"{name}: missing field '{f}'" for f in REQUIRED if f not in rule]
    if errs:
        return errs
    if not RULE_ID.match(str(rule["id"])):
        errs.append(f"{name}: id must look like DET-0001")
    if rule["severity"] not in SEVERITIES:
        errs.append(f"{name}: severity must be one of {sorted(SEVERITIES)}")
    if rule["status"] not in STATUSES:
        errs.append(f"{name}: status must be one of {sorted(STATUSES)}")
    for m in rule["mitre"] or []:
        if m.get("tactic") not in TACTICS:
            errs.append(f"{name}: unknown ATT&CK tactic {m.get('tactic')!r}")
        if not TECHNIQUE.match(str(m.get("technique", ""))):
            errs.append(f"{name}: bad ATT&CK technique id {m.get('technique')!r}")
    if not rule["mitre"]:
        errs.append(f"{name}: at least one ATT&CK mapping is required")
    queries = rule["queries"] or {}
    if not ({"kql", "spl"} & set(queries)):
        errs.append(f"{name}: provide a kql and/or spl query")
    for lang, q in queries.items():
        if not str(q).strip():
            errs.append(f"{name}: empty {lang} query")
    return errs


def load_rules(folder: Path) -> tuple[list[dict], list[str]]:
    rules, errors, seen = [], [], set()
    for path in sorted(folder.glob("*.yaml")):
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: invalid YAML: {exc}")
            continue
        errs = lint_rule(rule or {}, path.name)
        if rule and rule.get("id") in seen:
            errs.append(f"{path.name}: duplicate id {rule['id']}")
        seen.add((rule or {}).get("id"))
        errors.extend(errs)
        if not errs:
            rules.append(rule)
    return rules, errors


def coverage(rules: list[dict]) -> str:
    by_tactic: dict[str, set] = defaultdict(set)
    for r in rules:
        for m in r["mitre"]:
            by_tactic[m["tactic"]].add(f"{m['technique']} ({r['id']})")
    lines = ["# MITRE ATT&CK coverage", "", f"{len(rules)} rules", "", "| Tactic | Techniques (rule) |", "|---|---|"]
    for t in sorted(TACTICS):
        lines.append(f"| {t} | {', '.join(sorted(by_tactic[t])) or '-'} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Lint detection rules and write ATT&CK coverage.")
    p.add_argument("rules_dir", type=Path)
    p.add_argument("--coverage", type=Path, help="write coverage markdown here")
    args = p.parse_args(argv)
    rules, errors = load_rules(args.rules_dir)
    for e in errors:
        print(f"ERROR {e}", file=sys.stderr)
    if args.coverage:
        args.coverage.write_text(coverage(rules), encoding="utf-8")
    print(f"{len(rules)} valid rules, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
