"""Export observed dependency findings to SARIF 2.1.0 without invented code locations."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
from .release_guard import index, load


def to_sarif(report: dict, *, allow_demo: bool = False) -> dict:
    findings = index(report, allow_demo=allow_demo)
    rules, results = {}, []
    for (identifier, component_ref), finding in sorted(findings.items()):
        demo = report["demo"]
        rule_id = ("DEMO:" if demo else "") + identifier
        rules.setdefault(rule_id, {"id": rule_id, "name": identifier,
                                   "shortDescription": {"text": ("Fictional demo advisory " if demo else "Observed dependency advisory ") + identifier}})
        name = finding.get("component")
        version = finding.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise ValueError("Invalid component identity.")
        score = finding["score"]
        fingerprint = hashlib.sha256(json.dumps([report["project"], identifier, component_ref], ensure_ascii=False).encode()).hexdigest()
        results.append({"ruleId": rule_id,
                        "level": "error" if score >= 80 or finding["kev"] else "warning" if score >= 35 else "note",
                        "message": {"text": ("FICTIONAL DEMO: " if demo else "") + f"{identifier} observed for {name} {version}. Heuristic priority {score}/100; verify advisory and coverage."},
                        "partialFingerprints": {"vulngraphFinding/v1": fingerprint},
                        "properties": {"componentRef": component_ref, "component": name, "version": version,
                                       "heuristicScore": score, "kevListed": finding["kev"],
                                       "missingEvidence": finding["missing"]}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "VulnGraph", "informationUri": "https://github.com/oull1i/VulnGraph",
                                          "rules": list(rules.values())}},
                      "results": results,
                      "properties": {"demo": report["demo"], "project": report["project"],
                                     "sources": report["sources"], "warnings": report["warnings"],
                                     "note": "Dependency findings only; no source-code locations or runtime exploitability asserted. SARIF consumers requiring locations may not display these results."}}]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--allow-demo", action="store_true")
    args = parser.parse_args()
    try:
        if args.report.resolve() == args.output.resolve():
            raise ValueError("Output must not overwrite input.")
        args.output.write_text(json.dumps(to_sarif(load(args.report), allow_demo=args.allow_demo), ensure_ascii=False, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
