"""Compare observed VulnGraph findings and enforce an explicit release policy."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

MAX_BYTES = 20_000_000
MAX_FINDINGS = 50_000


def load(path: Path) -> dict:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Report exceeds 20 MB.")
    return json.loads(path.read_text(encoding="utf-8"))


def index(report: dict, *, allow_demo: bool = False) -> dict:
    if not isinstance(report, dict) or report.get("schema") != "vulngraph.report.v1":
        raise ValueError("Expected vulngraph.report.v1.")
    if type(report.get("demo")) is not bool or (report["demo"] and not allow_demo):
        raise ValueError("Missing demo provenance or disallowed demo report.")
    if not isinstance(report.get("project"), str) or not report["project"].strip():
        raise ValueError("Missing project identifier.")
    if not isinstance(report.get("context"), dict) or not isinstance(report.get("sources"), list) or not all(isinstance(s, str) for s in report["sources"]):
        raise ValueError("Missing context or source provenance.")
    if not isinstance(report.get("warnings"), list) or not all(isinstance(w, str) for w in report["warnings"]):
        raise ValueError("Missing report warnings.")
    findings = report.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("Invalid finding count or structure.")
    output = {}
    for f in findings:
        if not isinstance(f, dict):
            raise ValueError("Malformed finding.")
        key = (f.get("id"), f.get("component_ref"))
        if not all(isinstance(k, str) and k for k in key) or key in output:
            raise ValueError("Missing or duplicate finding identity.")
        score = f.get("score")
        if type(score) not in (int, float) or not 0 <= score <= 100:
            raise ValueError("Invalid score.")
        if type(f.get("kev")) is not bool or not isinstance(f.get("missing"), list):
            raise ValueError("Missing evidence flags.")
        output[key] = f
    return output


def snapshot(f: dict) -> dict:
    return {k: f.get(k) for k in ("id", "component_ref", "component", "version", "ecosystem",
                                  "score", "level", "kev", "cvss", "epss", "missing", "fixed_version", "source")}


def compare(before: dict, after: dict, *, allow_demo: bool = False) -> dict:
    old, new = index(before, allow_demo=allow_demo), index(after, allow_demo=allow_demo)
    if before["project"] != after["project"] or before["demo"] != after["demo"]:
        raise ValueError("Reports must refer to the same project and demo status.")
    if before["context"] != after["context"] or sorted(before["sources"]) != sorted(after["sources"]):
        raise ValueError("Reports use different scoring contexts or sources.")
    added = [snapshot(new[k]) for k in sorted(new.keys()-old.keys())]
    absent = [snapshot(old[k]) for k in sorted(old.keys()-new.keys())]
    changed, unchanged = [], 0
    for k in sorted(old.keys() & new.keys()):
        a, b = snapshot(old[k]), snapshot(new[k])
        if a != b:
            changed.append({"before": a, "after": b, "score_delta": round(b["score"]-a["score"], 6)})
        else:
            unchanged += 1
    return {"schema": "vulngraph.release-diff.v1", "project": after["project"], "demo": after["demo"],
            "newly_observed": added, "no_longer_observed": absent, "changed": changed, "unchanged": unchanged,
            "summary": {"before": len(old), "after": len(new), "newly_observed": len(added),
                        "no_longer_observed": len(absent), "changed": len(changed), "unchanged": unchanged},
            "warnings": {"before": before["warnings"], "after": after["warnings"]},
            "limitations": ["Identity uses exact advisory ID and component ref; ref or alias changes affect matching.",
                            "Disappearing findings do not prove remediation.",
                            "Same source labels do not guarantee equal coverage or freshness."]}


def gate(report: dict, *, min_score: int = 80, block_kev: bool = True, require_complete: bool = True,
         baseline: dict | None = None, allow_demo: bool = False, coverage_confirmed: bool = False) -> dict:
    if type(min_score) is not int or not 0 <= min_score <= 100:
        raise ValueError("Threshold must be an integer from 0 to 100.")
    current = index(report, allow_demo=allow_demo)
    if baseline is not None:
        delta = compare(baseline, report, allow_demo=allow_demo)
        candidates = delta["newly_observed"] + [c["after"] for c in delta["changed"]]
    else:
        candidates = list(current.values())
    failures = []
    for f in candidates:
        reasons = []
        if f["score"] >= min_score: reasons.append("score_threshold")
        if block_kev and f["kev"]: reasons.append("known_exploited_catalog")
        if require_complete and f["missing"]: reasons.append("missing_evidence")
        if reasons: failures.append({"finding": snapshot(f), "reasons": reasons})
    warnings = list(report["warnings"])
    if baseline is not None and baseline["warnings"]:
        warnings.extend("Baseline: "+w for w in baseline["warnings"])
    if not coverage_confirmed:
        warnings.append("Assessment coverage not confirmed by operator; observed findings may be incomplete.")
    uncertain = not coverage_confirmed or (require_complete and bool(warnings))
    status = "blocked" if failures else ("inconclusive" if uncertain else "policy_pass")
    return {"schema": "vulngraph.release-gate.v1", "project": report["project"], "demo": report["demo"],
            "status": status, "scope": "new_and_changed" if baseline is not None else "all_observed",
            "policy": {"min_score": min_score, "block_kev": block_kev, "require_complete": require_complete,
                       "coverage_confirmed_by_operator": coverage_confirmed},
            "evaluated_findings": len(candidates), "failures": failures, "warnings": warnings,
            "limitations": ["Policy pass is not proof of safety or complete coverage.",
                            "Offline imports only report embedded assertions.",
                            "Coverage confirmation is an operator declaration, not independent verification.",
                            "This gate does not assess runtime exploitability."]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    diff = sub.add_parser("diff")
    diff.add_argument("before", type=Path); diff.add_argument("after", type=Path)
    policy = sub.add_parser("gate")
    policy.add_argument("report", type=Path); policy.add_argument("--baseline", type=Path)
    policy.add_argument("--min-score", type=int, default=80)
    policy.add_argument("--allow-kev", action="store_true")
    policy.add_argument("--allow-incomplete", action="store_true")
    policy.add_argument("--confirm-coverage", action="store_true", help="Declare that source coverage was independently reviewed")
    for command in (diff, policy):
        command.add_argument("--allow-demo", action="store_true")
        command.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    try:
        inputs = [args.before, args.after] if args.command == "diff" else [args.report, args.baseline]
        if args.output and any(p and p.resolve() == args.output.resolve() for p in inputs):
            raise ValueError("Output must not overwrite input.")
        if args.command == "diff":
            result = compare(load(args.before), load(args.after), allow_demo=args.allow_demo)
        else:
            result = gate(load(args.report), min_score=args.min_score, block_kev=not args.allow_kev,
                          require_complete=not args.allow_incomplete, baseline=load(args.baseline) if args.baseline else None,
                          allow_demo=args.allow_demo, coverage_confirmed=args.confirm_coverage)
        content = json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False)+"\n"
        if args.output: args.output.write_text(content, encoding="utf-8")
        else: print(content, end="")
        return 1 if args.command == "gate" and result["status"] != "policy_pass" else 0
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Input/output error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
