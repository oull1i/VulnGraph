"""Conservative OpenVEX direct-product review. Never suppress findings or change scores."""
from __future__ import annotations
import argparse
from collections import defaultdict
import json
from pathlib import Path
from .release_guard import index, load

STATUSES = {"affected", "not_affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present",
                  "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
                  "inline_mitigations_already_exist"}


def _str(value):
    return isinstance(value, str) and bool(value.strip())


def _versioned_purl(value):
    return _str(value) and value.startswith("pkg:") and "@" in value.split("?",1)[0].split("#",1)[0].rsplit("/",1)[-1]


def review(report: dict, document: dict, *, allow_demo: bool = False) -> dict:
    findings = index(report, allow_demo=allow_demo)
    if not isinstance(document, dict) or not all(_str(document.get(k)) for k in ("@id", "author", "timestamp")):
        raise ValueError("Missing OpenVEX document metadata.")
    if type(document.get("version")) is not int or document["version"] < 1:
        raise ValueError("Invalid OpenVEX document version.")
    if document.get("@context") not in ("https://openvex.dev/ns/v0.2.0",):
        raise ValueError("Supported context: OpenVEX v0.2.0.")
    statements = document.get("statements")
    if not isinstance(statements, list) or len(statements)>10000:
        raise ValueError("Invalid statements or count.")
    matched, unmatched = [], []
    lookup = defaultdict(set)
    for key, f in findings.items():
        purl = f.get("purl")
        if not _versioned_purl(purl):
            continue
        aliases = f.get("aliases", [])
        if not isinstance(aliases, list):
            raise ValueError("Invalid finding aliases.")
        for name in [f["id"], *aliases]:
            if _str(name):
                lookup[(name,purl)].add(key)
    evidence = defaultdict(list)
    for i, s in enumerate(statements):
        if not isinstance(s,dict) or s.get("status") not in STATUSES:
            raise ValueError("Invalid statement status.")
        vuln = s.get("vulnerability")
        products = s.get("products")
        if not isinstance(vuln,dict) or not _str(vuln.get("name")) or not isinstance(products,list) or not products or len(products)>1000:
            raise ValueError("Statement requires vulnerability name and products.")
        status=s["status"]
        if status=="not_affected" and s.get("justification") not in JUSTIFICATIONS and not _str(s.get("impact_statement")):
            raise ValueError("not_affected requires recognized justification or impact statement.")
        if status=="affected" and not _str(s.get("action_statement")):
            raise ValueError("affected requires action statement.")
        for product in products:
            if not isinstance(product,dict) or not _str(product.get("@id")):
                raise ValueError("Product requires @id.")
            purl=product["@id"]
            if product.get("subcomponents") or not _versioned_purl(purl):
                unmatched.append({"statement":i+1,"reason":"unsupported_product_scope"})
                continue
            keys=lookup.get((vuln["name"],purl),())
            if not keys:
                unmatched.append({"statement":i+1,"reason":"no_exact_versioned_match"})
            for key in keys:
                evidence[key].append({"statement":i+1,"status":status,"justification":s.get("justification"),
                                      "impact_statement":s.get("impact_statement"),"action_statement":s.get("action_statement")})
    for key, claims in sorted(evidence.items()):
        f=findings[key]
        statuses=sorted({c["status"] for c in claims})
        matched.append({"id":f["id"],"component_ref":f["component_ref"],"purl":f["purl"],
                        "score_unchanged":f["score"],"statuses":statuses,"conflict":len(statuses)>1,
                        "claims":claims,"disposition":"manual_review_required"})
    return {"schema":"vulngraph.vex-review.v1","project":report["project"],"demo":report["demo"],
            "document":{"id":document["@id"],"author":document["author"],"timestamp":document["timestamp"],"version":document["version"]},
            "matched":matched,"unmatched":unmatched,
            "summary":{"observed_findings":len(findings),"matched_findings":len(matched),"conflicts":sum(m["conflict"] for m in matched)},
            "limitations":["Unsigned/unverified assertions: author, timestamp and applicability are not authenticated.",
                           "Limited OpenVEX v0.2.0 direct-product subset; not full schema validation.",
                           "Exact versioned purl and advisory name/alias only; no normalization or nested product matching.",
                           "All findings and scores remain unchanged. No release gate bypass."]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    parser.add_argument("vex",type=Path)
    parser.add_argument("-o","--output",type=Path,required=True)
    parser.add_argument("--allow-demo",action="store_true")
    args=parser.parse_args()
    try:
        if args.output.resolve() in {args.report.resolve(),args.vex.resolve()}:
            raise ValueError("Output must not overwrite input.")
        result=review(load(args.report),load(args.vex),allow_demo=args.allow_demo)
        args.output.write_text(json.dumps(result,indent=2,ensure_ascii=False,allow_nan=False)+"\n",encoding="utf-8")
    except (OSError,ValueError,TypeError) as exc:
        parser.exit(2,f"Error: {exc}\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
