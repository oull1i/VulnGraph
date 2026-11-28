import pytest
from vulngraph.vex_review import review
from vulngraph.engine import build_report
from vulngraph.models import Component, Inventory, Analysis, Advisory, Context

def setup():
    purl="pkg:pypi/example@1.0"
    c=Component("a","example","1.0",purl,"PyPI")
    a=Advisory("TEST-1","Synthetic",("a",),cvss=9.0,epss=.8)
    r=build_report(Analysis(Inventory("sample",(c,),()),(a,),Context()))
    s={"vulnerability":{"name":"TEST-1"},"products":[{"@id":purl}],"status":"not_affected","justification":"component_not_present"}
    d={"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","author":"Synthetic test","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[s]}
    return r,d,s

def test_exact_review_never_changes_report():
    r,d,s=setup()
    original=r["findings"][0]["score"]
    result=review(r,d)
    assert result["summary"]["matched_findings"]==1
    assert result["matched"][0]["score_unchanged"]==original
    assert r["findings"][0]["score"]==original
    assert result["matched"][0]["disposition"]=="manual_review_required"

def test_conflicts_and_exact_scope():
    r,d,s=setup()
    d["statements"].append({**s,"status":"fixed"})
    assert review(r,d)["summary"]["conflicts"]==1
    s["products"][0]["@id"]="pkg:pypi/example@2.0"
    assert review(r,d)["summary"]["matched_findings"]==0

def test_missing_justification():
    r,d,s=setup()
    del s["justification"]
    with pytest.raises(ValueError):
        review(r,d)
