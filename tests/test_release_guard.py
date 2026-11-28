"""Exercise release policy with actual build_report output; no network."""
import pytest
from vulngraph.engine import build_report
from vulngraph.models import Analysis, Inventory, Component, Advisory, Context
from vulngraph.release_guard import compare, gate

def report(advisories=(), warnings=(), demo=False):
    package = Component(ref="pkg-a",name="example",version="1.0",purl=None,ecosystem=None)
    return build_report(Analysis(Inventory("sample", (package,), ()), tuple(advisories),
        Context(), is_demo=demo, data_sources=("User-provided CycloneDX",), warnings=warnings))

def finding(kev=False, cvss=9.8, epss=.9):
    return Advisory("TEST-001","Synthetic test advisory",("pkg-a",),cvss=cvss,epss=epss,kev=kev)

def test_real_engine_report_delta_and_policy():
    old = report()
    new = report([finding(kev=True)])
    delta = compare(old,new)
    assert delta["summary"]["newly_observed"] == 1
    result = gate(new, baseline=old, coverage_confirmed=True)
    assert result["status"] == "blocked"
    assert "known_exploited_catalog" in result["failures"][0]["reasons"]
    assert compare(new,old)["summary"]["no_longer_observed"] == 1

def test_empty_report_not_automatic_pass():
    assert gate(report())["status"] == "inconclusive"
    assert gate(report(),coverage_confirmed=True)["status"] == "policy_pass"
    assert gate(report(warnings=("Coverage unavailable",)),coverage_confirmed=True)["status"] == "inconclusive"

def test_missing_and_baseline_warnings():
    assert gate(report([finding(cvss=None)]),coverage_confirmed=True)["status"] == "blocked"
    assert gate(report(), baseline=report(warnings=("Incomplete baseline",)), coverage_confirmed=True)["status"] == "inconclusive"

def test_demo_rejected():
    with pytest.raises(ValueError):
        gate(report(demo=True))
