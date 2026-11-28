import pytest
from vulngraph.demo import sample_report
from vulngraph.sarif import to_sarif

def test_sarif_demo_requires_explicit_opt_in():
    report=sample_report(True,4)
    with pytest.raises(ValueError):
        to_sarif(report)
    sarif=to_sarif(report,allow_demo=True)
    assert sarif["version"]=="2.1.0"
    run=sarif["runs"][0]
    assert run["properties"]["demo"] is True
    assert len(run["results"])==len(report["findings"])
    assert all(r["ruleId"].startswith("DEMO:") and "locations" not in r for r in run["results"])
    assert len({r["partialFingerprints"]["vulngraphFinding/v1"] for r in run["results"]})==len(run["results"])
