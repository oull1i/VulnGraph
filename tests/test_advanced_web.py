from fastapi.testclient import TestClient
from vulngraph.server import app

def test_sarif_api_and_demo_gate():
    c=TestClient(app)
    report=c.get("/api/demo").json()
    assert c.post("/api/evidence",json={"mode":"sarif","report":report}).status_code==422
    r=c.post("/api/evidence",json={"mode":"sarif","report":report,"allow_demo":True})
    assert r.status_code==200
    assert r.json()["version"]=="2.1.0"
    assert r.json()["runs"][0]["properties"]["demo"] is True
    assert c.get("/static/advanced.js").status_code==200

def test_vex_api_rejects_bad_document_and_accepts_empty_review():
    c=TestClient(app)
    report=c.get("/api/demo").json()
    data={"mode":"vex","report":report,"allow_demo":True,"vex":{}}
    assert c.post("/api/evidence",json=data).status_code==422
    data["vex"]={"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","author":"Test","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[]}
    r=c.post("/api/evidence",json=data)
    assert r.status_code==200
    assert r.json()["summary"]["matched_findings"]==0
