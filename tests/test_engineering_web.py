from fastapi.testclient import TestClient
from vulngraph.server import app

def test_release_page_and_gate():
    c=TestClient(app)
    assert c.get("/release").status_code==200
    report=c.get("/api/demo").json()
    response=c.post("/api/release",json={"mode":"gate","current":report,"allow_demo":True})
    assert response.status_code==200
    assert response.json()["demo"] is True
    assert response.json()["status"] in ("blocked","inconclusive")
    assert c.post("/api/release",json={"mode":"gate","current":report}).status_code==422

def test_release_comparison():
    c=TestClient(app)
    report=c.get("/api/demo").json()
    result=c.post("/api/release",json={"mode":"diff","current":report,"baseline":report,"allow_demo":True})
    assert result.status_code==200
    assert result.json()["summary"]["newly_observed"]==0
    assert result.json()["summary"]["changed"]==0
    assert c.get("/static/engineering.js").status_code==200
