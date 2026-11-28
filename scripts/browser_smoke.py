"""End-to-end Chromium smoke test against the running local application."""
import os
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen
from playwright.sync_api import sync_playwright, expect

base=os.environ["APP_URL"]
for _ in range(60):
    try:
        with urlopen(base+"/api/health",timeout=1) as response:
            if response.status==200:
                break
    except OSError:
        time.sleep(1)
else:
    raise RuntimeError("Local server did not start.")

with sync_playwright() as p, tempfile.TemporaryDirectory() as tmp:
    browser=p.chromium.launch()
    page=browser.new_page(viewport={"width":1440,"height":900})
    errors=[]
    page.on("pageerror",lambda error: errors.append(str(error)))
    root=Path(tmp)
    page.goto(base)
    assert page.locator("body").is_visible()
    page.get_by_role("link",name="Release Risk Guard").first.click()
    page.wait_for_url("**/release")
    report=page.request.get(base+"/api/demo").json()
    import json
    f=root/"demo.json"
    f.write_text(json.dumps(report))
    page.locator("#current").set_input_files(f)
    page.locator("#demo").check()
    page.locator("#run").click()
    expect(page.locator("#status")).to_have_text("Analysis complete.", timeout=30000)
    assert page.locator("#metrics").get_by_text("Policy status").is_visible()
    page.locator("#evidence-report").set_input_files(f)
    page.locator("#evidence-demo").check()
    page.locator("#sarif-run").click()
    expect(page.locator("#advanced-status")).to_have_text("Evidence ready.", timeout=30000)
    assert "2.1.0" in page.locator("#advanced-raw").text_content()
    assert not errors, errors
    page.screenshot(path="engineering-desktop.png",full_page=True)
    page.set_viewport_size({"width":390,"height":844})
    assert page.locator("#run").is_visible()
    assert page.locator("body").evaluate("(node) => node.scrollWidth <= node.ownerDocument.documentElement.clientWidth + 2")
    page.screenshot(path="engineering-mobile.png",full_page=True)
    browser.close()
