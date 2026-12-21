# headless chromium through chromedriver (plain WebDriver over http): register, sign in with an allow list, then discoverable
# python3 drive.py <profile dir>, with page.html served on localhost:8418
import json, subprocess, sys, time, urllib.request
drv = subprocess.Popen(["chromedriver", "--port=9555"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
def call(method, path, body=None):
    req = urllib.request.Request("http://127.0.0.1:9555" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["value"]
try:
    s = call("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {
        "binary": "/usr/bin/chromium", "args": ["--headless=new", "--no-first-run", f"--user-data-dir={sys.argv[1]}"]}}}})["sessionId"]
    call("POST", f"/session/{s}/url", {"url": "http://localhost:8418/page.html"})
    call("POST", f"/session/{s}/timeouts", {"script": 45000})
    for js in ("reg()", "sign(false)", "sign(true)"):
        try:
            r = call("POST", f"/session/{s}/execute/async", {"script": f"const done = arguments[0]; {js}.then(done, e => done('failed: ' + e))", "args": []})
        except Exception as e:
            r = f"driver error {e}"
        print(js, "->", r, flush=True)
    print(call("POST", f"/session/{s}/execute/sync", {"script": "return document.getElementById('out').textContent", "args": []}))
    call("DELETE", f"/session/{s}")
finally:
    drv.terminate()
