"""Browser-to-guest smoke test. Run only inside the disposable lab container."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request


def call(path, body=None, method="POST"):
    request = urllib.request.Request(
        "http://127.0.0.1:9515" + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=15) as result:
        return json.load(result)["value"]


protocol = sys.argv[1]
driver = subprocess.Popen(["chromedriver", "--port=9515"], stdout=subprocess.DEVNULL)
try:
    time.sleep(0.5)
    browser = call("/session", {"capabilities": {"alwaysMatch": {
        "acceptInsecureCerts": True, "pageLoadStrategy": "eager",
        "goog:chromeOptions": {"args": ["--headless", "--no-sandbox",
            "--disable-dev-shm-usage", "--window-size=1280,920"]}}}})
    path = "/session/" + browser["sessionId"]

    def cdp(cmd, **params):
        return call(path + "/goog/cdp/execute", {"cmd": cmd, "params": params})

    def js(script):
        return call(path + "/execute/sync", {"script": script, "args": []})

    credential = "operator:" + Path("operator").read_text().strip()
    cdp("Network.enable")
    cdp("Network.setExtraHTTPHeaders", headers={
        "Authorization": "Basic " + base64.b64encode(credential.encode()).decode()})
    call(path + "/url", {"url": "https://127.0.0.1:8443/"})
    for _ in range(60):
        if js("const d=document.querySelector('#desktop'); return d && d.tabIndex===0 && d.naturalWidth>0"):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("interactive desktop did not load")
    x, y = js("""const r=document.querySelector('#desktop').getBoundingClientRect();
                  return [r.left+r.width/2,r.top+r.height/2]""")

    def mouse(kind, **kwargs):
        cdp("Input.dispatchMouseEvent", type=kind, x=x, y=y, **kwargs)

    mouse("mousePressed", button="left", buttons=1, clickCount=1)
    x += 50
    mouse("mouseMoved", button="left", buttons=1)
    mouse("mouseReleased", button="left", clickCount=1)
    if protocol == "absolute":
        # Recompute object-contain bounds at two different viewport sizes.
        for width, height, fx, fy in [(1280,920,.2,.7),(870,680,.85,.25)]:
            cdp("Emulation.setDeviceMetricsOverride", width=width, height=height,
                deviceScaleFactor=1, mobile=False)
            x, y = js(f"""const d=document.querySelector('#desktop'), r=d.getBoundingClientRect();
                const scale=Math.min(r.width/d.naturalWidth,r.height/d.naturalHeight);
                return [Math.round(r.left+r.width/2+({fx}-.5)*scale*d.naturalWidth),
                        Math.round(r.top+r.height/2+({fy}-.5)*scale*d.naturalHeight)];""")
            mouse("mousePressed", button="left", buttons=1, clickCount=1)
            mouse("mouseReleased", button="left", clickCount=1)
    for button, mask in [("right", 2), ("middle", 4)]:
        mouse("mousePressed", button=button, buttons=mask, clickCount=1)
        mouse("mouseReleased", button=button, clickCount=1)
    mouse("mouseWheel", deltaX=0, deltaY=-100)
    for kind in ("keyDown", "keyUp"):
        cdp("Input.dispatchKeyEvent", type=kind, code="KeyA", key="a", windowsVirtualKeyCode=65)
    for kind in ("keyDown", "keyUp"):
        cdp("Input.dispatchKeyEvent", type=kind, code="ArrowRight", key="ArrowRight", windowsVirtualKeyCode=39)
    cdp("Input.dispatchKeyEvent", type="keyDown", code="ShiftLeft", key="Shift", windowsVirtualKeyCode=16)
    time.sleep(0.5)
    status = js("return document.querySelector('#mode').textContent")
    assert "Shift" in status, status
    js("document.querySelector('#desktop').blur()")
    time.sleep(0.5)
    call(path, method="DELETE")
finally:
    driver.terminate()
    driver.wait(timeout=5)

# Verify at the target, independently of HTTP responses and the MJPEG stream.
if protocol in ("spice", "absolute"):
    trace = Path("events.log").read_text()
    for name in ["button left", "button right", "button middle", "button wheel-up",
                 "key qcode a", "key qcode right", "key qcode shift"]:
        assert name + ", down 1" in trace and name + ", down 0" in trace, name
    if protocol == "absolute":
        assert "input_event_rel " not in trace
        position, clicks = {}, []
        for line in trace.splitlines():
            match = re.search(r"input_event_abs .*axis ([xy]), value (0x[0-9a-f]+)", line)
            if match:
                position[match[1]] = int(match[2], 16) / 32767
            if "button left, down 1" in line:
                clicks.append((position["x"], position["y"]))
        expected = [(.5,.5),(.2,.7),(.85,.25)]
        assert len(clicks) == len(expected), clicks
        for (x,y),(fx,fy) in zip(clicks,expected):
            assert abs(x-fx)<.008 and abs(y-fy)<.008, clicks
        print("QEMU absolute clicks:", clicks)
    else:
        assert re.search(r"input_event_rel .*axis x, value [1-9]", trace), "SPICE movement"
else:
    trace = Path("xev.log").read_text()
    for button in range(1, 5):
        for state in ["Press", "Release"]:
            assert re.search(rf"Button{state} event[^\n]*\n[^\n]*\n.*button {button},", trace), (state, button)
    for name in ["a", "Right", "Shift_L"]:
        for state in ["Press", "Release"]:
            assert re.search(rf"Key{state} event[^\n]*\n[^\n]*\n.*keysym .*?, {name}\)", trace), (state, name)
    assert re.search(r"MotionNotify event[^\n]*\n[^\n]*\n.*state 0x100,", trace), "RDP drag"
print(protocol, "target confirmed drag, buttons, wheel, keys and blur release")
