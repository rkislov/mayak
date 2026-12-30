"""Run only with an isolated Chromium profile and a pre-existing test TGT."""
import argparse
import json
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("url")
parser.add_argument("principal")
parser.add_argument("role", choices=["overview", "view", "control"])
parser.add_argument("--ad", action="store_true", help="Check AD group sync and role in account tile")
args = parser.parse_args()
target = urllib.parse.urlsplit(args.url)
assert target.scheme == 'https' and target.hostname and not target.username
assert target.path in ('', '/') and not target.query and not target.fragment


def call(path, body=None, method="POST"):
    request = urllib.request.Request(
        "http://127.0.0.1:9516" + path,
        headers={"Content-Type": "application/json"},
        data=json.dumps(body).encode() if body is not None else None,
        method=method)
    with urllib.request.urlopen(request, timeout=40) as response:
        return json.load(response)["value"]


def js(script):
    return call(session + "/execute/sync", {"script": script, "args": []})


def wait_for(expression):
    for _ in range(80):
        if js("return " + expression):
            return
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for " + expression)


profile = tempfile.TemporaryDirectory()
driver = subprocess.Popen(["chromedriver", "--port=9516"], stdout=subprocess.DEVNULL)
session = None
try:
    time.sleep(1)
    # On a fresh Linux profile Chromium may enable the GSSAPI library only
    # after seeing a Negotiate challenge and restarting with the same profile.
    for attempt in range(2):
        info = call("/session", {"capabilities": {"alwaysMatch": {
            "pageLoadStrategy": "eager",
            "goog:chromeOptions": {"args": [
                "--headless", "--no-sandbox", "--disable-dev-shm-usage", "--window-size=1360,960",
                "--user-data-dir=" + profile.name
            ]}
        }}})
        session = "/session/" + info["sessionId"]
        call(session + "/url", {"url": args.url})
        if attempt or js("return !!document.querySelector('#principal')"):
            break
        if not js("return document.body.innerText.includes('Для входа нужен билет Kerberos')"):
            raise RuntimeError("Unexpected page instead of Kerberos challenge")
        call(session, method="DELETE")
        session = None
    wait_for("!!document.querySelector('#principal')")
    assert js("return document.querySelector('#principal').textContent") == args.principal
    assert js("return !document.cookie.includes('__Host-mayak-')")
    if args.ad:
        assert js("return !!Date.parse(document.querySelector('#ad-sync')?.dateTime)")
        role = 'Управление' if args.role == 'control' else 'Просмотр'
        assert role in js("return document.querySelector('#account').innerText")
        assert js("return fetch('/session').then(r=>r.status)") == 200
    for width in (390, 1360):
        call(session + "/window/rect", {"width": width, "height": 900})
        assert js("return document.documentElement.scrollWidth <= innerWidth")
    if args.role == "overview":
        assert js("return !document.body.innerText.includes('Администратор')")
        original = js("return document.querySelector('input:checked').id")
        choice = "night" if original != "night" else "sea"
        for theme in (choice, original):
            js(f"document.getElementById('{theme}').click()")
            js("return pending.then(() => true)")
            assert not js("return document.getElementById('theme-status').textContent")
            call(session + "/refresh", {})
            wait_for(f"document.getElementById('{theme}')?.checked")
    else:
        wait_for("document.getElementById('desktop')?.naturalWidth > 0")
        mode = js("return fetch('/mode').then(r=>r.text())")
        assert mode == args.role
        if mode == "control":
            wait_for("document.getElementById('desktop').tabIndex === 0")
        # A release-only batch exercises authorization without altering the guest.
        code = js("""return fetch('/input', {method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({tab:crypto.randomUUID(),seq:1,events:[],release:true})
        }).then(r=>r.status)""")
        assert code == (204 if mode == 'control' else 403), code
    js("document.querySelector('#account button').click()")
    wait_for("document.title === 'Маяк · Выход'")
    assert js("return fetch('/theme.js').then(r=>r.status)") == 401
    js("document.querySelector('a').click()")
    wait_for("!!document.querySelector('#principal')")
    assert js("return document.querySelector('#principal').textContent") == args.principal
    js("document.querySelector('#account button').click()")
    wait_for("document.title === 'Маяк · Выход'")
    print("SSO, role, logout and re-entry OK", args.role)
finally:
    if session:
        call(session, method="DELETE")
    driver.terminate()
    driver.wait(timeout=10)
    profile.cleanup()
