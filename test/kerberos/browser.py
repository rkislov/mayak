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
parser.add_argument("role", choices=["overview", "directory", "view", "control"])
parser.add_argument("--ad", action="store_true", help="Check AD group sync and role in account tile")
parser.add_argument("--desktop", help="Open this desktop from a non-admin user's portal")
parser.add_argument("--only", action="store_true", help="Expect exactly one authorized desktop")
args = parser.parse_args()
if args.desktop and args.role not in ("view", "control") or args.only and not args.desktop:
    parser.error("--desktop requires view or control, --only requires --desktop")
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


def wait_for(expression, attempts=80):
    for _ in range(attempts):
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
    if args.desktop:
        wait_for("!!document.querySelector('#desktops article')")
        assert not js("return !!document.querySelector('#manage, #open-directory')")
        assert js("return fetch('/api/connections').then(r=>r.status)") == 403
        assert js("return fetch('/api/connections',{method:'PUT',body:'{}'}).then(r=>r.status)") == 403
        items = js("return fetch('/api/desktops').then(r=>r.json())")
        assert not args.only or len(items) == 1
        assert all(set(d) == {'id', 'name', 'protocol', 'control', 'available'} for d in items)
        matches = [d for d in items if d['name'] == args.desktop]
        assert len(matches) == 1 and matches[0]['control'] == (args.role == 'control')
        for width in (390, 1360):
            call(session + "/window/rect", {"width": width, "height": 900})
            assert js("return document.documentElement.scrollWidth <= innerWidth")
        js("Array.from(document.querySelectorAll('#desktops article')).find(" +
           "item=>item.querySelector('h2').textContent===" + json.dumps(args.desktop) +
           ").querySelector('button').click()")
        wait_for("document.querySelector('#desktop')?.naturalWidth > 0", 500)
        assert js("return document.querySelector('#principal').textContent") == args.principal
    if args.ad:
        assert js("return !!Date.parse(document.querySelector('#ad-sync')?.dateTime)")
        role = 'Управление' if args.role == 'control' else 'Просмотр'
        assert role in js("return document.querySelector('#account').innerText")
        assert js("return fetch('/session').then(r=>r.status)") == 200
    for width in (390, 1360):
        call(session + "/window/rect", {"width": width, "height": 900})
        assert js("return document.documentElement.scrollWidth <= innerWidth")
    if args.role == "directory":
        js("document.querySelector('#open-directory').click()")
        wait_for("document.querySelector('#editor')?.disabled === false")
        js("document.querySelector('#check-ad').click()")
        wait_for("!document.querySelector('#editor').disabled")
        assert 'Подключение проверено' in js("return document.querySelector('#check-result').innerText")
        assert js("return !!document.querySelector('#groups [data-guid]')")
        assert js("return document.querySelectorAll('#targets button').length > 0")
        assert js("return document.querySelector('#review').disabled")
        for width in (390, 1360):
            call(session + "/window/rect", {"width": width, "height": 900})
            assert js("return document.documentElement.scrollWidth <= innerWidth")
        # Try a draft and discard it without changing access on the server.
        js("document.querySelector('#enabled').click()")
        assert not js("return document.querySelector('#review').disabled")
        js("document.querySelector('#reset').click()")
        wait_for("!document.querySelector('#editor').disabled")
        assert js("return document.querySelector('#review').disabled")
    elif args.role == "overview":
        assert js("return !document.body.innerText.includes('Администратор')")
        assert not js("return !!document.querySelector('#open-directory')")
        assert js("return fetch('/api/directory').then(r=>r.status)") in (403, 404)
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
