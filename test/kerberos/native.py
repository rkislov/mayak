"""Exercise an isolated Mayak RDP proxy with a test TGT, FreeRDP 3 and Xvfb."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import urllib.parse

parser = argparse.ArgumentParser()
parser.add_argument("url")
parser.add_argument("desktop")
parser.add_argument("role", choices=["control", "view"])
parser.add_argument("--web-ca", required=True, type=Path)
parser.add_argument("--proxy-cert", type=Path, help="Pin a test leaf (PEM) instead of checking system trust")
args = parser.parse_args()
target = urllib.parse.urlsplit(args.url)
assert target.scheme == 'https' and target.hostname and not target.username
assert target.path in ('', '/') and not target.query and not target.fragment
origin = "https://" + target.netloc
certificate = "/cert:deny"
if args.proxy_cert:
    cert = ssl.PEM_cert_to_DER_cert(args.proxy_cert.read_text())
    certificate = "/cert:fingerprint:sha256:" + hashlib.sha256(cert).hexdigest()


def request(path, status=200, *, login=False, post=False, source=origin):
    cmd = ["curl", "--silent", "--show-error", "--max-time", "20", "--cacert", args.web_ca,
           "--write-out", "%{http_code}", "--cookie-jar", cookie]
    if login:
        cmd.extend(["--negotiate", "--user", ":"])
    else:
        cmd.extend(["--cookie", cookie])
    if post:
        cmd.extend(["--request", "POST", "--header", "Origin: " + source])
    output = subprocess.check_output(cmd + [origin + path])
    assert int(output[-3:]) == status, (path, output[-3:])
    return output[:-3]


def launch(code, security="nla"):
    # Never place the password in argv, the environment or the .rdp file.
    cmd = ["xfreerdp3", str(profile), "/auth-pkg-list:!kerberos,ntlm", "/sec:" + security,
           certificate, "/size:1280x800", "/bpp:16",
           "/from-stdin:force", "/log-level:ERROR"]
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env={**os.environ, "HOME": str(root)})
    child.stdin.write(code.encode("ascii") + b"\n")
    child.stdin.close()
    return child


def denied(code, security="nla"):
    client = launch(code, security)
    try:
        assert client.wait(timeout=12) != 0, "unauthorized RDP connection succeeded"
    finally:
        if client.poll() is None:
            client.kill()
            client.wait()


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    cookie = root / "cookies"
    profile = root / "mayak.rdp"
    request("/", login=True)
    client = None
    try:
        cards = json.loads(request("/api/desktops"))
        card, = [c for c in cards if c["name"] == args.desktop]
        assert card["protocol"] == "rdp" and card["native"]
        assert card["control"] == (args.role == "control")
        path = "/api/desktops/" + card["id"] + "/native"
        request(path, 403, post=True, source="https://invalid.example")
        request("/api/desktops/unknown/native", 404, post=True)
        for other in cards:
            if other["protocol"] == "spice":
                request("/api/desktops/" + other["id"] + "/native", 404, post=True)
        grant = json.loads(request(path, post=True))
        request(path, 409, post=True)
        data = base64.b64decode(grant["file"], validate=True)
        assert grant["code"] not in data.decode("utf-16")
        profile.write_bytes(data)
        denied("unused", "tls")
        denied("incorrect-test-password")
        client = launch(grant["code"])
        for _ in range(150):
            assert client.poll() is None, "RDP client closed before activation"
            windows = subprocess.check_output(["xwininfo", "-root", "-tree"])
            if b'"FreeRDP: ' in windows:
                break
            time.sleep(.2)
        else:
            raise RuntimeError("no RDP window on the dedicated display")
        time.sleep(2)
        assert client.poll() is None, "RDP session terminated unexpectedly"
        denied(grant["code"])
        assert client.poll() is None
        print("Profile, access checks, NLA, client activation and replay rejection OK")
    finally:
        try:
            request("/logout", post=True)
            if client:
                client.wait(timeout=10)
        finally:
            if client and client.poll() is None:
                client.kill()
                client.wait()
    print("Portal logout disconnected the native client")
