"""Watch a test AD session while an administrator changes group membership.

Start in the isolated lab with the user's existing TGT. This check never
modifies AD itself and sends only a release packet, never guest key presses.
"""
import argparse
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import uuid

parser = argparse.ArgumentParser()
parser.add_argument("url")
parser.add_argument("ca")
parser.add_argument("before", choices=["view", "control"])
parser.add_argument("after", choices=["view", "control", "denied", "unavailable"])
parser.add_argument("--timeout", type=int, default=120)
args = parser.parse_args()
target = urllib.parse.urlsplit(args.url)
assert target.scheme == 'https' and target.hostname and not target.username
assert target.path in ('', '/') and not target.query and not target.fragment
origin = 'https://' + target.netloc
context = ssl.create_default_context(cafile=args.ca)


def login(path, expected):
    status = subprocess.check_output([
        'curl', '--silent', '--show-error', '--max-time', '20', '--negotiate', '-u', ':',
        '--cacert', args.ca, '--cookie-jar', str(path), '--output', '/dev/null',
        '--write-out', '%{http_code}', origin + '/'
    ], text=True)
    assert int(status) == expected, status
    if expected == 200:
        fields = [line.split('\t') for line in path.read_text().splitlines() if '\t' in line]
        assert len(fields) == 1 and fields[0][-2].startswith('__Host-mayak-')
        return '='.join(fields[0][-2:])


def request(cookie, path):
    conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=10, context=context)
    headers = {'Cookie': cookie, 'Origin': origin}
    body = None
    if path == '/input':
        headers['Content-Type'] = 'application/json'
        body = json.dumps(dict(tab=str(uuid.uuid4()), seq=1, release=True, events=[]))
    conn.request('POST' if path in ('/input', '/logout') else 'GET', path, body, headers)
    return conn.getresponse()


def verify(cookie, role):
    r = request(cookie, '/mode')
    assert r.status == 200 and r.read().decode() == role
    assert request(cookie, '/input').status == (204 if role == 'control' else 403)


with tempfile.TemporaryDirectory() as directory:
    jar = Path(directory) / 'cookie'
    old = login(jar, 200)
    verify(old, args.before)
    stream = request(old, '/screen')
    assert stream.status == 200 and stream.read(7) == b'--mayak'
    print('Stream open. Change test membership now.', flush=True)
    deadline = time.monotonic() + args.timeout
    while stream.read(8192):
        if time.monotonic() > deadline:
            raise TimeoutError('Desktop stream still open')
    for path in ('/mode', '/input', '/screen'):
        assert request(old, path).status == 401, path
    expected = {'denied': 403, 'unavailable': 503}.get(args.after, 200)
    new = login(jar, expected)
    if new:
        verify(new, args.after)
        assert request(new, '/logout').status == 200
    print('Stream closed, old session refused, new access verified', args.before, '->', args.after)
