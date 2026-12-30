"""Private X11 desktop. The only route to a database is the owner's stdio pipe."""
import ctypes as C
from html import escape
import io
import json
import os
import re
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from PIL import Image, ImageGrab

SIZE = (1280, 800)
WORK = Path("/tmp/workspace")
QUIET = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
output = threading.Lock()
connections = {}
lock = threading.Lock()


def send(kind, data=b""):
    with output:
        sys.stdout.buffer.write(struct.pack(">cI", kind, len(data)) + data)
        sys.stdout.buffer.flush()


def receive():
    header = sys.stdin.buffer.read(5)
    if not header:
        os._exit(0)
    kind, length = struct.unpack(">cI", header)
    if length > (524288 if kind == b"C" else 32769):
        raise ValueError()
    data = sys.stdin.buffer.read(length)
    if len(data) != length:
        raise EOFError()
    return kind, data


def disconnect(channel):
    with lock:
        sock = connections.pop(channel, None)
    if sock:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


def upstream(channel, sock):
    try:
        send(b"O", channel)
        while data := sock.recv(32768):
            send(b"D", channel + data)
    except OSError:
        pass
    finally:
        disconnect(channel)
        send(b"E", channel)


def accept(listener):
    # Never recycle a channel ID, even after a TCP reset.
    for index in range(1, 256):
        sock, _ = listener.accept()
        channel = bytes([index])
        with lock:
            if len(connections) >= 4:
                sock.close()
                continue
            connections[channel] = sock
        threading.Thread(target=upstream, args=(channel, sock), daemon=True).start()
    listener.close()


class Cursor(C.Structure):
    _fields_ = [("x", C.c_short), ("y", C.c_short)] + [
        (name, C.c_ushort) for name in ("width", "height", "xhot", "yhot")] + [
        ("serial", C.c_ulong), ("pixels", C.POINTER(C.c_ulong))]


x11 = C.CDLL("libX11.so.6")
xtest = C.CDLL("libXtst.so.6")
fixes = C.CDLL("libXfixes.so.3")
x11.XInitThreads()
x11.XOpenDisplay.restype = C.c_void_p
x11.XDefaultRootWindow.restype = C.c_ulong
fixes.XFixesGetCursorImage.restype = C.POINTER(Cursor)


def maximize(display, root):
    # Eclipse restores its own workbench bounds after Openbox maps it.
    # Ask the WM to maximize exactly that window once it has its final title.
    listing = subprocess.check_output(["xwininfo", "-root", "-tree"], stderr=subprocess.DEVNULL)
    found = re.search(rb'(0x[0-9a-f]+) "DBeaver [0-9.]+ - <Mayak ', listing)
    if not found:
        return False

    def atom(name):
        return x11.XInternAtom(display, name, 0)

    # XClientMessageEvent (32-bit EWMH values carried in native long slots).
    event = (C.c_long * 24)(33, 0, 1, display.value, int(found[1], 16),
                           atom(b"_NET_WM_STATE"), 32, 1,
                           atom(b"_NET_WM_STATE_MAXIMIZED_VERT"),
                           atom(b"_NET_WM_STATE_MAXIMIZED_HORZ"), 1)
    x11.XSendEvent(display, root, 0, (1 << 20) | (1 << 19), C.byref(event))
    x11.XFlush(display)
    return True


def screenshot(display, previous=None):
    frame = ImageGrab.grab(xdisplay=":77")
    cursor = fixes.XFixesGetCursorImage(display)
    try:
        c = cursor.contents
        if c.width and c.height:
            raw = b"".join(struct.pack("<I", c.pixels[i] & 0xffffffff)
                           for i in range(c.width * c.height))
            icon = Image.frombytes("RGBA", (c.width, c.height), raw, "raw", "BGRA")
            frame.paste(icon, (c.x - c.xhot, c.y - c.yhot), icon)
    finally:
        x11.XFree(cursor)
    buf = io.BytesIO()
    frame.save(buf, "JPEG", quality=89, subsampling=0)
    # A heartbeat keeps the watchdog alive. The recorder fills every
    # unchanged interval from the preceding image, including an idle cursor.
    data = buf.getvalue()
    now = time.monotonic()
    if previous is not None and data == previous[0] and now - previous[1] < 1:
        return previous
    send(b"F", data)
    return data, now


# Xvfb's evdev US keycodes. No host keyboard, clipboard or device files.
KEYS = dict(Escape=9, Minus=20, Equal=21, Backspace=22, Tab=23, BracketLeft=34,
            BracketRight=35, Enter=36, ControlLeft=37, Semicolon=47, Quote=48,
            Backquote=49, ShiftLeft=50, Backslash=51, Comma=59, Period=60, Slash=61,
            ShiftRight=62, NumpadMultiply=63, AltLeft=64, Space=65, CapsLock=66,
            NumLock=77, NumpadSubtract=82, NumpadAdd=86, Numpad0=90, NumpadDecimal=91,
            F11=95, F12=96, NumpadEnter=104, ControlRight=105, NumpadDivide=106,
            AltRight=108, Home=110, ArrowUp=111, PageUp=112, ArrowLeft=113,
            ArrowRight=114, End=115, ArrowDown=116, PageDown=117, Insert=118, Delete=119)
for start, chars in [(24, "QWERTYUIOP"), (38, "ASDFGHJKL"), (52, "ZXCVBNM")]:
    KEYS.update({"Key" + ch: start + i for i, ch in enumerate(chars)})
KEYS.update({"Digit" + ch: 10 + i for i, ch in enumerate("1234567890")})
KEYS.update({"F" + str(i): 66 + i for i in range(1, 11)})
for start, chars in [(79, "789"), (83, "456"), (87, "123")]:
    KEYS.update({"Numpad" + ch: start + i for i, ch in enumerate(chars)})


def controls(display):
    keys, buttons = set(), set()
    key, button = xtest.XTestFakeKeyEvent, xtest.XTestFakeButtonEvent
    while True:
        kind, data = receive()
        if kind == b"E":
            disconnect(data)
            continue
        if kind == b"D":
            with lock:
                sock = connections.get(data[:1])
            if sock:
                try:
                    sock.sendall(data[1:])
                except OSError:
                    disconnect(data[:1])
            continue
        if kind != b"I":
            raise ValueError()
        event = json.loads(data)
        action = event["type"]
        if action == "reset":
            while keys:
                key(display, keys.pop(), 0, 0)
            while buttons:
                button(display, buttons.pop(), 0, 0)
        elif action in ("keyDown", "keyUp"):
            code = KEYS[event["code"]]
            down = action == "keyDown"
            # Only browser keyDown events may repeat a key. X autorepeat
            # during a delayed keyUp would insert text that was never typed.
            if down and code in keys:
                key(display, code, 0, 0)
            (keys.add if down else keys.discard)(code)
            key(display, code, int(down), 0)
        else:
            xtest.XTestFakeMotionEvent(display, 0, event["x"], event["y"], 0)
            if action == "wheel":
                n = event["delta"]
                for _ in range(abs(n)):
                    button(display, 5 if n > 0 else 4, 1, 0)
                    button(display, 5 if n > 0 else 4, 0, 0)
            elif action in ("up", "down"):
                b = event["button"]
                down = action == "down"
                (buttons.add if down else buttons.discard)(b)
                button(display, b, int(down), 0)
        x11.XFlush(display)


def launch(config, port):
    db = config["database"]
    with open("/tmp/tables.tsv", "w", encoding="utf-8") as file:
        print(db, file=file)
        for table in config["tables"] or []:
            fields = (table["schema"], table["name"], table["kind"])
            if all(field.isprintable() for field in fields):
                print(*fields, sep="\t", file=file)
    Path("/tmp/ca.pem").write_text(config["certificate"])
    if config["protocol"] == "postgres":
        jar = "postgresql-42.7.7.jar"
        url = (f"jdbc:postgresql://127.0.0.1:{port}/{db}?sslmode=verify-full"
               "&sslrootcert=/tmp/ca.pem&preferQueryMode=simple")
    elif config["protocol"] == "mysql":
        jar = "mysql-connector-j-8.4.0.jar"
        subprocess.run(["/opt/dbeaver/jre/bin/keytool", "-importcert", "-noprompt",
                        "-file", "/tmp/ca.pem", "-keystore", "/tmp/trust.p12",
                        "-storetype", "PKCS12", "-storepass", "changeit"], check=True, **QUIET)
        url = (f"jdbc:mysql://127.0.0.1:{port}/{db}?sslMode=VERIFY_IDENTITY"
               "&trustCertificateKeyStoreUrl=file:/tmp/trust.p12&trustCertificateKeyStoreType=PKCS12"
               "&trustCertificateKeyStorePassword=changeit")
    else:
        raise ValueError()
    metadata = WORK / ".metadata"
    folder = metadata / ".config"
    folder.mkdir(parents=True)
    (folder / "drivers.xml").write_text(
        '<drivers><provider id="generic">'
        f'<driver id="mayak" name="Mayak" class="MayakDriver" custom="true" url="{escape(url)}">'
        '<library type="jar" path="/opt/mayak.jar"/>'
        f'<library type="jar" path="/opt/{jar}"/></driver></provider></drivers>')
    prefs = metadata / ".plugins/org.eclipse.core.runtime/.settings"
    prefs.mkdir(parents=True)
    (prefs / "org.jkiss.dbeaver.core.prefs").write_text(
        "eclipse.preferences.version=1\nsample.database.canceled=true\nui.auto.update.check=false\n"
        "SQLEditor.ContentAssistant.auto.activation.enable=false\n"
        "SQLEditor.ContentAssistant.auto.keystrokes.activation=false\n"
        "SQLEditor.Semantics.metadata.read.enable=false\n"
        "database.editor.separate.connection=NEVER\ndatabase.meta.separate.connection=NEVER\n")
    # These are fixed protocol markers for the private pipe, never target credentials.
    conn = (f"driver=mayak|url={url}|name=Mayak · {db}|user=mayak|password=internal"
            f"|host=127.0.0.1|port={port}|database={db}|savePassword=true|connect=true"
            "|openConsole=true|save=false|autoCommit=true")
    return subprocess.Popen(["/opt/dbeaver/dbeaver", "-data", str(WORK), "-nl", "ru",
                             "-con", conn], **QUIET)


def main():
    os.umask(0o077)
    os.environ["JAVA_TOOL_OPTIONS"] = "-Dproduct.config.disable=true"
    for name in ("HOME", "XDG_RUNTIME_DIR"):
        Path(os.environ[name]).mkdir(mode=0o700)
    kind, data = receive()
    if kind != b"C":
        return 1
    config = json.loads(data)
    xvfb = subprocess.Popen(["Xvfb", ":77", "-screen", "0", "1280x800x24",
                             "-nolisten", "tcp", "-noreset", "-r"], **QUIET)
    for _ in range(100):
        display = C.c_void_p(x11.XOpenDisplay(None))
        if display:
            break
        time.sleep(0.05)
    if not display:
        return 1
    root = C.c_ulong(x11.XDefaultRootWindow(display))
    Path("/tmp/openbox.xml").write_text(
        '<openbox_config xmlns="http://openbox.org/3.4/rc"><applications>'
        '<application type="normal"><maximized>yes</maximized></application>'
        '</applications></openbox_config>')
    wm = subprocess.Popen(["openbox", "--config-file", "/tmp/openbox.xml"], **QUIET)
    x11.XSetWindowBackground(display, root, C.c_ulong(0x102c38))
    x11.XClearWindow(display, root)
    x11.XSync(display, 0)
    previous = screenshot(display)
    if receive() != (b"G", b""):
        return 1
    listener = socket.create_server(("127.0.0.1", 0), backlog=4)
    for target, arg in ((accept, listener), (controls, display)):
        threading.Thread(target=target, args=(arg,), daemon=True).start()
    app = launch(config, listener.getsockname()[1])
    maximized = False
    next_check = time.monotonic() + 2
    while app.poll() is None:
        if xvfb.poll() is not None or wm.poll() is not None:
            return 1
        start = time.monotonic()
        if not maximized and start >= next_check:
            maximized = maximize(display, root)
            next_check = start + 1
        previous = screenshot(display, previous)
        time.sleep(max(0, 0.125 - (time.monotonic() - start)))
    if app.returncode == 0:
        send(b"Q")
    return app.returncode


if __name__ == "__main__":
    threading.excepthook = lambda _: os._exit(1)
    sys.exit(main())
