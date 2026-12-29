"""Activate a QEMU pointing device without a guest OS."""
import json
import socket
import time
import sys

absolute = sys.argv[1] == "absolute"

with socket.socket(socket.AF_UNIX) as control:
    control.settimeout(4)
    control.connect("tablet.qmp")
    stream = control.makefile("rb")
    assert "QMP" in json.loads(stream.readline())

    def execute(command, **args):
        control.sendall(json.dumps({"execute": command, "arguments": args}).encode() + b"\n")
        while True:
            reply = json.loads(stream.readline())
            if "event" not in reply:
                assert "return" in reply, reply
                return reply["return"]

    execute("qmp_capabilities")
    for _ in range(50):
        device = next((m for m in execute("query-mice") if m["absolute"] == absolute), None)
        if device:
            break
        time.sleep(0.1)
    assert device, "QEMU failed to enumerate pointing device"
    execute("human-monitor-command", **{"command-line": f"mouse_set {device['index']}"})
    assert any(m["absolute"] == absolute and m["current"] for m in execute("query-mice"))
