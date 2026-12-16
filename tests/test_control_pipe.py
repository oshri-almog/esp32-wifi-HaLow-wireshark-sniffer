"""Feed the plugin the exact bytes Wireshark's toolbar sends, and check what it does.

    python tests/test_control_pipe.py

The HaLow toolbar has a Region selector (applies at once), a Channels field and a Dwell field (both
wait for Apply), an Apply button and a Status line.
"""
import importlib.util, os, struct, sys, tempfile, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "plug", os.path.join(REPO, "extcap", "esp32_halow_sniffer.py"))
plug = importlib.util.module_from_spec(spec); spec.loader.exec_module(plug)


def frame(control, command, payload=b""):
    """The wire format Wireshark uses on the control pipe."""
    return struct.pack(">sBHBB", b"T", 0, len(payload) + 2, control, command) + payload


tmp = tempfile.mkdtemp()
in_path = os.path.join(tmp, "ctrl_in")
out_path = os.path.join(tmp, "ctrl_out")

# Build the byte stream Wireshark would send: initialise, switch region, type channels + dwell, Apply,
# then type new channels and Apply again.
stream = b"".join([
    frame(0, plug.CMD_INITIALIZED),
    frame(plug.CTRL_REGION, plug.CMD_SET, b"EU"),                # region -> applies at once
    frame(plug.CTRL_CHANNELS, plug.CMD_SET, b"12,28,44"),        # typed text -> waits
    frame(plug.CTRL_DWELL, plug.CMD_SET, b"1500"),               # typed text -> waits
    frame(plug.CTRL_APPLY, plug.CMD_SET, b""),                   # Apply -> both are sent
    frame(plug.CTRL_CHANNELS, plug.CMD_SET, b"1-9"),             # new channels -> waits
    frame(plug.CTRL_APPLY, plug.CMD_SET, b""),                   # Apply -> channels sent
])
with open(in_path, "wb") as f:
    f.write(stream)
open(out_path, "wb").close()

seen = []
cp = plug.ControlPipes(in_path, out_path, on_change=lambda k, v: seen.append((k, v)))
cp.start()
time.sleep(1.0)
cp.running = False

print("changes the plugin acted on:")
for k, v in seen:
    print("   %-12s %r" % (k, v))

expected = [("initialized", None), ("region", "EU"), ("channels", "12,28,44"), ("dwell", "1500"),
            ("channels", "1-9")]
ok = seen == expected
print("\nparsed control stream correctly:", ok)
if not ok:
    print("expected:", expected)
    sys.exit(1)

# and the status writes we send back must be valid frames
cp2 = plug.ControlPipes(None, out_path, on_change=lambda k, v: None)
cp2.status("COM14 | region EU | channels 12,28,44 | 1500 ms")
data = open(out_path, "rb").read()
sync, pad, length, control, command = struct.unpack(">sBHBB", data[:6])
payload = data[6:6 + length - 2]
print("status frame -> sync=%r control=%d command=%d payload=%r" % (sync, control, command, payload))
well_formed = (sync == b"T" and control == plug.CTRL_STATUS
               and command == plug.CMD_SET and payload == b"COM14 | region EU | channels 12,28,44 | 1500 ms")
print("status frame well formed:", well_formed)
if not well_formed:
    sys.exit(1)

print("ALL OK")
