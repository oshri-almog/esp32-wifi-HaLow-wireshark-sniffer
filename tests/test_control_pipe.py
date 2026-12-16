"""Feed the plugin the exact bytes Wireshark's toolbar sends, and check what it does.

    python tests/test_control_pipe.py

The HaLow toolbar has Region, Bandwidth and Channel selectors (each applies at once), a Dwell field
that waits for its Apply button, and a Status line. Before "Initialized", Wireshark replays the
toolbar as it was last left; the plugin ignores that, so a capture starts with the interface options.
"""
import importlib.util, os, struct, sys, tempfile, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "plug", os.path.join(REPO, "extcap", "esp32_halow_sniffer.py"))
plug = importlib.util.module_from_spec(spec); spec.loader.exec_module(plug)


def frame(control, command, payload=b""):
    """The wire format Wireshark uses on the control pipe."""
    return struct.pack(">sBHBB", b"T", 0, len(payload) + 2, control, command) + payload


def read_frames(data):
    frames = []
    while len(data) >= 6:
        sync, _pad, length, control, command = struct.unpack(">sBHBB", data[:6])
        frames.append((sync, control, command, data[6:6 + length - 2]))
        data = data[6 + length - 2:]
    return frames


tmp = tempfile.mkdtemp()
in_path = os.path.join(tmp, "ctrl_in")
out_path = os.path.join(tmp, "ctrl_out")

stream = b"".join([
    frame(plug.CTRL_REGION, plug.CMD_SET, b"AU"),                # replay of the old toolbar -> ignored
    frame(plug.CTRL_BANDWIDTH, plug.CMD_SET, b"1"),              # replay -> ignored
    frame(0, plug.CMD_INITIALIZED),
    frame(plug.CTRL_REGION, plug.CMD_SET, b"EU"),                # selector -> at once
    frame(plug.CTRL_BANDWIDTH, plug.CMD_SET, b"2"),              # selector -> at once
    frame(plug.CTRL_CHANNELS, plug.CMD_SET, b"6"),               # selector -> at once
    frame(plug.CTRL_DWELL, plug.CMD_SET, b"800"),                # typed text -> waits
    frame(plug.CTRL_APPLY, plug.CMD_SET, b""),                   # Apply -> dwell sent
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

expected = [("initialized", None), ("region", "EU"), ("bandwidth", "2"), ("channel", "6"), ("dwell", "800")]
failures = 0
if seen != expected:
    print("FAIL expected:", expected)
    failures += 1
else:
    print("PASS replayed values ignored, selectors at once, dwell on Apply")

# Wireshark closing the pipe (end of file here) must mark the capture as over, so a capture that is
# stuck reopening a busy port still exits instead of holding the port forever.
if cp.gone:
    print("PASS end of the control pipe marks Wireshark as gone")
else:
    print("FAIL end of the control pipe did not mark Wireshark as gone")
    failures += 1

# What we send back must be valid frames: a status line, and a selector refill (empty Remove clears,
# each Add is "value\0display").
open(out_path, "wb").close()
cp2 = plug.ControlPipes(None, out_path, on_change=lambda k, v: None)
cp2.status("COM14 | EU 2 MHz, ch 6 | 800 ms")
cp2.fill_selector(plug.CTRL_CHANNELS, [("all", "All 2 MHz channels"), ("6", "ch 6 - 866.0 MHz (2 MHz)")])
cp2.set_selector(plug.CTRL_CHANNELS, "6")
cp2.enable(plug.CTRL_BANDWIDTH, False)
got = read_frames(open(out_path, "rb").read())
want = [
    (b"T", plug.CTRL_STATUS, plug.CMD_SET, b"COM14 | EU 2 MHz, ch 6 | 800 ms"),
    (b"T", plug.CTRL_CHANNELS, plug.CMD_REMOVE, b""),
    (b"T", plug.CTRL_CHANNELS, plug.CMD_ADD, b"all\x00All 2 MHz channels"),
    (b"T", plug.CTRL_CHANNELS, plug.CMD_ADD, b"6\x00ch 6 - 866.0 MHz (2 MHz)"),
    (b"T", plug.CTRL_CHANNELS, plug.CMD_SET, b"6"),
    (b"T", plug.CTRL_BANDWIDTH, plug.CMD_DISABLE, b""),
]
for g in got:
    print("   sent", g)
if got != want:
    print("FAIL frames sent back")
    failures += 1
else:
    print("PASS status, refill, select and disable frames well formed")

print("ALL OK" if not failures else "%d FAILED" % failures)
sys.exit(1 if failures else 0)
