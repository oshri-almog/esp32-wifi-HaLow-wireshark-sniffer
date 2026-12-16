"""Region / bandwidth / channel choices: what the board is told to scan, and what Wireshark shows.

Covers the interface options (bandwidth selector and the region -> bandwidth -> channel checklist),
how the checklist's value is read, and the live toolbar's scope changes. No hardware needed.

    python tests/test_scan_scope.py
"""
import importlib.util
import io
import os
import re
import sys
from contextlib import redirect_stdout

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "host"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ext = _load("esp32_halow_sniffer", os.path.join(REPO, "extcap", "esp32_halow_sniffer.py"))
ss = ext.ss
failures = 0


def check(name, cond):
    global failures
    print("%s %s" % ("PASS" if cond else "FAIL", name))
    if not cond:
        failures += 1


# --- the channel table and the resolver --------------------------------------------------------
check("US 8 MHz channels are 12,28,44", [c[0] for c in ss.region_channels("US", 8)] == [12, 28, 44])
check("US 28 is 916 MHz", ("US", (28, 8, 916000)) == ("US", ss.region_channels("US", 8)[1]))
check("ALL has no numbered list", ss.region_channels("ALL") == [])
check("bandwidth parsing", [ss.normalise_bandwidth(v) for v in ("8", "8 MHz", "all", "", None, 2)]
      == [8, 8, None, None, None, 2])
try:
    ss.normalise_bandwidth("3")
    check("3 MHz refused", False)
except ValueError:
    check("3 MHz refused", True)
check("US, 8 MHz, nothing picked -> all three", ss.resolve_channels("US", 8, [])[0] == "12,28,44")
check("US, all bandwidths, nothing picked -> *", ss.resolve_channels("US", None, [])[0] == "*")
check("US, 8 MHz, picked 28 and 3 -> 28, 3 dropped", ss.resolve_channels("US", 8, [28, 3]) == ("28", [3]))
check("US, 1 MHz, picked 1,3 -> 1,3", ss.resolve_channels("US", 1, [3, 1])[0] == "1,3")
check("ALL -> * always", ss.resolve_channels("ALL", 8, [28])[0] == "*")
check("JP has no 8 MHz -> * (not nothing)", ss.resolve_channels("JP", 8, [])[0] == "*")

# --- wide channels are scanned on the 2 MHz channels inside them (the chip's scan limit) -------
check("US 8 MHz 44 -> 2 MHz 38,42,46,50", [c[0] for c in ss.scan_subchannels("US", 44)] == [38, 42, 46, 50])
check("US 4 MHz 8 -> 2 MHz 6,10", [c[0] for c in ss.scan_subchannels("US", 8)] == [6, 10])
check("a 2 MHz channel is scanned as itself", [c[0] for c in ss.scan_subchannels("US", 42)] == [42])
check("unknown number -> nothing", ss.scan_subchannels("US", 99) == [])
check("status names the 2 MHz channels",
      ext.ScanScope("US", 8, {"US": [44]}).describe() == "US 8 MHz, ch 44 via 2 MHz 38,42,46,50")

# --- reading the checklist's value -------------------------------------------------------------
check("checklist ids per region", ext.parse_channel_picks("US:12,US:28,EU:3", "US") == {"US": [12, 28], "EU": [3]})
check("heading rows skipped", ext.parse_channel_picks("US,US/8,US:44", "US") == {"US": [44]})
check("older plain list counts for the capture's region", ext.parse_channel_picks("1-3,12", "EU") == {"EU": [1, 2, 3, 12]})
check("empty / auto / * -> nothing picked", all(ext.parse_channel_picks(v, "US") == {} for v in ("", "auto", "*")))

# --- the interface options dialog --------------------------------------------------------------
buf = io.StringIO()
ext.find_boards = lambda: []
with redirect_stdout(buf):
    ext.extcap_config("esp32halow-test")
cfg = buf.getvalue().splitlines()
check("no free-text channel field any more", not any("{call=--channels}" in l and "{type=string}" in l for l in cfg))
check("channels is a multicheck", any("{call=--channels}" in l and "{type=multicheck}" in l for l in cfg))
check("bandwidth is a selector with All/1/2/4/8, 8 by default",
      any("{call=--bandwidth}" in l and "{type=selector}" in l for l in cfg)
      and [re.search(r"\{value=(\w+)\}", l).group(1) for l in cfg if l.startswith("value {arg=2}")] == ["all", "1", "2", "4", "8"]
      and any(l.startswith("value {arg=2}{value=8}") and "{default=true}" in l for l in cfg))
leaves = [l for l in cfg if l.startswith("value {arg=3}") and re.search(r"\{value=[A-Z]{2}:\d+\}", l)]
total = sum(len(v) for v in ss.REGION_CHANNELS.values())
check("every region's every channel is a tickable leaf (%d of %d)" % (len(leaves), total), len(leaves) == total)
check("leaves hang under a region/bandwidth heading",
      all(re.search(r"\{parent=[A-Z]{2}/\d\}", l) for l in leaves))
check("headings are not tickable",
      all("{enabled=false}" in l for l in cfg if l.startswith("value {arg=3}") and not re.search(r"\{value=[A-Z]{2}:\d+\}", l)))
check("US 28 is shown with its frequency", any("{value=US:28}" in l and "916.0 MHz" in l for l in cfg))
check("no braces inside displays (Wireshark splits on them)",
      all(l.count("{") == l.count("}") for l in cfg))

# --- the live toolbar's scope ------------------------------------------------------------------
s = ext.ScanScope("US", 8, {"US": [28], "EU": [3]})
check("starts on the options' ticks", s.choice == "set" and s.spec() == "28")
check("toolbar list: all, ticked, then each 8 MHz channel",
      [v for v, _ in s.toolbar_channel_values()] == ["all", "set", "12", "28", "44"])
s.set_channel("44")
check("lock on one channel", s.spec() == "44")
s.set_channel("all")
check("back to every 8 MHz channel", s.spec() == "12,28,44")
s.set_bandwidth("1")
check("1 MHz: US 28 is not 1 MHz, so every 1 MHz channel", s.choice == "all" and s.spec().startswith("1,3,5"))
s.set_region("EU")
check("EU, 1 MHz: EU's tick (3) comes back", s.choice == "set" and s.spec() == "3")
s.set_region("ALL")
check("ALL: every channel, one toolbar entry", s.spec() == "*" and len(s.toolbar_channel_values()) == 1)
try:
    s.set_region("XX")
    check("unknown region refused", False)
except ValueError:
    check("unknown region refused", True)
s.set_region("US")
try:
    s.set_channel("13")     # 13 is a 1 MHz channel; bandwidth is still 1 MHz here, so pick a 2 MHz one
    s.set_bandwidth("8")
    s.set_channel("6")
    check("a channel of another bandwidth refused", False)
except ValueError:
    check("a channel of another bandwidth refused", True)

print("ALL OK" if failures == 0 else "%d FAILED" % failures)
sys.exit(1 if failures else 0)
