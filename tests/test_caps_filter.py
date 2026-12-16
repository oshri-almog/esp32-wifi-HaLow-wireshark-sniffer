"""Which boards the extcap offers: only those that can capture HaLow.

Each plugged-in ESP32 is asked "CAPS". A board whose reply lists no "halow" radio, or that opens but
does not answer (an ESP32-C5/S3 sniffer left streaming answers CAPS only when idle; the HaLow firmware
always answers, even mid-capture), is left out of Wireshark's interface list. A board whose port is
busy stays in, so a board that is capturing never drops out of the list. No hardware needed: the boards
and their replies are faked.

    python tests/test_caps_filter.py
"""
import importlib.util
import os
import sys
from types import SimpleNamespace

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "host"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ext = _load("esp32_halow_sniffer", os.path.join(REPO, "extcap", "esp32_halow_sniffer.py"))

failures = 0


def check(name, cond):
    global failures
    print("%s %s" % ("PASS" if cond else "FAIL", name))
    if not cond:
        failures += 1


# --- parse_caps: the reply line each firmware sends ---------------------------------------------
HALOW = "\n<<CAPS>> v=1 chip=esp32s3 radios=halow region=US regions=AU,CA,EU,GB,IN,JP,KR,NZ,US,ALL\n"
C5 = "\n<<CAPS>> v=1 chip=esp32c5 radios=wifi,ble,802154,its\n"
S3 = "\n<<CAPS>> v=1 chip=esp32s3 radios=wifi,ble\n"

check("HaLow monitor reply -> {halow}", ext.parse_caps(HALOW) == {"halow"})
check("C5 sniffer reply -> four radios, no halow", ext.parse_caps(C5) == {"wifi", "ble", "802154", "its"})
check("S3 sniffer reply -> wifi, ble", ext.parse_caps(S3) == {"wifi", "ble"})
check("reply after stream noise still found", ext.parse_caps("\x00\xff garbage" + HALOW) == {"halow"})
check("no reply -> None (unknown)", ext.parse_caps("Morse HaLow Monitor (Built ...)\n") is None)
check("empty -> None", ext.parse_caps("") is None)
check("CAPS line without radios -> empty set", ext.parse_caps("<<CAPS>> v=1 chip=esp32s3\n") == frozenset())
check("radios are case-insensitive", ext.parse_caps("<<CAPS>> v=1 radios=HaLow\n") == {"halow"})

# --- is_halow_board: the keep/drop rule ---------------------------------------------------------
check("keep: radios include halow", ext.is_halow_board(frozenset({"halow"})))
check("keep: port busy (None)", ext.is_halow_board(None))
check("drop: wifi/ble only", not ext.is_halow_board(frozenset({"wifi", "ble"})))
check("drop: answered with no radios, or did not answer (empty set)", not ext.is_halow_board(frozenset()))

# --- find_halow_boards: the whole filter, with fake ports and fake replies ----------------------
ports = [SimpleNamespace(device=d, serial_number=s) for d, s in [
    ("COM5", "28:84:85:9D:DD:60"),    # HaLow monitor
    ("COM11", "38:44:BE:A5:31:0C"),   # C5 sniffer
    ("COM15", "10:BD:A3:C8:7D:54"),   # S3 sniffer
    ("COM6", "38:44:BE:BF:C9:10"),    # C5 sniffer left streaming: port opens, no CAPS reply
    ("COM31", "68:EE:8F:61:D2:D8"),   # HaLow monitor, port busy (capturing)
]]
replies = {"COM5": ext.parse_caps(HALOW), "COM11": ext.parse_caps(C5), "COM15": ext.parse_caps(S3),
           "COM6": frozenset(), "COM31": None}
ext.find_boards = lambda: ports
kept = [p.device for p in ext.find_halow_boards(probe=lambda device: replies[device])]
check("offers the HaLow and busy boards; drops C5, S3 and the silent one (got %s)" % kept,
      kept == ["COM5", "COM31"])


def boom(device):
    raise RuntimeError("probe blew up")


try:
    kept = [p.device for p in ext.find_halow_boards(probe=lambda d: boom(d) if d == "COM5" else replies[d])]
    check("a probe that raises counts as 'could not ask', board kept (got %s)" % kept,
          kept == ["COM5", "COM31"])
except Exception as e:  # the thread swallows it; reaching here would be a bug
    check("a probe that raises does not break the listing (%s)" % e, False)

print("ALL OK" if failures == 0 else "%d FAILED" % failures)
sys.exit(1 if failures else 0)
