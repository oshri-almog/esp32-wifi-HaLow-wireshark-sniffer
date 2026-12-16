"""The HaLow region and S1G channel parsing: what the host turns a spec into before sending it.

A channel NUMBER means nothing without a region (the US channel 1 and the EU channel 1 are different
frequencies), so the host sends the region and the numbers and lets the board resolve them. The host
only normalises: it upper-cases regions, expands ranges, keeps '*'/'all' and 'auto'/empty as the
board understands them, and refuses an out-of-range number. It deliberately does NOT know each
region's valid numbers - the board does that.

    python tests/test_halow_channels.py
"""
import importlib.util
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ss = _load("sniffer", os.path.join(REPO, "host", "sniffer.py"))

# (spec, expected string sent after CHANNELS)
CHANNELS_ACCEPT = [
    ("", ""),
    ("auto", ""),
    ("AUTO", ""),
    ("*", "*"),
    ("all", "*"),
    ("ALL", "*"),
    ("12", "12"),
    ("12,28,44", "12,28,44"),
    ("44,28,12", "44,28,12"),          # order is kept
    ("12,12,28", "12,28"),             # duplicates dropped
    ("1-5", "1,2,3,4,5"),              # ranges expanded
    ("1-3,28,44", "1,2,3,28,44"),
    (" 12 , 28 ", "12,28"),            # whitespace tolerated
]

CHANNELS_REJECT = ["0", "60", "100", "1-", "5-1", "x", "12,", "12,x"]

# (region in, normalised out)  - None means "unusable, caller should reject"
REGION_ACCEPT = [
    ("us", "US"), ("US", "US"), ("eu", "EU"), ("jp", "JP"), ("gb", "GB"),
    ("all", "ALL"), ("ALL", "ALL"), ("*", "ALL"),
    (" us ", "US"),
]
REGION_REJECT = ["u", "usa", "1", "", "u1"]


def main():
    failures = 0

    for spec, expected in CHANNELS_ACCEPT:
        got = ss.normalise_halow_channels(spec)
        if got == expected:
            print("PASS channels %-10r -> %r" % (spec, got))
        else:
            failures += 1
            print("FAIL channels %-10r -> %r, wanted %r" % (spec, got, expected))

    for spec in CHANNELS_REJECT:
        try:
            got = ss.normalise_halow_channels(spec)
            failures += 1
            print("FAIL channels %-10r -> %r, should have been refused" % (spec, got))
        except ValueError:
            print("PASS channels %-10r refused" % spec)

    for cc, expected in REGION_ACCEPT:
        got = ss.normalise_region(cc)
        if got == expected:
            print("PASS region   %-8r -> %r" % (cc, got))
        else:
            failures += 1
            print("FAIL region   %-8r -> %r, wanted %r" % (cc, got, expected))

    for cc in REGION_REJECT:
        got = ss.normalise_region(cc)
        if got is None:
            print("PASS region   %-8r refused" % cc)
        else:
            failures += 1
            print("FAIL region   %-8r -> %r, should have been refused" % (cc, got))

    print("ALL OK" if not failures else "%d FAILURES" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
