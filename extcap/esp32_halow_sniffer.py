#!/usr/bin/env python3
"""Wireshark extcap plugin for the ESP32 Wi-Fi HaLow (802.11ah) sniffer.

Every plugged-in board that can capture HaLow shows up in Wireshark's interface list, so you start a
capture by double-clicking it. Each board is asked "CAPS" first; one whose reply lists no "halow" radio,
or that does not answer (an ESP32-C5 or plain ESP32-S3 sniffer, say), is left out. A board whose port is
busy - being captured from - stays in. A HaLow board that has just been plugged in may need a few seconds
to boot before it answers; press F5 in Wireshark to look again.

The gear icon next to the interface sets the serial port, the regulatory region, the bandwidth and
the channels: a checklist of every region's channels, grouped region -> bandwidth, of which only the
ticks under the chosen region count (none ticked = every channel of the bandwidth). The channel table
comes from host/halow_regions.py, generated from the SDK's regulatory database by
tools/gen_halow_regions.py.

While capturing, the interface toolbar (shown by the ESP32-HaLow profile, or View -> Interface
Toolbars -> ESP32 Wi-Fi HaLow sniffer) switches region, bandwidth and channel straight away: the
Channel list offers every channel of the bandwidth, the channels ticked in the options, or one channel
to stay on. A toolbar is one choice per control - Wireshark has no checklist there.

Wireshark calls this program like this:
    --extcap-interfaces                       list the boards (and declare the toolbar)
    --extcap-dlts     --extcap-interface ID   the link type the board sends
    --extcap-config   --extcap-interface ID   the settings behind the gear icon
    --capture --fifo PATH --extcap-interface ID [--port COM14] [--region US] [--bandwidth 8|4|2|1|all]
              [--channels US:12,US:28] [--dwell 1500]
    (--channels also takes plain numbers, "1-9,12", which count for the region chosen)

HaLow is a single radio (unlike the ESP32-C5 sniffer's Wi-Fi/Zigbee/BLE), so each board offers one
interface. The frames are 802.11 S1G carried in radiotap (link type 127), which Wireshark's own
wlan dissector reads.
"""

import argparse
import os
import re
import secrets
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "host"))
import sniffer as ss  # noqa: E402  (MarkerScanner, PcapFramer, open_serial, close_serial, region/channel parsing)

try:
    from serial.tools import list_ports
except ImportError:
    sys.exit("pyserial is missing. Install it with:  pip install pyserial")

ESPRESSIF_USB_JTAG = (0x303A, 0x1001)

# Toolbar controls (numbers are what Wireshark sends back to us)
CTRL_REGION, CTRL_CHANNELS, CTRL_DWELL, CTRL_APPLY, CTRL_STATUS, CTRL_BANDWIDTH = 0, 1, 2, 3, 4, 5

# The bandwidth choices, for the settings dialog and the toolbar ("all" = every bandwidth)
BANDWIDTH_CHOICES = [("all", "All bandwidths"), ("1", "1 MHz"), ("2", "2 MHz"), ("4", "4 MHz"), ("8", "8 MHz")]
DEFAULT_BANDWIDTH = "8"   # the region's 8 MHz channels, the firmware's own default set

# Control pipe commands
CMD_INITIALIZED, CMD_SET, CMD_ADD, CMD_REMOVE = 0, 1, 2, 3
CMD_ENABLE, CMD_DISABLE, CMD_STATUSBAR, CMD_INFO, CMD_WARNING, CMD_ERROR = 4, 5, 6, 7, 8, 9

LINKTYPE_IEEE802_11_RADIOTAP = 127

DEFAULT_REGION = ss.DEFAULT_REGION       # "US"
DEFAULT_CHANNELS = ""                     # nothing ticked = every channel of the chosen bandwidth
DEFAULT_DWELL = ss.DEFAULT_DWELL          # 1500 ms

# What the region selector offers. "ALL" is the cross-region union (every domain's channels, by
# frequency), for monitoring when the plan is unknown.
REGION_LABELS = {
    "US": "United States (902-928 MHz)",
    "CA": "Canada",
    "AU": "Australia",
    "NZ": "New Zealand",
    "JP": "Japan",
    "KR": "South Korea",
    "EU": "Europe (863-868 MHz)",
    "GB": "United Kingdom",
    "IN": "India",
    "ALL": "All regions (cross-region union)",
}


def pcap_global_header(linktype):
    """The PCAP file header Wireshark expects before any packet. We send it ourselves the moment the
    capture starts, instead of waiting to pass on the one the board sends: Wireshark does not show a
    single packet from ANY interface until every interface in the capture has produced its header, so
    a board that is unplugged or slow to answer would otherwise hold up all the others."""
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)


def out(line):
    sys.stdout.write(line + "\n")


# ----------------------------------------------------------------------------------------------
# Finding the boards
# ----------------------------------------------------------------------------------------------

def natural_key(device):
    m = re.search(r"(\d+)$", device or "")
    return (device[:m.start()] if m else device, int(m.group(1)) if m else 0)


def find_boards():
    """Every ESP32 that is plugged in right now, in a stable order."""
    boards = [p for p in list_ports.comports() if (p.vid, p.pid) == ESPRESSIF_USB_JTAG]
    return sorted(boards, key=lambda p: natural_key(p.device))


CAPS_TIMEOUT_S = 1.2   # how long one board gets to answer CAPS; all boards are asked at once


def parse_caps(text):
    """The radios a board's "<<CAPS>> v=1 chip=... radios=a,b ..." reply lists, or None if there is no
    such reply in the text."""
    m = re.search(r"<<CAPS>>[^\n]*", text)
    if not m:
        return None
    radios = re.search(r"\bradios=(\S*)", m.group(0))
    return frozenset(r.strip().lower() for r in radios.group(1).split(",") if r.strip()) if radios else frozenset()


def probe_caps(device, timeout=CAPS_TIMEOUT_S):
    """Ask one board what it can capture. Returns its set of radios; an empty set when the port opened
    but no CAPS reply came (the HaLow firmware always answers, even mid-capture, so a silent board runs
    something else - typically an ESP32-C5/S3 sniffer left streaming, which answers CAPS only when
    idle); or None when the port could not be opened (busy, for example this Wireshark is capturing from
    it). The lines that reset an Espressif board are kept released (see open_serial)."""
    ser = None
    try:
        ser = ss.open_serial(device, 115200, False)
    except Exception:
        return None
    try:
        ser.reset_input_buffer()
        ser.write(b"CAPS\n")
        ser.flush()
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            buf += ser.read(ser.in_waiting or 1)
            text = buf.decode("latin-1")
            i = text.find("<<CAPS>>")
            if i >= 0 and "\n" in text[i:]:
                return parse_caps(text)
        return parse_caps(buf.decode("latin-1")) or frozenset()
    except Exception:
        return frozenset()   # opened, then failed mid-conversation: not a board that answered as ours
    finally:
        ss.close_serial(ser)


def is_halow_board(radios):
    """Offer a board whose CAPS reply lists "halow", or one whose port is busy (None): a board that is
    capturing never drops out of the list. A board that answered without halow, or not at all, is left
    out."""
    return radios is None or "halow" in radios


def find_halow_boards(probe=probe_caps):
    """The plugged-in boards that can capture HaLow. All of them are asked at the same time, so the
    whole check takes about CAPS_TIMEOUT_S however many boards there are."""
    boards = find_boards()
    radios = [None] * len(boards)

    def ask(i, device):
        try:
            radios[i] = probe(device)
        except Exception:
            pass   # stays None: "could not ask", and nothing reaches stderr, which Wireshark shows

    threads = [threading.Thread(target=ask, args=(i, p.device), daemon=True) for i, p in enumerate(boards)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(CAPS_TIMEOUT_S + 2)   # a probe that hangs past this counts as "could not ask"
    return [p for p, r in zip(boards, radios) if is_halow_board(r)]


def board_id(port_info):
    """A name for the board that survives it moving to another USB socket.

    Most boards report their MAC address as the USB serial number, which is perfect. The ones that
    report nothing useful fall back to the port name, and then they do move around.
    """
    serial = (port_info.serial_number or "").strip()
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", serial):
        return "esp32halow-" + serial.replace(":", "").replace("-", "").lower()
    return "esp32halow-" + (port_info.device or "unknown").lower()


def board_label(port_info):
    serial = (port_info.serial_number or "").strip()
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", serial):
        return "ESP32 Wi-Fi HaLow sniffer (%s, %s)" % (port_info.device, serial.upper())
    return "ESP32 Wi-Fi HaLow sniffer (%s)" % port_info.device


def port_for_interface(interface, explicit_port):
    """Work out which serial port to talk to. The port chosen in the settings dialog always wins."""
    if explicit_port:
        return explicit_port
    for p in find_boards():
        if board_id(p) == interface:
            return p.device
    # The board was unplugged, or moved and reports no serial number: fall back to the name it had.
    m = re.fullmatch(r"esp32halow-((?:com|tty|cu\.)\S+)", interface or "", re.IGNORECASE)
    if m:
        return m.group(1).upper() if m.group(1).lower().startswith("com") else m.group(1)
    return None


# ----------------------------------------------------------------------------------------------
# The four things Wireshark asks for
# ----------------------------------------------------------------------------------------------

def extcap_interfaces():
    out("extcap {version=1.0}{display=ESP32 Wi-Fi HaLow sniffer}"
        "{help=https://github.com/oshri-almog/esp32-wifi-HaLow-wireshark-sniffer}")
    for p in find_halow_boards():
        out("interface {value=%s}{display=%s}" % (board_id(p), board_label(p)))

    # The toolbar under View -> Interface Toolbars. Region, Bandwidth and Channel take effect as soon
    # as they are picked; the Channel list is refilled for the region and bandwidth in use.
    out("control {number=%d}{type=selector}{display=Region}"
        "{tooltip=Regulatory domain to scan; switches straight away}" % CTRL_REGION)
    out("control {number=%d}{type=selector}{display=Bandwidth}"
        "{tooltip=Scan only channels of this width; switches straight away}" % CTRL_BANDWIDTH)
    out("control {number=%d}{type=selector}{display=Channel}"
        "{tooltip=Hop over every channel of the bandwidth, go back to the channels ticked in the "
        "interface options, or stay on one channel}" % CTRL_CHANNELS)
    out("control {number=%d}{type=string}{display=Dwell ms}{validation=^ *[0-9]+ *$}"
        "{tooltip=How long to stay on each channel before hopping to the next one}" % CTRL_DWELL)
    out("control {number=%d}{type=button}{display=Apply dwell}"
        "{tooltip=Send the dwell time to the board}" % CTRL_APPLY)
    out("control {number=%d}{type=string}{display=Status}{tooltip=What the board is doing}" % CTRL_STATUS)

    for code in ss.REGIONS:
        out("value {control=%d}{value=%s}{display=%s}%s"
            % (CTRL_REGION, code, REGION_LABELS.get(code, code),
               "{default=true}" if code == DEFAULT_REGION else ""))
    for value, display in BANDWIDTH_CHOICES:
        out("value {control=%d}{value=%s}{display=%s}%s"
            % (CTRL_BANDWIDTH, value, display, "{default=true}" if value == DEFAULT_BANDWIDTH else ""))
    # refilled once a capture runs (see toolbar_channel_values)
    out("value {control=%d}{value=all}{display=All channels of the bandwidth}{default=true}" % CTRL_CHANNELS)


def extcap_dlts(interface):
    out("dlt {number=%d}{name=IEEE802_11_RADIOTAP}{display=802.11 plus radiotap header}"
        % LINKTYPE_IEEE802_11_RADIOTAP)


def extcap_config(interface):
    boards = find_boards()
    current = port_for_interface(interface, None)

    out("arg {number=0}{call=--port}{display=Serial port}{type=selector}{group=Board}"
        "{tooltip=The board to capture from. The list is refreshed every time this dialog opens.}")
    if not boards:
        out("value {arg=0}{value=}{display=no ESP32 found - plug one in and reopen this dialog}{default=true}")
    for p in boards:
        out("value {arg=0}{value=%s}{display=%s}%s"
            % (p.device, board_label(p), "{default=true}" if p.device == current else ""))

    out("arg {number=1}{call=--region}{display=Regulatory region}{type=selector}{group=Scanning}"
        "{tooltip=The domain whose S1G channel plan the numbers below refer to. A channel number "
        "means a different frequency in each region.}")
    for code in ss.REGIONS:
        out("value {arg=1}{value=%s}{display=%s}%s"
            % (code, REGION_LABELS.get(code, code), "{default=true}" if code == DEFAULT_REGION else ""))

    out("arg {number=2}{call=--bandwidth}{display=Bandwidth}{type=selector}{group=Scanning}"
        "{tooltip=Scan only channels of this width. With nothing ticked below, every channel of this "
        "width in the region is scanned. Does not apply to All regions.}")
    for value, display in BANDWIDTH_CHOICES:
        out("value {arg=2}{value=%s}{display=%s}%s"
            % (value, display, "{default=true}" if value == DEFAULT_BANDWIDTH else ""))

    # A checklist of every region's channels, grouped region -> bandwidth -> channel: Wireshark cannot
    # redraw a checklist when the region changes, so each region keeps its own branch and only the
    # ticks under the region chosen above are used. The region and bandwidth rows are headings only.
    out("arg {number=3}{call=--channels}{display=Channels}{type=multicheck}{group=Scanning}"
        "{tooltip=Tick channels under the region chosen above to scan only those (of the chosen "
        "bandwidth). Leave them all unticked to scan every channel of the bandwidth. Ticks under "
        "other regions are ignored.}")
    for code in ss.REGIONS:
        chans = ss.region_channels(code)
        if not chans:
            continue   # ALL: always every channel of every region
        out("value {arg=3}{value=%s}{display=%s}{enabled=false}" % (code, REGION_LABELS.get(code, code)))
        for bw in ss.BANDWIDTHS:
            of_bw = [c for c in chans if c[1] == bw]
            if not of_bw:
                continue
            node = "%s/%d" % (code, bw)
            out("value {arg=3}{value=%s}{display=%d MHz channels}{parent=%s}{enabled=false}"
                % (node, bw, code))
            for c in of_bw:
                out("value {arg=3}{value=%s:%d}{display=%s}{parent=%s}"
                    % (code, c[0], ss.channel_label(c), node))

    out("arg {number=4}{call=--dwell}{display=Dwell time (ms)}{type=integer}{range=%d,%d}"
        "{default=%d}{group=Scanning}"
        "{tooltip=Time spent on each channel. Ignored when only one channel is scanned.}"
        % (ss.DWELL_MIN, ss.DWELL_MAX, DEFAULT_DWELL))


def parse_channel_picks(value, region):
    """The --channels value as {region: [channel numbers]}.

    The checklist sends "US:12,US:28,EU:3" (heading rows like "US" or "US/8" are never ticked, and are
    skipped if they are). A plain list from older settings or the command line ("12,28,44", ranges
    allowed) counts for the capture's region; "*"/"all" and ""/"auto" mean nothing in particular.
    """
    picks = {}
    plain = []
    for token in (value or "").split(","):
        token = token.strip()
        m = re.fullmatch(r"([A-Za-z]{2}):(\d+)", token)
        if m:
            picks.setdefault(m.group(1).upper(), []).append(int(m.group(2)))
        elif token and not re.fullmatch(r"[A-Za-z]{2}(/\d+)?", token):
            plain.append(token)
    if plain:
        spec = ss.normalise_halow_channels(",".join(plain))   # ValueError on nonsense
        if spec not in ("", "*"):
            picks.setdefault(region, []).extend(int(n) for n in spec.split(","))
    return picks


# ----------------------------------------------------------------------------------------------
# The toolbar's control pipes
# ----------------------------------------------------------------------------------------------

class ControlPipes:
    """Reads what the user does in the toolbar, and writes back status text."""

    def __init__(self, in_path, out_path, on_change):
        self.on_change = on_change
        self.fh_in = open(in_path, "rb", 0) if in_path else None
        self.fh_out = open(out_path, "wb", 0) if out_path else None
        self.lock = threading.Lock()
        self.pending = {}
        self.running = True
        self.initialized = False   # set once Wireshark has replayed the toolbar (see _handle)
        # Wireshark closed its end of a control pipe: the capture is over. The capture loop checks
        # this, because a capture stuck reopening a busy port never writes to the fifo and so would
        # otherwise never notice, and would hold on to the board's port forever.
        self.gone = False

    def send(self, control, command, payload=b""):
        if self.fh_out is None:
            return
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        packet = struct.pack(">sBHBB", b"T", 0, len(payload) + 2, control, command) + payload
        try:
            with self.lock:
                self.fh_out.write(packet)
                self.fh_out.flush()
        except (OSError, ValueError):
            self.running = False
            self.gone = True

    def status(self, text):
        self.send(CTRL_STATUS, CMD_SET, text)

    def info_bar(self, text):
        self.send(CTRL_STATUS, CMD_STATUSBAR, text)

    def start(self):
        if self.fh_in is None:
            return
        threading.Thread(target=self._read_loop, daemon=True).start()

    def _read_loop(self):
        while self.running:
            try:
                header = self.fh_in.read(6)
                if not header or len(header) < 6:
                    self.gone = True       # end of file: Wireshark closed the pipe
                    break
                _sync, _pad, length, control, command = struct.unpack(">sBHBB", header)
                payload = self.fh_in.read(length - 2) if length > 2 else b""
            except (OSError, ValueError, struct.error):
                self.gone = True
                break
            try:
                self._handle(control, command, payload.decode("utf-8", "replace"))
            except Exception as e:  # never let the toolbar kill the capture
                self.status("error: %s" % e)
        self.running = False

    def set_selector(self, control, value):
        self.send(control, CMD_SET, value)

    def fill_selector(self, control, values):
        """Replace a toolbar selector's entries: [(value, display), ...]."""
        self.send(control, CMD_REMOVE, b"")              # an empty Remove clears the selector
        for value, display in values:
            self.send(control, CMD_ADD, "%s\x00%s" % (value, display))

    def enable(self, control, on):
        self.send(control, CMD_ENABLE if on else CMD_DISABLE)

    def _handle(self, control, command, value):
        if command == CMD_INITIALIZED:
            self.initialized = True
            self.on_change("initialized", None)
            return
        if not self.initialized:
            # Before "Initialized", Wireshark replays the toolbar as it was last left. The capture
            # starts with what the interface options say; the toolbar is set to match afterwards.
            return
        if command == CMD_SET:
            if control == CTRL_REGION:
                self.on_change("region", value)            # selectors apply straight away
            elif control == CTRL_BANDWIDTH:
                self.on_change("bandwidth", value)
            elif control == CTRL_CHANNELS:
                self.on_change("channel", value)
            elif control == CTRL_DWELL:
                self.pending["dwell"] = value              # typed text waits for Apply
            elif control == CTRL_APPLY:
                for key, val in list(self.pending.items()):
                    self.on_change(key, val)
                self.pending.clear()
        elif command == CMD_ADD and control == CTRL_APPLY:
            # a button press arrives as a "button pressed" event on some builds
            for key, val in list(self.pending.items()):
                self.on_change(key, val)
            self.pending.clear()


# ----------------------------------------------------------------------------------------------
# Capture
# ----------------------------------------------------------------------------------------------

class ScanScope:
    """What the board should scan: a region, a bandwidth (None = all) and a channel choice.

    choice is "all" (every channel of the bandwidth), "set" (the channels ticked for this region in
    the interface options) or one channel number (stay on it). The ticks are kept per region, so
    switching back to a region brings its ticks back.
    """

    def __init__(self, region, bandwidth, picks):
        self.region = region or DEFAULT_REGION
        self.bandwidth = bandwidth
        self.picks = {cc: list(nums) for cc, nums in (picks or {}).items()}
        self.choice = self._default_choice()

    def _default_choice(self):
        return "set" if self._ticked() else "all"

    def _ticked(self):
        """This region's ticks that exist at the current bandwidth."""
        have = {c[0] for c in ss.region_channels(self.region, self.bandwidth)}
        return [n for n in self.picks.get(self.region, []) if n in have]

    def spec(self):
        """The argument for CHANNELS."""
        if self.region == "ALL":
            return "*"
        if isinstance(self.choice, int):
            return str(self.choice)
        picked = self.picks.get(self.region, []) if self.choice == "set" else []
        return ss.resolve_channels(self.region, self.bandwidth, picked)[0]

    def set_region(self, value):
        code = ss.normalise_region(value)
        if code is None or (code != "ALL" and code not in ss.REGION_CHANNELS):
            raise ValueError("%r is not a region this board knows" % value)
        self.region = code
        self.choice = self._default_choice()

    def set_bandwidth(self, value):
        self.bandwidth = ss.normalise_bandwidth(value)
        self.choice = self._default_choice()

    def set_channel(self, value):
        value = (value or "").strip().lower()
        if value in ("", "all", "*"):
            self.choice = "all"
        elif value == "set":
            self.choice = "set" if self._ticked() else "all"
        elif value.isdigit() and int(value) in [c[0] for c in ss.region_channels(self.region, self.bandwidth)]:
            self.choice = int(value)
        else:
            raise ValueError("channel %r is not a %s channel of %s"
                             % (value, self.bandwidth_text(), self.region))

    def bandwidth_text(self):
        return "%d MHz" % self.bandwidth if self.bandwidth else "any-bandwidth"

    def toolbar_channel_values(self):
        """The Channel selector's entries for the region and bandwidth in use."""
        if self.region == "ALL":
            return [("all", "Every channel of every region")]
        values = [("all", "All %d MHz channels" % self.bandwidth if self.bandwidth else "All channels")]
        ticked = self._ticked()
        if ticked:
            values.append(("set", "Ticked in options: %s" % ",".join(map(str, ticked))))
        values += [(str(c[0]), ss.channel_label(c)) for c in ss.region_channels(self.region, self.bandwidth)]
        return values

    def choice_value(self):
        return str(self.choice)

    def describe(self):
        if self.region == "ALL":
            return "ALL regions, every channel"
        spec = self.spec()
        what = "every channel" if spec == "*" else "ch " + spec
        if spec != "*":
            # 4/8 MHz channels are scanned on the 2 MHz channels inside them (the chip's scan
            # cannot tune wider); say so, since that is the frequency the frames will carry
            subs = []
            for n in spec.split(","):
                for c in ss.scan_subchannels(self.region, int(n)):
                    if c[1] != self.bandwidth and str(c[0]) not in subs:
                        subs.append(str(c[0]))
            if subs:
                what += " via 2 MHz " + ",".join(subs) if len(subs) <= 8 else " via %d 2 MHz channels" % len(subs)
        return "%s %s, %s" % (self.region, self.bandwidth_text() if self.bandwidth else "all bandwidths", what)


def send_start(ser, state):
    """Send the handshake and begin a stream, returning the fresh nonce.

    MODE HALOW is accepted silently by the firmware (HaLow is the only radio); REGION is sent before
    the channels because a channel number is read against the active region. Write errors are not
    caught here: the caller treats a failed write as a disconnect and reopens.
    """
    nonce = secrets.token_hex(4).encode()
    scope = state["scope"]
    ser.write(b"MODE HALOW\n")
    time.sleep(0.1)
    ser.write(b"REGION %s\n" % scope.region.encode())
    time.sleep(0.1)
    cmd = b"CHANNELS %s\n" % scope.spec().encode()
    cmd += b"DWELL %d\n" % int(state["dwell"])
    cmd += b"START %d %s\n" % (time.time_ns() // 1000, nonce)
    ser.write(cmd)
    return nonce


STATUS_EVERY_S = 5.0   # how often the toolbar's status line (and its frame count) is refreshed

# How long a port that has not answered START yet is given before it is reopened. A board answers
# with its marker and PCAP header immediately, so this only has to outlast a reboot, not a quiet
# channel. It is never applied to a synced stream, where silence means nothing is on the air.
STALL_TIMEOUT = 6.0


def feed(data, scanner, framer, synced, nonce):
    """Find our start marker, then cut whole pcap records out (same two-step as host/sniffer.py)."""
    items = []
    while True:
        if not synced:
            data = scanner.feed(data, nonce)
            if data is None:
                return items, False
            synced = True
        items += framer.feed(data)
        if not framer.sync_lost:
            return items, True
        synced = False
        data = framer.resync()


def extcap_capture(interface, fifo_path, port, scope, dwell):
    if not port:
        sys.exit("No ESP32 found for interface %r. Plug the board in, or choose the serial port "
                 "in the interface settings (the gear icon)." % interface)

    control = ControlPipes(getattr(extcap_capture, "control_in", None),
                           getattr(extcap_capture, "control_out", None),
                           on_change=lambda k, v: settings_changed(k, v))
    state = {"serial": None, "scope": scope, "dwell": dwell, "packets": 0}

    def sync_toolbar(region=True, bandwidth=True):
        """Make the toolbar show what is being scanned, with the Channel list for it."""
        if region:
            control.set_selector(CTRL_REGION, scope.region)
        if bandwidth:
            control.set_selector(CTRL_BANDWIDTH, str(scope.bandwidth) if scope.bandwidth else "all")
        control.fill_selector(CTRL_CHANNELS, scope.toolbar_channel_values())
        control.set_selector(CTRL_CHANNELS, scope.choice_value())
        for ctrl in (CTRL_BANDWIDTH, CTRL_CHANNELS):   # neither applies to the cross-region sweep
            control.enable(ctrl, scope.region != "ALL")
        # Wireshark may report the selections we just made as if the user had made them; a refill
        # also passes through "first entry selected". Ignore selector reports for a moment, so the
        # board is not bounced between channel sets (each change restarts its radio).
        state["muted_until"] = time.monotonic() + 0.5

    def settings_changed(key, value):
        if key == "initialized":
            sync_toolbar()
            control.send(CTRL_DWELL, CMD_SET, str(state["dwell"]))
            control.status(describe())
            return
        try:
            if key in ("region", "bandwidth", "channel"):
                if time.monotonic() < state.get("muted_until", 0.0):
                    return
                before = (scope.region, scope.spec())
                if key == "region":
                    if value == scope.region:
                        return                      # the toolbar echoing what we just set
                    scope.set_region(value)
                elif key == "bandwidth":
                    if (ss.normalise_bandwidth(value) or None) == scope.bandwidth:
                        return
                    scope.set_bandwidth(value)
                else:
                    if value == scope.choice_value():
                        return
                    scope.set_channel(value)
                if key != "channel":
                    sync_toolbar(region=False, bandwidth=False)   # new Channel list for the new scope
                ser = state["serial"]
                if ser is not None and (scope.region, scope.spec()) != before:
                    if scope.region != before[0]:
                        ser.write(b"REGION %s\n" % scope.region.encode())   # before the numbers
                    ser.write(b"CHANNELS %s\n" % scope.spec().encode())
            elif key == "dwell":
                ms = int(value)
                if not ss.DWELL_MIN <= ms <= ss.DWELL_MAX:
                    raise ValueError("dwell must be between %d and %d ms" % (ss.DWELL_MIN, ss.DWELL_MAX))
                if state["serial"] is not None:
                    state["serial"].write(b"DWELL %d\n" % ms)
                state["dwell"] = ms
        except ValueError as e:
            control.status("ignored: %s" % e)
            control.info_bar("ESP32 HaLow sniffer: %s" % e)
            return
        except OSError:
            return   # the port just went away; the capture loop reopens it and resends everything
        control.status(describe())

    def describe():
        return "%s | %s | %s ms | %d frames" % (port, scope.describe(), state["dwell"], state["packets"])

    control.start()

    ser = None
    scanner, framer = ss.MarkerScanner(), ss.PcapFramer()
    # Claiming the link type up front also stops the framer passing the board's own header on, which
    # would be a second header in the middle of the stream.
    framer.linktype = LINKTYPE_IEEE802_11_RADIOTAP
    synced, nonce, last_start, last_byte = False, None, 0.0, 0.0
    last_status = 0.0
    fifo = open(fifo_path, "wb")
    fifo.write(pcap_global_header(LINKTYPE_IEEE802_11_RADIOTAP))
    fifo.flush()
    try:
        while not control.gone:
            try:
                if ser is None:
                    ser = ss.open_serial(port, 921600, reset=False)
                    state["serial"] = ser
                    control.status("%s opened" % port)
                    now = time.monotonic()
                    nonce, last_start, last_byte = send_start(ser, state), now, now
                data = ser.read(ser.in_waiting or 1)
                if data:
                    last_byte = time.monotonic()
                elif not synced and time.monotonic() - last_start > 2.0:
                    # Nothing yet: ask again. A write is also how a port whose board has rebooted
                    # gives itself away, which is why send_start() is inside this try.
                    nonce, last_start = send_start(ser, state), time.monotonic()
                if not synced and time.monotonic() - last_byte > STALL_TIMEOUT:
                    # A board that reboots takes its USB device with it, and Windows does not always
                    # fail the reads and writes that follow -- the handle can stay open and silent.
                    # Only before the stream has synced, though: a board answers START with its
                    # marker and header straight away, so silence before that means the port is no
                    # longer the board. Once synced, silence is just a quiet channel and expected.
                    raise OSError("no answer for %.0f s, reopening" % STALL_TIMEOUT)
            except (OSError, ValueError) as e:
                if ser is not None:
                    ss.close_serial(ser)
                    ser = state["serial"] = None
                    synced = False
                    framer.resync()
                    scanner.buf.clear()
                control.status("%s: %s" % (port, e))
                time.sleep(1)
                continue

            if data:
                was_synced = synced
                items, synced = feed(data, scanner, framer, synced, nonce)
                for item in items:
                    fifo.write(item)
                    state["packets"] = framer.records
                fifo.flush()
                # The toolbar's "Initialized" usually arrives before the port is open, so the status
                # line would stay at "COMx opened": say what is being scanned once the stream is up,
                # and keep the frame count current.
                now = time.monotonic()
                if synced and (not was_synced or now - last_status > STATUS_EVERY_S):
                    control.status(describe())
                    last_status = now
    except (BrokenPipeError, OSError):
        pass  # Wireshark stopped the capture and closed the pipe
    finally:
        control.running = False
        ss.close_serial(ser)
        try:
            fifo.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, add_help=False)
    ap.add_argument("--extcap-interfaces", action="store_true")
    ap.add_argument("--extcap-dlts", action="store_true")
    ap.add_argument("--extcap-config", action="store_true")
    ap.add_argument("--extcap-version", nargs="?", default=None)
    ap.add_argument("--extcap-interface")
    ap.add_argument("--extcap-reload-option")
    ap.add_argument("--capture", action="store_true")
    ap.add_argument("--fifo")
    ap.add_argument("--extcap-control-in")
    ap.add_argument("--extcap-control-out")
    ap.add_argument("--port")
    ap.add_argument("--region", default=DEFAULT_REGION)
    ap.add_argument("--channels", default=DEFAULT_CHANNELS)
    ap.add_argument("--bandwidth", default=DEFAULT_BANDWIDTH)
    ap.add_argument("--dwell", type=int, default=DEFAULT_DWELL)
    ap.add_argument("-h", "--help", action="store_true")
    args, _unknown = ap.parse_known_args()

    if args.help:
        ap.print_help()
        return 0
    if args.extcap_interfaces or args.extcap_version is not None:
        extcap_interfaces()
        return 0
    if args.extcap_dlts:
        extcap_dlts(args.extcap_interface)
        return 0
    if args.extcap_config:
        extcap_config(args.extcap_interface)
        return 0
    if args.capture:
        if not args.fifo:
            sys.exit("--capture needs --fifo")
        region = ss.normalise_region(args.region) or DEFAULT_REGION
        if region != "ALL" and region not in ss.REGION_CHANNELS:
            sys.exit("Region %r is not one of %s" % (args.region, ", ".join(ss.REGIONS)))
        try:
            bandwidth = ss.normalise_bandwidth(args.bandwidth)
            if (args.channels or "").strip().lower() in ("*", "all"):
                bandwidth = None          # older settings: "*" meant every channel of the region
            picks = parse_channel_picks(args.channels, region)
        except ValueError as e:
            sys.exit("Channels/bandwidth: %s" % e)
        dwell = args.dwell if ss.DWELL_MIN <= args.dwell <= ss.DWELL_MAX else DEFAULT_DWELL
        extcap_capture.control_in = args.extcap_control_in
        extcap_capture.control_out = args.extcap_control_out
        extcap_capture(args.extcap_interface, args.fifo,
                       port_for_interface(args.extcap_interface, args.port),
                       ScanScope(region, bandwidth, picks), dwell)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(newline="\n")  # extcap replies are line based, never CRLF
    except Exception:
        pass
    sys.exit(main())
