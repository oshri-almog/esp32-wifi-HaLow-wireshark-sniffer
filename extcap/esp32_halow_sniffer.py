#!/usr/bin/env python3
"""Wireshark extcap plugin for the ESP32 Wi-Fi HaLow (802.11ah) sniffer.

Every board that is plugged in shows up in Wireshark's interface list, so you start a capture by
double-clicking it. The gear icon next to the interface sets the serial port, the regulatory region
and the S1G channels to scan, and the region/channels/dwell can also be changed while capturing from
View -> Interface Toolbars -> ESP32 Wi-Fi HaLow sniffer.

Wireshark calls this program like this:
    --extcap-interfaces                       list the boards (and declare the toolbar)
    --extcap-dlts     --extcap-interface ID   the link type the board sends
    --extcap-config   --extcap-interface ID   the settings behind the gear icon
    --capture --fifo PATH --extcap-interface ID [--port COM14] [--region EU] [--channels 1,5,9] [--dwell 1500]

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
CTRL_REGION, CTRL_CHANNELS, CTRL_DWELL, CTRL_APPLY, CTRL_STATUS = 0, 1, 2, 3, 4

# Control pipe commands
CMD_INITIALIZED, CMD_SET, CMD_ADD, CMD_REMOVE = 0, 1, 2, 3
CMD_ENABLE, CMD_DISABLE, CMD_STATUSBAR, CMD_INFO, CMD_WARNING, CMD_ERROR = 4, 5, 6, 7, 8, 9

LINKTYPE_IEEE802_11_RADIOTAP = 127

DEFAULT_REGION = ss.DEFAULT_REGION       # "US"
DEFAULT_CHANNELS = ""                     # empty = the region's default 8 MHz set (US 12/28/44)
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

# Ready-made channel lists for the toolbar and the settings dialog. The numbers are US S1G channels;
# other regions renumber, so these are offered as a convenience and the board keeps only what its
# region has. "" is the region's own default 8 MHz set.
PRESETS = [
    ("", "Default - the region's 8 MHz channels"),
    ("12,28,44", "US - the three 8 MHz channels (12, 28, 44)"),
    ("*", "Every channel of the region"),
]

# no { } in these regexes: Wireshark's extcap parser splits the reply on braces
CHANNELS_REGEX = r"^ *([Aa][Ll][Ll]|[Aa][Uu][Tt][Oo]|\*|[0-9]+ *(- *[0-9]+ *)?(, *[0-9]+ *(- *[0-9]+ *)?)*) *$"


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
    for p in find_boards():
        out("interface {value=%s}{display=%s}" % (board_id(p), board_label(p)))

    # The toolbar under View -> Interface Toolbars
    out("control {number=%d}{type=selector}{display=Region}"
        "{tooltip=Regulatory domain whose channel plan the numbers refer to; switches straight away}"
        % CTRL_REGION)
    out("control {number=%d}{type=string}{display=Channels}{validation=%s}"
        "{placeholder=12,28,44 or * or auto}"
        "{tooltip=S1G channel numbers of the region (12,28,44), '*' for all, or 'auto' for the "
        "default 8 MHz set}" % (CTRL_CHANNELS, CHANNELS_REGEX))
    out("control {number=%d}{type=string}{display=Dwell ms}{validation=^ *[0-9]+ *$}"
        "{tooltip=How long to stay on each channel before hopping to the next one}" % CTRL_DWELL)
    out("control {number=%d}{type=button}{display=Apply}"
        "{tooltip=Send the Channels and Dwell time to the board}" % CTRL_APPLY)
    out("control {number=%d}{type=string}{display=Status}{tooltip=What the board is doing}" % CTRL_STATUS)

    for code in ss.REGIONS:
        out("value {control=%d}{value=%s}{display=%s}%s"
            % (CTRL_REGION, code, REGION_LABELS.get(code, code),
               "{default=true}" if code == DEFAULT_REGION else ""))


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

    out("arg {number=2}{call=--channels}{display=Channels to scan}{type=string}{group=Scanning}"
        "{validation=%s}{default=%s}{placeholder=12,28,44 or * or auto}"
        "{tooltip=S1G channel numbers of the region (e.g. 12,28,44), '*' for every channel, or empty "
        "/'auto' for the region's default 8 MHz set. The board keeps only the numbers its region has.}"
        % (CHANNELS_REGEX, DEFAULT_CHANNELS))

    out("arg {number=3}{call=--dwell}{display=Dwell time (ms)}{type=integer}{range=%d,%d}"
        "{default=%d}{group=Scanning}"
        "{tooltip=Time spent on each channel. Ignored when only one channel is scanned.}"
        % (ss.DWELL_MIN, ss.DWELL_MAX, DEFAULT_DWELL))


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
                    break
                _sync, _pad, length, control, command = struct.unpack(">sBHBB", header)
                payload = self.fh_in.read(length - 2) if length > 2 else b""
            except (OSError, ValueError, struct.error):
                break
            try:
                self._handle(control, command, payload.decode("utf-8", "replace"))
            except Exception as e:  # never let the toolbar kill the capture
                self.status("error: %s" % e)
        self.running = False

    def _handle(self, control, command, value):
        if command == CMD_INITIALIZED:
            self.on_change("initialized", None)
        elif command == CMD_SET:
            if control == CTRL_REGION:
                self.on_change("region", value)            # a region switch applies straight away
            elif control == CTRL_CHANNELS:
                self.pending["channels"] = value           # typed text waits for Apply
            elif control == CTRL_DWELL:
                self.pending["dwell"] = value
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

def send_start(ser, state):
    """Send the handshake and begin a stream, returning the fresh nonce.

    MODE HALOW is accepted silently by the firmware (HaLow is the only radio); REGION is sent before
    the channels because a channel number is read against the active region. Write errors are not
    caught here: the caller treats a failed write as a disconnect and reopens.
    """
    nonce = secrets.token_hex(4).encode()
    ser.write(b"MODE HALOW\n")
    time.sleep(0.1)
    if state["region"]:
        ser.write(b"REGION %s\n" % state["region"].encode())
        time.sleep(0.1)
    spec = state["channels"] if state["channels"] else "0"   # "0" = the firmware's default set
    cmd = b"CHANNELS %s\n" % str(spec).encode()
    cmd += b"DWELL %d\n" % int(state["dwell"])
    cmd += b"START %d %s\n" % (time.time_ns() // 1000, nonce)
    ser.write(cmd)
    return nonce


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


def extcap_capture(interface, fifo_path, port, region, channels, dwell):
    if not port:
        sys.exit("No ESP32 found for interface %r. Plug the board in, or choose the serial port "
                 "in the interface settings (the gear icon)." % interface)

    control = ControlPipes(getattr(extcap_capture, "control_in", None),
                           getattr(extcap_capture, "control_out", None),
                           on_change=lambda k, v: settings_changed(k, v))
    state = {"serial": None, "region": region, "channels": channels, "dwell": dwell, "packets": 0}

    def settings_changed(key, value):
        if key == "initialized":
            control.status(describe())
            return
        ser = state["serial"]
        if ser is None:
            return
        try:
            if key == "region":
                code = ss.normalise_region(value)
                if code is None:
                    raise ValueError("%r is not a region code" % value)
                ser.write(b"REGION %s\n" % code.encode())
                state["region"] = code
            elif key == "channels":
                spec = ss.normalise_halow_channels(value)   # raises ValueError on nonsense
                ser.write(b"CHANNELS %s\n" % (spec or "0").encode())
                state["channels"] = spec
            elif key == "dwell":
                ms = int(value)
                if not ss.DWELL_MIN <= ms <= ss.DWELL_MAX:
                    raise ValueError("dwell must be between %d and %d ms" % (ss.DWELL_MIN, ss.DWELL_MAX))
                ser.write(b"DWELL %d\n" % ms)
                state["dwell"] = ms
        except ValueError as e:
            control.status("ignored: %s" % e)
            control.info_bar("ESP32 HaLow sniffer: %s" % e)
            return
        except OSError:
            return
        control.status(describe())

    def describe():
        chans = state["channels"] or "default 8 MHz set"
        return "%s | region %s | channels %s | %s ms | %d frames" % (
            port, state["region"] or "board default", chans, state["dwell"], state["packets"])

    control.start()

    ser = None
    scanner, framer = ss.MarkerScanner(), ss.PcapFramer()
    # Claiming the link type up front also stops the framer passing the board's own header on, which
    # would be a second header in the middle of the stream.
    framer.linktype = LINKTYPE_IEEE802_11_RADIOTAP
    synced, nonce, last_start, last_byte = False, None, 0.0, 0.0
    fifo = open(fifo_path, "wb")
    fifo.write(pcap_global_header(LINKTYPE_IEEE802_11_RADIOTAP))
    fifo.flush()
    try:
        while True:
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
                items, synced = feed(data, scanner, framer, synced, nonce)
                for item in items:
                    fifo.write(item)
                    state["packets"] = framer.records
                fifo.flush()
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
        region = ss.normalise_region(args.region) or ""
        try:
            channels = ss.normalise_halow_channels(args.channels)
        except ValueError as e:
            sys.exit("Channels: %s" % e)
        dwell = args.dwell if ss.DWELL_MIN <= args.dwell <= ss.DWELL_MAX else DEFAULT_DWELL
        extcap_capture.control_in = args.extcap_control_in
        extcap_capture.control_out = args.extcap_control_out
        extcap_capture(args.extcap_interface, args.fifo,
                       port_for_interface(args.extcap_interface, args.port),
                       region, channels, dwell)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(newline="\n")  # extcap replies are line based, never CRLF
    except Exception:
        pass
    sys.exit(main())
