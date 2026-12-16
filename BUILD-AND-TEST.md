# Build and test

How to build the HaLow monitor firmware against the Morse Micro MM-IoT-SDK, flash it, and verify the
capture path end to end. The firmware source is in this repository; the Morse Micro parts it links
are not (see [the licence note](#the-morse-micro-parts-are-not-in-this-repository)).

## Prerequisites

- **ESP-IDF** (tested with **v5.1.2**), installed and exported (`. $IDF_PATH/export.sh`, or `export.bat` on Windows).
- **The Morse Micro MM-IoT-SDK** for ESP32 (the `mm-iot-esp32` package), from Morse Micro's
  developer programme. It provides `framework/morselib`, `framework/mm_shims`,
  `framework/src/mmregdb` and the MM6108 firmware/BCF blobs (`mm6108.mbin`, `bcf_*.mbin`).
- **Python 3.8+** with `pyserial` (`pip install -r requirements.txt`).
- **Wireshark 4.2+** (to view captures; the command-line helper can write a pcap without it).
- A **Morse Micro MM6108** board on an **ESP32-S3** host, with a **sub-GHz antenna** fitted.

## The Morse Micro parts are not in this repository

`morselib`, `mm_shims`, `mmregdb` and the `*.mbin` blobs are distributed under the **Morse Micro
Binary Distribution Licence** and are **not** redistributed here. `firmware/main/idf_component.yml`
references them by path under `$MMIOT_ROOT/framework`, so the build pulls them from your own SDK
checkout. Never commit any of them, or any built `*.bin`/`*.mbin` (the `.gitignore` already blocks
them — an image statically links `morselib`).

> **Important — the capture tap needs a patched `morselib`.** The monitor works by providing a
> strong definition of `halow_mon_tap()` (bottom of `scan.c`), which `morselib` calls from its RX
> path (`skbq.c: morse_skbq_process_rx`) as a **weak** hook. **Stock `morselib` does not contain
> that weak call**, so against an unmodified SDK the board boots and answers `CAPS`/`START` but
> **captures nothing** (zero records). Build against a `morselib` that carries the weak-hook patch —
> use the same MM-IoT-SDK checkout the reference development tree was built against (ask for its
> path), or add the one-line weak `halow_mon_tap(...)` call to `morse_skbq_process_rx` yourself. This
> is the single most likely reason a fresh build captures no frames.

## 1. Point the build at your MM-IoT-SDK

Set `MMIOT_ROOT` to the **top-level** directory of your MM-IoT-SDK checkout (`mm-iot-esp32`, the
folder that *contains* `framework`) — `firmware/main/idf_component.yml` appends `/framework/...`
itself, so pointing it at `framework` makes the build look for `framework/framework`. The root
`firmware/CMakeLists.txt` fails fast with a clear message if it is unset.

```bash
export MMIOT_ROOT=/path/to/mm-iot-esp32      # Linux/macOS
# Windows (PowerShell):  $env:MMIOT_ROOT = "C:\path\to\mm-iot-esp32"
```

## 2. Build

The firmware requires a default regulatory region to be chosen at **compile time** — `scan.c` has a
`#error` if `COUNTRY_CODE` is undefined, and the root `CMakeLists.txt` turns a `-DCOUNTRY_CODE=<cc>`
cmake flag into that define. (It is only the *default*; the host can switch regions at runtime with
`REGION`.) Pick any region in the SDK regdb — `US`, `CA`, `AU`, `NZ`, `JP`, `KR`, `EU`, `GB`, `IN`.

```bash
cd firmware
idf.py set-target esp32s3
idf.py -DCOUNTRY_CODE=US build
```

Board options (`idf.py menuconfig` → **HaLow Monitor Board Options**, or in
`sdkconfig.defaults.esp32s3`):

- **MM6108 SPI pin map** — the defaults in `sdkconfig.defaults.esp32s3` are the Seeed/Elecrow **XIAO
  ESP32-S3 + HaLow** pinout. Adjust `CONFIG_MM_SPI_*`, `CONFIG_MM_RESET_N`, etc. for another carrier.
- **Power-enable GPIO** (`CONFIG_HALOW_LDO_GPIO`) — set this to the LDO-enable GPIO on boards (e.g.
  Heltec HT-HC32 / RC32) that gate power to the module; leave at `-1` on always-powered boards (XIAO).
- **MM6108 firmware/BCF** — `CONFIG_MM_FW_FILE` / `CONFIG_MM_BCF_FILE` name the `.mbin` blobs the
  build takes from the SDK; match them to your board's module.

## 3. Flash

```bash
idf.py -DCOUNTRY_CODE=US -p /dev/ttyACM0 flash        # COM14 on Windows
```

or with esptool and a merged image you built yourself (there is no browser flasher for this project —
the image links `morselib` and may not be hosted):

```bash
idf.py -DCOUNTRY_CODE=US merge-bin -o halow-monitor-merged.bin
python -m esptool --chip esp32s3 -p /dev/ttyACM0 write_flash 0x0 halow-monitor-merged.bin
```

## 4. Register the Wireshark interface

```bash
pip install -r requirements.txt
python extcap/install.py
```

Open Wireshark, press <kbd>F5</kbd>, and the *ESP32 Wi-Fi HaLow sniffer* interface should appear.
In the interface options (gear icon) pick the region and bandwidth, tick channels if you want only
some (none ticked = every channel of the bandwidth), then capture. The installer also turns on the
HaLow interface toolbar in the *ESP32-HaLow* profile (close Wireshark first: it rewrites the profile's
`recent` file on exit); elsewhere use View → Interface Toolbars → ESP32 Wi-Fi HaLow sniffer.

## 5. Verify the capture path

Work up from the board, so a failure is easy to localise:

1. **The board boots and identifies itself.** Open the port in a serial monitor at any baud (native
   USB-Serial-JTAG): on reset it prints `Morse HaLow Monitor (Built …)`. Send `CAPS` and it should
   answer one line `<<CAPS>> v=1 chip=esp32s3 radios=halow region=US regions=…,ALL`.
2. **Records reach the host (no Wireshark yet).** This isolates the firmware + host helper from
   Wireshark:
   ```bash
   python host/sniffer.py -p /dev/ttyACM0 --region US -c 12,28,44 --no-wireshark --duration 30 -f halow.pcap
   ```
   With a HaLow AP or station nearby, `halow.pcap` should contain frames. No traffic? Confirm the
   antenna, the region, and that a HaLow device is actually transmitting on those channels.
3. **Wireshark shows them.** Open the interface in Wireshark (or `host/sniffer.py -p … --region US`).
   Frames should decode as 802.11 (S1G) over radiotap. Check the per-frame frequency and signal.
4. **Offline framing tests** (no hardware):
   ```bash
   python tests/test_pcap_framing.py
   python tests/test_halow_channels.py
   python tests/test_control_pipe.py
   python tests/test_caps_filter.py
   python tests/test_scan_scope.py
   ```

## 6. What to confirm on hardware

- The `MODE HALOW` / `REGION` / `CHANNELS` / `DWELL` / `START` send order and that a runtime region
  or channel change re-tunes cleanly (the firmware reboots the transceiver between sweeps).
- That the extcap's region, bandwidth and ticked channels map to the right `REGION`/`CHANNELS` lines,
  and that the toolbar's Region/Bandwidth/Channel switch the board within about a second (the status
  line shows what is being scanned; the radiotap frequency should follow).
- After an MM-IoT-SDK update, regenerate the channel table and check the diff:
  `MMIOT_ROOT=… python tools/gen_halow_regions.py`.
- The radiotap frequency against the expected S1G centre frequency for the chosen channel.
- A 4/8 MHz channel is scanned on the 2 MHz channels inside it (US 44 -> 921/923/925/927 MHz),
  so frames show a 2 MHz frequency inside the chosen channel - the AP's primary for its beacons.
  The beacon's S1G Operation element carries the operating width if you want to confirm it.

## Reference

A working (if messy) development tree for this firmware already exists on the build machine and can
be consulted for a known-good `sdkconfig`, flash logs and capture samples — ask for its path if you
need it. Do not copy its built binaries or any `.mbin` into this repository.
