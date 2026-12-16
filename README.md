# ESP32 Wi-Fi HaLow Wireshark Sniffer

**A Morse Micro MM6108 (802.11ah / S1G) monitor on an ESP32-S3, as an ordinary Wireshark capture
interface — sub-GHz Wi-Fi HaLow, with a region and channel picker.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Host](https://img.shields.io/badge/host-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Modem](https://img.shields.io/badge/modem-Morse%20Micro%20MM6108-red)
![Board](https://img.shields.io/badge/board-ESP32--S3-red)
![Wireshark](https://img.shields.io/badge/Wireshark-4.2%2B-1679A7)

Turn a Morse Micro **MM6108** HaLow board into an 802.11ah sniffer that appears in Wireshark as an
ordinary capture interface. The board tunes the sub-GHz S1G channels of a regulatory region you
pick, captures the beacons, management and data frames it hears, and streams them to the host as
radiotap + libpcap over its USB port. Wireshark's own 802.11 dissector reads the S1G frames — no
HaLow-specific plugin needed.

This is the HaLow sibling of the
[ESP32-C5 Wireshark Sniffer](https://github.com/oshri-almog/esp32c5-wireshark-sniffer): the same
"board speaks libpcap, Wireshark does the rest" approach and the same host handshake, on different
hardware (a Morse Micro MM6108 modem on an ESP32-S3 host, instead of an ESP32-C5 Wi-Fi radio).

> **The firmware needs the Morse Micro MM-IoT-SDK, which is not in this repository.** The MM6108
> support (`morselib`, `mm_shims`, `mmregdb`) and the MM6108 firmware blobs are distributed by Morse
> Micro under their Binary Distribution Licence and cannot be redistributed here. You obtain the
> MM-IoT-SDK yourself and build against it. Because the built image statically links `morselib`,
> there is **no browser flasher** for this project — you flash the image you build, with esptool.
> See [BUILD-AND-TEST.md](BUILD-AND-TEST.md).

> **Status: tested on the air.** On 2026-12-16 a Heltec RC32 sniffer was tested against two
> HaLow routers (an RC32 access point and an RC32 station) on US channels at 1, 2, 4 and 8 MHz.
> On every setting the access point's beacons were heard on the exact channel and while hopping
> all channels of that width, with no bad FCS. Nothing from the AP was captured when the
> sniffer was set to a different channel. A Seeed XIAO ESP32-S3 board also captured live
> beacons in Wireshark. The live toolbar was used to switch region, bandwidth and channel
> during capture. Testing so far covers Windows hosts and the US region only; see
> [Known limitations](#known-limitations).

## Hardware

<p align="center">
  <img src="docs/images/heltec-rc32.jpg" alt="Two Heltec RC32 HaLow boards and a USB-A to USB-C adapter" width="420">
</p>

This project is developed and tested on the **[Heltec RC32](https://heltec.org/project/rc32/)**
(HT-HC32), an ESP32-S3 with a Morse Micro MM6108 HaLow radio in a small USB-C case. In the photo
the left board has its lid off (the RadioCore "Wireless Barebone System" label) and the right one
is closed; the adapter connects the board's USB-C port to a USB-A port on the PC.

## What it does

| | |
|---|---|
| **A HaLow interface in Wireshark** | The board shows up as *ESP32 Wi-Fi HaLow sniffer*; capture from it like any other interface. Only boards that report a HaLow radio (the `CAPS` reply) are listed, so other ESP32 sniffers plugged into the same PC stay out of the list. Frames arrive as radiotap (DLT 127), so Wireshark's 802.11 dissector names the addresses, SSIDs and S1G fields. |
| **Regulatory regions** | Pick US, CA, AU, NZ, JP, KR, EU, GB, IN, or *All regions*. A HaLow channel number means nothing without a region — the same number is a different frequency in each — so you choose the region first. *All regions* sweeps the cross-region union by frequency, for finding HaLow on an unknown plan. |
| **Bandwidth and channels, picked from a list** | In the interface options (the gear icon) choose a bandwidth (1, 2, 4, 8 MHz or all) and tick channels in a checklist grouped region → bandwidth, each shown with its centre frequency (US ch 28 = 916.0 MHz, 8 MHz). Leave them unticked to scan every channel of the bandwidth; only ticks under the chosen region count. The channel plan comes from the MM-IoT-SDK's regulatory database (`tools/gen_halow_regions.py` writes `host/halow_regions.py`). |
| **Live toolbar** | The *ESP32-HaLow* profile shows the HaLow interface toolbar: Region, Bandwidth and Channel switch the board straight away while capturing (Channel = every channel of the bandwidth, the ones ticked in the options, or one channel to stay on), and Dwell is sent with *Apply dwell*. A change cuts the current sweep short, so it shows within about a second. |
| **Radio metadata** | A radiotap header per frame: the sub-GHz centre frequency and the signal in dBm. |
| **Receive only** | The monitor interface never transmits. |

## Quick start

```bash
git clone <your-remote>/esp32-wifi-HaLow-wireshark-sniffer
cd esp32-wifi-HaLow-wireshark-sniffer
pip install -r requirements.txt
python extcap/install.py          # register the HaLow interface with Wireshark
```

Build and flash the firmware against your MM-IoT-SDK (full steps, with the environment variables and
the board pin maps, in [BUILD-AND-TEST.md](BUILD-AND-TEST.md)):

```bash
export MMIOT_ROOT=/path/to/mm-iot-esp32   # your MM-IoT-SDK checkout (the folder holding framework/)
cd firmware
idf.py set-target esp32s3
idf.py -p /dev/ttyACM0 flash                         # COM14 on Windows
```

Open Wireshark, press <kbd>F5</kbd>, and double-click the HaLow interface.

## What is in here

```
firmware/     ESP-IDF project: the MM6108 HaLow monitor (builds against the MM-IoT-SDK)
extcap/       the Wireshark plugin, and install.py which registers it
host/         sniffer.py, for captures from the command line
wireshark/    the Wireshark profile (columns, colours, filter buttons)
tests/        offline tests for the libpcap framing and resync
BUILD-AND-TEST.md   how to get the MM-IoT-SDK, build, flash and verify
```

There is deliberately no `docs/` browser flasher here (the sibling project has one): a browser
flasher would have to host the firmware image, and the image links `morselib`, which may not be
redistributed.

## Command line

Most people let Wireshark drive. For scripted captures:

```bash
python host/sniffer.py -p COM14                                 # open Wireshark on the board
python host/sniffer.py -p COM14 --region US -c 12,28,44 -d 1500 # region, channels, dwell (ms)
python host/sniffer.py -p COM14 --region US -w 2               # every 2 MHz channel of the region
python host/sniffer.py -p COM14 --region US -w 2 -c 18,26      # some of them (others are dropped, with a note)
python host/sniffer.py -p COM14 --region EU -c '*' --no-wireshark --duration 60 -f out.pcap
```

## Firmware protocol

The board speaks plain lines over its USB port — the same handshake as the sibling ESP32-C5 sniffer,
plus `REGION`:

| Command | |
|---|---|
| `START [<unix µs>\|0] [<nonce>]` | Begin a stream: the `<<START>>` marker line, then the libpcap global header (DLT 127), then records. |
| `REGION <cc>\|ALL` | The regulatory domain whose channel numbers the `CHANNELS` list refers to (`US`, `EU`, …, or `ALL` for the cross-region union). |
| `CHANNELS <spec>` | S1G channel numbers of the active region (`12,28,44`; `*`/`all` = every channel; empty/`auto` = the default 8 MHz set). |
| `DWELL <ms>` | Time on each channel, 50–10000 ms (default 1500). |
| `MODE HALOW` | Accepted and ignored — HaLow is the only radio. |
| `CAPS` (also `CAP`, `IDENTIFY`) | One-line reply `<<CAPS>> v=1 chip=<idf-target> radios=halow region=<cc> regions=<csv>,ALL`. |

Each record is a radiotap header (carrying the sub-GHz centre frequency and the signal) followed by
the raw S1G 802.11 frame. Build-time board options (the MM6108 pin map, the power-enable GPIO for
boards such as the Heltec RC32) are in `idf.py menuconfig` → *HaLow Monitor Board Options* and in
`firmware/sdkconfig.defaults.esp32s3`.

## Regions and channels

Wi-Fi HaLow uses the licence-exempt sub-GHz bands, which differ by country (902–928 MHz in the US,
863–868 MHz in much of Europe, and others elsewhere). A channel **number** is only meaningful inside
a region — the firmware resolves it against the active region's plan from the MM-IoT-SDK regulatory
database. Set the region to where you are, so the board stays on channels you are allowed to use.
*All regions* tunes the union of every region's channels by frequency; because it is receive only,
tuning a frequency outside your own domain is listen-only, but still check what you may receive
where you are.

## What Wireshark shows

Frames arrive as **radiotap (DLT 127)**, the same framing as ordinary Wi-Fi, so Wireshark decodes
the S1G frames with its built-in radiotap and 802.11 dissectors — devices by MAC, SSIDs, and the S1G
fields. The radiotap channel is the **primary** 1 or 2 MHz sub-channel the frame was received on, so
a station operating on an 8 MHz channel can show the narrow primary frequency rather than the full
8 MHz width; the true operating width is in the beacon's S1G Operation element.

## Requirements

- A **Morse Micro MM6108** HaLow board on an **ESP32-S3** host (e.g. the [Heltec RC32](https://heltec.org/project/rc32/) (HT-HC32), or a
  Seeed/Elecrow XIAO ESP32-S3 with a HaLow module), connected by its **native USB** port
  (VID `303A`, PID `1001`).
- A **sub-GHz antenna** for the board's band (a 2.4/5 GHz Wi-Fi antenna is the wrong size).
- The **Morse Micro MM-IoT-SDK** (to build the firmware) — see [BUILD-AND-TEST.md](BUILD-AND-TEST.md).
- **Wireshark** 4.2+.
- **Python** 3.8+ with `pyserial`.
- **ESP-IDF** to build the firmware (tested with v5.1.2).

On **Linux** the board appears as `/dev/ttyACM0`, and only members of the group that owns it may open
it (`dialout` on Debian/Ubuntu/Fedora, `uucp` on Arch): `sudo usermod -aG dialout $USER`, then log
out and back in.

## Known limitations

- **Tested on Windows and the US region only.** Linux and macOS hosts and the other regions are
  expected to work the same way but have not been tried against live HaLow traffic.
- **4 and 8 MHz channels are scanned through their 2 MHz channels.** The chip's scan only tunes
  1 and 2 MHz channels (the SDK drops wider ones), so the firmware scans a wide channel as the
  2 MHz channels inside it: US 8 MHz ch 44 (920-928 MHz) is 2 MHz 38/42/46/50, and frames show
  the frequency of the 2 MHz channel they were heard on (an AP's primary, e.g. 923 MHz). That is
  where a wide network's beacons, management and control frames are; data sent as full 4/8 MHz
  PPDUs is not received. The toolbar status line names the 2 MHz channels being scanned.
- **One channel at a time.** The modem dwells on each channel of the scan set in turn; hopping trades
  coverage for completeness.
- **Receive only.** The MONITOR interface never transmits; it decodes 802.11ah and nothing else on
  the band (not LoRa, sub-GHz Zigbee or other ISM links).
- **Throughput.** USB-Serial-JTAG manages a few hundred kB/s; on a busy channel the firmware drops
  whole records rather than block, so the stream stays valid.

## Licence and credits

MIT for this repository's own code — see [LICENSE](LICENSE). The firmware
(`firmware/main/src/scan.c`) is derived from Morse Micro's MM-IoT-SDK example and stays Apache-2.0,
and building it needs the MM-IoT-SDK (`morselib` and the MM6108 blobs), which Morse Micro distributes
under their Binary Distribution Licence and which is **not** included here. Prior art and the full
attribution are in [CREDITS.md](CREDITS.md).

Only capture traffic on networks and devices you own or are authorised to test.
