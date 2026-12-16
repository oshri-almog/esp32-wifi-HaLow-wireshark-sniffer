# Credits and prior art

The host helper, the Wireshark extcap, the tests and the documentation in this repository were
written for it. The firmware is a modification of Morse Micro's own example (see below). Nothing
here should be read as an endorsement by any of the projects or companies named; they are credited
because the work builds on theirs.

## Morse Micro and the MM-IoT-SDK

Wi-Fi HaLow (IEEE 802.11ah / S1G) capture on this hardware is only possible because of Morse
Micro's **MM-IoT-SDK** and their **MM6108** 802.11ah modem.

- **[`firmware/main/src/scan.c`](firmware/main/src/scan.c)** began as the MM-IoT-SDK `scan` example
  (Copyright Morse Micro, `SPDX-License-Identifier: Apache-2.0`) and keeps that licence header. It
  has been heavily modified here into a promiscuous **monitor**: a MONITOR (MON) virtual interface,
  a per-channel dwell scan to keep the receiver live, a runtime `REGION`/`CHANNELS`/`DWELL`/`START`
  host handshake, and a radiotap + libpcap stream over USB-Serial-JTAG.
- **morselib, mm_shims and mmregdb** are pulled from `$MMIOT_ROOT/framework` at build time
  (`firmware/main/idf_component.yml`); the **MM6108 firmware and BCF blobs** (`*.mbin`) are loaded
  from the SDK into the build. These are distributed by Morse Micro under the **Morse Micro Binary
  Distribution Licence**. They are **not** redistributed in this repository and are not covered by
  this repository's MIT licence. Obtain them yourself through Morse Micro's developer programme and
  build against them — see [BUILD-AND-TEST.md](BUILD-AND-TEST.md).

## Prior art

**ESP32-C5 Wireshark Sniffer — the sibling project
([esp32c5-wireshark-sniffer](https://github.com/oshri-almog/esp32c5-wireshark-sniffer)).**
This project reuses that one's approach of "let the board speak libpcap over USB and let Wireshark
do the rest", its host handshake (`<<START>>` marker + libpcap global header + radiotap records),
and the shape of its host helper and extcap. The firmware and the capture hardware are different:
this one is a Morse Micro MM6108 HaLow modem on an ESP32-S3 host, not an ESP32-C5 Wi-Fi radio.

**ESP32 packet sniffer for Wireshark — Abir Mojumder.**
The original "ESP32 writes PCAP to serial, Wireshark reads it" idea, by way of the sibling project.

**SerialShark — [@xdavidhu](https://github.com/xdavidhu).**
The idea of feeding Wireshark from a serial capture. [`host/sniffer.py`](host/sniffer.py) is an
independent implementation that speaks this firmware's handshake and manages Wireshark as a child
process.

## Standing on

- **Wireshark** and its [extcap interface](https://www.wireshark.org/docs/man-pages/extcap.html),
  which lets a board appear as a capture interface with its own settings. Wireshark's own radiotap
  and 802.11 dissectors decode the S1G frames — no HaLow-specific plugin is needed.
- **Espressif's ESP-IDF** and the ESP32-S3 USB-Serial-JTAG peripheral, which carries the stream.
- **radiotap**, for the per-frame channel, frequency and signal metadata.

Only capture traffic on networks and devices you own or are authorised to test.
