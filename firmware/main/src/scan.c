/*
 * Copyright 2022-2023 Morse Micro
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Example application to demonstrate using the MMWLAN scan subsystem.
 *
 * @note It is assumed that you have followed the steps in the @ref GETTING_STARTED guide and are
 * therefore familiar with how to build, flash, and monitor an application using the MM-IoT-SDK
 * framework.
 */

#include <string.h>
#include <strings.h>
#include "mmhal_os.h"
#include "mmosal.h"
#include "mmwlan.h"
#include "mmregdb.h"

/* Set to 1 once we are streaming binary pcap to the host; silences all text output. */
static volatile int g_stream = 0;

/* ---- Multi-channel scan configuration ----------------------------------------------
 * The host (Kismet Remote app) selects which S1G channels to scan:
 *   CHANNELS <n>[,<n>...]   comma-separated S1G channel numbers (of the active region);
 *                           "*"/"all" = every channel of the region; "auto"/empty = the
 *                           default 8 MHz set.
 *   REGION <cc>|ALL         the regulatory domain whose plan the numbers refer to (ALL = the
 *                           cross-region union, scanned by frequency via CHANNELS *).
 *   DWELL <ms>              per-channel dwell time.
 *   CAPS                    one-line reply of what this board can do (radios, region, regions).
 * US S1G channel numbers are unique across bandwidths (8 MHz: 12/28/44; 4 MHz:
 * 8/16/24/32/40/48; 2 MHz: even 2..50; 1 MHz: odd 1..51), so a bare number encodes its
 * bandwidth. Default (no CHANNELS) = the three 8 MHz channels 12/28/44.
 *
 * command_task only PARSES these into g_req_* and raises g_reconfig_pending; it never
 * touches the radio. The scan loop in app_main owns the transceiver and applies the
 * change between scans (shutdown -> set_channel_list -> boot -> re-create MON vif),
 * because the SDK requires the channel list to be set while the transceiver is inactive
 * (mmwlan.h: "Channel list must be set before booting the transceiver"). */
#define MON_MAX_CHANNELS 48
#define MON_MAX_UNION    96      /* cross-region union fits in here (89 distinct channels today) */
static const struct mmwlan_s1g_channel_list *g_full_list;        /* active region's plan (or the union) */
static struct mmwlan_s1g_channel        g_active_chans[MON_MAX_UNION];     /* current scan-set storage */
static struct mmwlan_s1g_channel_list   g_active_list;           /* .channels -> g_active_chans */
static volatile uint16_t g_dwell_ms = 1500;                      /* per-channel dwell (ms) */
static uint8_t  g_req_nums[MON_MAX_CHANNELS];                    /* requested S1G chan numbers */
static volatile unsigned g_req_count;                            /* 0 = use the default set */
static volatile int g_req_all;                                   /* 1 = every channel of the active region */
static volatile int g_reconfig_pending;                          /* command_task -> scan loop */
static struct mmosal_mutex *g_cfg_mutex;                         /* guards g_req_nums/g_req_count/g_req_region */

/* ---- Regulatory region selection -------------------------------------------------
 * The SDK regdb (mmregdb.c) holds one S1G channel plan per domain (US, CA, AU, NZ, JP,
 * KR, EU, GB, IN); the plans differ in which channel numbers, centre frequencies and
 * bandwidths exist. The host (Kismet Remote app) selects one with:
 *   REGION <cc>    switch to that domain's plan (e.g. REGION EU).
 *   REGION ALL     a cross-region union of every domain's distinct (centre-freq, bw)
 *                  channels, for monitoring across regions.
 * This is receive only: the MON vif never transmits, so tuning a frequency outside the
 * local domain is listen-only. A channel NUMBER is unique only within a domain (domains
 * reuse numbers for different frequencies), so under a specific region the host sends
 * CHANNELS <numbers>; under ALL (numbers collide) it sends CHANNELS * (every channel).
 * command_task only parses REGION into g_req_region and raises g_region_pending; the scan
 * loop applies it (re-lookup -> set_channel_list -> boot), like a channel change. */
static char g_region[3]     = COUNTRY_CODE;     /* active domain code, or "*" for ALL (the union) */
static char g_req_region[3] = COUNTRY_CODE;     /* requested (command_task -> scan loop) */
static volatile int g_region_pending;
static volatile int g_retuning;   /* scan loop is applying a REGION/CHANNELS change */
static struct mmwlan_s1g_channel        g_union_chans[MON_MAX_UNION];  /* built once, lazily */
static struct mmwlan_s1g_channel_list   g_union_list;                  /* .num_channels 0 until built */

// #define COUNTRY_CODE "AU"
#ifndef COUNTRY_CODE
#error COUNTRY_CODE must be defined to the appropriate 2 character country code. \
       See mmregdb.c for valid options.
#endif

/*
 * If ASNI_ESCAPE_ENABLED is non-zero (the default) then ANSI escape characters will be used to
 *  format the log output.
 */
#if !(defined(ASNI_ESCAPE_ENABLED) && ASNI_ESCAPE_ENABLED == 0)
/** ANSI escape sequence for bold text. */
#define ANSI_BOLD  "\x1b[1m"
/** ANSI escape sequence to reset font. */
#define ANSI_RESET "\x1b[0m"
#else
/** ANSI escape sequence for bold text (disabled so no-op). */
#define ANSI_BOLD  ""
/** ANSI escape sequence to reset font (disabled so no-op). */
#define ANSI_RESET ""
#endif

/** Length of string representation of a MAC address (i.e., "XX:XX:XX:XX:XX:XX")
 * including null terminator. */
#define MAC_ADDR_STR_LEN    (18)

/** Number of results found. */
static int num_scan_results;

/** Enumeration of Authentication Key Management (AKM) Suite OUIs as BE32 integers. */
enum akm_suite_oui
{
    /** Open (no security) */
    AKM_SUITE_NONE = 0,
    /** Pre-shared key (WFA OUI) */
    AKM_SUITE_PSK = 0x506f9a02,
    /** Simultaneous Authentication of Equals (SAE) */
    AKM_SUITE_SAE = 0x000fac08,
    /** OWE */
    AKM_SUITE_OWE = 0x000fac12,
    /** Another suite not in this enum */
    AKM_SUITE_OTHER = 1,
};

/**
 * Get the name of the given AKM Suite as a string.
 *
 * @param akm_suite_oui     The OUI of the AKM suite as a big endian integer.
 *
 * @returns the string representation.
 */
const char *akm_suite_to_string(uint32_t akm_suite_oui)
{
    switch (akm_suite_oui)
    {
    case AKM_SUITE_NONE:
        return "None";

    case AKM_SUITE_PSK:
        return "PSK";

    case AKM_SUITE_SAE:
        return "SAE";

    case AKM_SUITE_OWE:
        return "OWE";

    default:
        return "Other";
    }
}


/** Maximum number of pairwise cipher suites our parser will process. */
#define RSN_INFORMATION_MAX_PAIRWISE_CIPHER_SUITES  (2)

/** Maximum number of AKM suites our parser will process. */
#define RSN_INFORMATION_MAX_AKM_SUITES  (2)


/**
 * Data structure to represent information extracted from an RSN information element.
 *
 * All integers in host order.
 */
struct rsn_information
{
    /** The group cipher suite OUI. */
    uint32_t group_cipher_suite;
    /** Pairwise cipher suite OUIs. Count given by @c num_pairwise_cipher_suites. */
    uint32_t pairwise_cipher_suites[RSN_INFORMATION_MAX_PAIRWISE_CIPHER_SUITES];
    /** AKM suite OUIs. Count given by @c num_akm_suites. */
    uint32_t akm_suites[RSN_INFORMATION_MAX_AKM_SUITES];
    /** Number of pairwise cipher suites in @c pairwise_cipher_suites. */
    uint16_t num_pairwise_cipher_suites;
    /** Number of AKM suites in @c akm_suites. */
    uint16_t num_akm_suites;
    /** Version number of the RSN IE. */
    uint16_t version;
    /** RSN Capabilities field of the RSN IE (in host order). */
    uint16_t rsn_capabilities;
};


/** Tag number of the RSN information element, in which we can find security details of the AP. */
#define RSN_INFORMATION_IE_TYPE (48)

/**
 * Search through the given list of information elements to find the RSN IE then parse it
 * to extract relevant information into an instance of @ref rsn_information.
 *
 * @param[in] ies       Buffer containing the information elements.
 * @param[in] ies_len   Length of @p ies
 * @param[out] output   Pointer to an instance of @ref rsn_information to receive output.
 *
 * @returns -1 on parse error, 0 if the RSN IE was not found, 1 if the RSN IE was found.
 */
static int parse_rsn_information(const uint8_t *ies, unsigned ies_len,
                                 struct rsn_information *output)
{
    size_t offset = 0;
    memset(output, 0, sizeof(*output));

    while (offset < ies_len)
    {
        uint8_t type = ies[offset++];
        uint8_t length = ies[offset++];

        if (type == RSN_INFORMATION_IE_TYPE)
        {
            uint16_t num_pairwise_cipher_suites;
            uint16_t num_akm_suites;
            uint16_t ii;


            if (offset + length > ies_len)
            {
                printf("*WRN* RSN IE extends past end of IEs\n");
                return -1;
            }

            if (length < 8)
            {
                printf("*WRN* RSN IE too short\n");
                return -1;
            }

            /* Skip version field */
            output->version = ies[offset] | ies[offset+1] << 8;
            offset += 2;
            length -= 2;

            output->group_cipher_suite =
                ies[offset] << 24 | ies[offset+1] << 16 | ies[offset+2] << 8 | ies[offset+3];
            offset += 4;
            length -= 4;

            num_pairwise_cipher_suites = ies[offset] | ies[offset+1] << 8;
            offset += 2;
            length -= 2;

            output->num_pairwise_cipher_suites = num_pairwise_cipher_suites;
            if (num_pairwise_cipher_suites > RSN_INFORMATION_MAX_PAIRWISE_CIPHER_SUITES)
            {
                output->num_pairwise_cipher_suites = RSN_INFORMATION_MAX_PAIRWISE_CIPHER_SUITES;
            }

            if (length < 4 * num_pairwise_cipher_suites + 2)
            {
                printf("*WRN* RSN IE too short\n");
                return -1;
            }

            for (ii = 0; ii < num_pairwise_cipher_suites; ii++)
            {
                if (ii < output->num_pairwise_cipher_suites)
                {
                    output->pairwise_cipher_suites[ii] =
                        ies[offset] << 24 | ies[offset+1] << 16 |
                        ies[offset+2] << 8 | ies[offset+3];
                }
                offset += 4;
                length -= 4;
            }

            num_akm_suites = ies[offset] | ies[offset+1] << 8;
            offset += 2;
            length -= 2;

            output->num_akm_suites = num_akm_suites;
            if (num_akm_suites > RSN_INFORMATION_MAX_AKM_SUITES)
            {
                output->num_akm_suites = RSN_INFORMATION_MAX_AKM_SUITES;
            }

            if (length < 4 * num_akm_suites + 2)
            {
                printf("*WRN* RSN IE too short\n");
                return -1;
            }

            for (ii = 0; ii < num_akm_suites; ii++)
            {
                if (ii < output->num_akm_suites)
                {
                    output->akm_suites[ii] =
                        ies[offset] << 24 | ies[offset+1] << 16 |
                        ies[offset+2] << 8 | ies[offset+3];
                }
                offset += 4;
                length -= 4;
            }

            output->rsn_capabilities = ies[offset] | ies[offset+1] << 8;
            return 1;
        }

        offset += length;
    }

    /* No RSE IE found; implies open security. */
    return 0;
}


/**
 * Scan rx callback.
 *
 * @param result        Pointer to the scan result.
 * @param arg           Opaque argument.
 */
static void scan_rx_callback(const struct mmwlan_scan_result *result, void *arg)
{
    (void)(arg);
    char bssid_str[MAC_ADDR_STR_LEN];
    char ssid_str[MMWLAN_SSID_MAXLEN];
    int ret;
    struct rsn_information rsn_info;

    num_scan_results++;
    if (g_stream) return;   /* no text while streaming binary pcap */
    snprintf(bssid_str, MAC_ADDR_STR_LEN, "%02x:%02x:%02x:%02x:%02x:%02x",
             result->bssid[0], result->bssid[1], result->bssid[2], result->bssid[3],
             result->bssid[4], result->bssid[5]);
    snprintf(ssid_str, (result->ssid_len+1), "%s", result->ssid);

    printf(ANSI_BOLD "%2d. %s" ANSI_RESET "\n", num_scan_results, ssid_str);
    printf("    Operating BW: %u MHz\n",  result->op_bw_mhz);
    printf("    BSSID: %s\n", bssid_str);
    printf("    RSSI: %3d dBm\n", result->rssi);
    printf("    Noise: %3d dBm\n", result->noise_dbm);
    printf("    Beacon Interval(TUs): %u\n", result->beacon_interval);
    printf("    Capability Info: 0x%04x\n", result->capability_info);

    ret = parse_rsn_information(result->ies, result->ies_len, &rsn_info);
    if (ret < 0)
    {
        printf("    Invalid probe response\n");
    }
    else if (rsn_info.num_akm_suites == 0)
    {
        printf("    Security: None\n");
    }
    else if (ret > 0)
    {
        unsigned ii;
        printf("    Security:");
        for (ii = 0; ii < rsn_info.num_akm_suites; ii++)
        {
            printf(" %s", akm_suite_to_string(rsn_info.akm_suites[ii]));
        }
        printf("\n");
    }
}

/**
 * Scan complete callback.
 *
 * @param state         Scan complete status.
 * @param arg           Opaque argument.
 */
static volatile int g_scan_done = 0;

static void scan_complete_callback(enum mmwlan_scan_state state, void *arg)
{
    (void)(state);
    (void)(arg);
    g_scan_done = 1;        /* app_main re-issues the long-dwell park scan if it ever ends */
    if (g_stream) return;   /* no text while streaming binary pcap */
    printf("Scanning completed.\n");
}

void app_print_version_info(void)
{
    enum mmwlan_status status;
    struct mmwlan_version version = {0};
    struct mmwlan_bcf_metadata bcf_metadata = {0};

    printf("-----------------------------------\n");

    printf("  HW Version:              %s\n", CONFIG_IDF_TARGET);
    status = mmwlan_get_bcf_metadata(&bcf_metadata);
    if (status == MMWLAN_SUCCESS)
    {
        printf("  BCF API version:         %u.%u.%u\n",
               bcf_metadata.version.major, bcf_metadata.version.minor, bcf_metadata.version.patch);
        if (bcf_metadata.build_version[0] != '\0')
        {
            printf("  BCF build version:       %s\n", bcf_metadata.build_version);
        }
        if (bcf_metadata.board_desc[0] != '\0')
        {
            printf("  BCF board description:   %s\n", bcf_metadata.board_desc);
        }
    }
    else
    {
        printf("  !! BCF metadata retrival failed !!\n");
    }

    status = mmwlan_get_version(&version);
    if (status != MMWLAN_SUCCESS)
    {
        printf("  !! Error occured whilst retrieving version info !!\n");
    }
    printf("  Morselib version:        %s\n", version.morselib_version);
    printf("  Morse firmware version:  %s\n", version.morse_fw_version);
    printf("  Morse chip ID:           0x%04lx\n", version.morse_chip_id);
    printf("  Morse chip name:         %s\n", version.morse_chip_id_string);
    printf("-----------------------------------\n");

    MMOSAL_ASSERT(status == MMWLAN_SUCCESS);
}

/**
 * Main entry point to the application. This will be invoked in a thread once operating system
 * and hardware initialization has completed. It may return, but it does not have to.
 */
unsigned long halow_mon_tap_count(void);   /* defined in the tap block below */

/* Create a MONITOR interface on the chip via the ATE command passthrough (same
 * ADD_INTERFACE(type=MON) that passed the gate-a acceptance test) and KEEP it, so
 * the firmware enters promiscuous RX forwarding on the tuned channel. */
static void create_mon_vif(void)
{
    uint8_t cmd[22] = {0};
    cmd[2]  = 0x04;              /* MORSE_CMD_ID_ADD_INTERFACE */
    cmd[4]  = 0x0A;              /* len = 10 (6-byte addr + 4-byte interface_type) */
    cmd[8]  = 0xFF; cmd[9] = 0xFF;   /* vif_id = UNKNOWN, chip assigns */
    cmd[12] = 0x02;              /* locally-administered addr 02:00:00:00:00:03 */
    cmd[17] = 0x03;
    cmd[18] = 0x03;             /* interface_type = MON (3) */
    uint8_t resp[16] = {0};
    uint32_t rlen = sizeof(resp);
    enum mmwlan_status st = mmwlan_ate_execute_command(cmd, sizeof(cmd), resp, &rlen);
    int32_t cs = (int32_t)((uint32_t)resp[12] | ((uint32_t)resp[13] << 8) |
                           ((uint32_t)resp[14] << 16) | ((uint32_t)resp[15] << 24));
    uint16_t vif = (uint16_t)((uint16_t)resp[8] | ((uint16_t)resp[9] << 8));
    printf("ADD_INTERFACE(MON): mmwlan_status=%d chip_status=%ld assigned_vif=%u -> %s\n",
           st, (long)cs, vif, (st == MMWLAN_SUCCESS && cs == 0) ? "MON VIF CREATED" : "FAILED");
}

/* ---- radiotap + libpcap emitter over USB-serial-JTAG (Kismet Remote app feed) ----
 *
 * The Kismet Remote Android app drives the board with the same handshake the ESP32-C5
 * sniffer answers (see firmware/main/esp32c5_sniffer.c): the host writes ASCII lines
 *   MODE HALOW\n   CHANNELS <spec>\n   DWELL <ms>\n   START <timeUs> <nonce>\n
 * and the board replies "\n<<START>> <nonce>\n" + a little-endian libpcap global header
 * (network=127, DLT_IEEE802_11_RADIO) + a stream of records, each a 15-byte radiotap
 * header (carrying the sub-GHz S1G frequency and RSSI) followed by the raw S1G frame.
 *
 * All writes to the port are serialised through s_tx_mutex so a frame from the morse RX
 * task never interleaves with the marker/global-header written from the command task. */
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_rom_sys.h"
#include "driver/usb_serial_jtag.h"
#include "hal/usb_serial_jtag_ll.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/ringbuf.h"
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/reent.h>

#define USB_RX_BUF_SIZE   1024
#define USB_TX_BUF_SIZE   8192
#define USB_WRITE_TIMEOUT pdMS_TO_TICKS(500)
#define NONCE_MAX_LEN     16
#define MON_MAX_FRAME     2048                  /* clamp captured frame length */
#define MON_REC_MAX       (16 + 15 + MON_MAX_FRAME)
#define MON_RB_SIZE       24576                 /* capture ring buffer (bytes) */

static RingbufHandle_t s_rb;                    /* captured records, tap -> writer_task */
/* The pinned capture frequency in units of 100 kHz, for the radiotap CHANNEL field. */
static volatile uint16_t s_mon_freq_100khz = 9150;
static volatile uint32_t s_dropped;             /* records dropped because the ring buffer was full */

/* A pending START from the host: command_task sets these (it never writes to USB); the
 * single writer_task acts on them. Single-writer design (like the esp32c5 sniffer): only
 * writer_task ever calls usb_serial_jtag_write_bytes, so there is no concurrent-write
 * corruption and no lock is needed. */
static volatile int s_start_req;
static char s_start_nonce[NONCE_MAX_LEN + 1];
/* A pending CAPS request: command_task sets it, writer_task emits the one-line reply (so the
 * single-writer rule holds — command_task never writes to USB). */
static volatile int s_caps_req;

/* Write straight to the USB-serial-JTAG TX FIFO by POLLING, the same way the ROM putc
 * (printf) does. The IDF driver's usb_serial_jtag_write_bytes is interrupt-driven, and the
 * MM6108 SPI load starves that TX interrupt so the driver wedges permanently after a few
 * writes (printf kept working throughout the same load because it polls). We keep the IDF
 * driver installed only for the peripheral clock/connection and for RX (command_task);
 * TX never touches the driver, so there is no conflict with its dormant TX path.
 * Bails after ~1 s if the host is not draining, dropping the rest (like the C5 sniffer's
 * all-or-nothing write) so a stalled host can never block the writer forever. */
static void port_write(const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        uint32_t w = usb_serial_jtag_ll_write_txfifo(buf + off, (uint32_t)(len - off));
        off += w;
        usb_serial_jtag_ll_txfifo_flush();       /* push the packet to the host */
        if (off < len) {                          /* FIFO was full: wait for the host to read */
            int spins = 0;
            while (!usb_serial_jtag_ll_txfifo_writable()) {
                if (++spins > 1000) return;       /* ~1 s with no drain: drop the remainder */
                mmosal_task_sleep(1);
            }
        }
    }
}

/* command_task calls this: just record the request. No USB writes here. */
static void send_start(const char *nonce)
{
    strlcpy(s_start_nonce, nonce, sizeof(s_start_nonce));
    s_start_req = 1;
}

/* Writes "\n<<START>> <nonce>\n" + the 24-byte libpcap global header. Called ONLY from
 * writer_task. */
static void writer_emit_start(const char *nonce)
{
    /* Build the ASCII marker AND the 24-byte libpcap global header into one buffer and
     * write it with a SINGLE usb_serial_jtag_write_bytes, exactly like the esp32c5 sniffer
     * (restart_stream). Two back-to-back writes wedge the USB-serial-JTAG driver. */
    uint8_t out[12 + NONCE_MAX_LEN + 2 + 24];
    int mn = snprintf((char *)out, 12 + NONCE_MAX_LEN + 2, "\n<<START>> %s\n", nonce);

    uint8_t *gh = out + mn;
    uint32_t magic = 0xA1B2C3D4u, zone = 0, sig = 0, snap = 65535, net = 127; /* DLT_IEEE802_11_RADIO */
    uint16_t maj = 2, min = 4;
    memcpy(gh + 0, &magic, 4); memcpy(gh + 4, &maj, 2); memcpy(gh + 6, &min, 2);
    memcpy(gh + 8, &zone, 4); memcpy(gh + 12, &sig, 4); memcpy(gh + 16, &snap, 4); memcpy(gh + 20, &net, 4);

    g_stream = 0;                       /* no frames between the marker and the header */
    port_write(out, (size_t)mn + 24);
    g_stream = 1;
}

/* The one-line answer to a host "CAPS" command, so a host offers only radios this board can
 * actually capture with:
 *   "\n<<CAPS>> v=1 chip=<idf-target> radios=halow region=<active> regions=<csv>,ALL\n"
 * This firmware is a dedicated HaLow (802.11ah) monitor, so radios=halow (not the host S3's
 * Wi-Fi/BLE — those need the other firmware). The regions list is every domain in the SDK regdb
 * plus ALL, for the app's region picker. Called ONLY from writer_task (single-writer rule). */
static void writer_emit_caps(void)
{
    char buf[224];
    int n = snprintf(buf, sizeof(buf), "\n<<CAPS>> v=1 chip=%s radios=halow region=%s regions=",
                     CONFIG_IDF_TARGET, g_region[0] == '*' ? "ALL" : g_region);
    const struct mmwlan_regulatory_db *db = get_regulatory_db();
    for (unsigned d = 0; d < db->num_domains && n < (int)sizeof(buf) - 8; d++) {
        n += snprintf(buf + n, sizeof(buf) - n, "%c%c,",
                      db->domains[d]->country_code[0], db->domains[d]->country_code[1]);
    }
    n += snprintf(buf + n, sizeof(buf) - n, "ALL\n");
    port_write((const uint8_t *)buf, (size_t)n);
}

/* Called from the Morse RX task (the capture tap). MUST NOT block: it builds one libpcap
 * record (16B record header + 15B radiotap carrying the sub-GHz S1G frequency and RSSI +
 * the raw S1G frame) and hands it to the ring buffer with a zero timeout, dropping it if
 * the buffer is full. The writer_task drains the buffer to USB, so a slow or absent host
 * can never stall the Morse RX path (the M3->M4 regression: a blocking write here wedged
 * the capture stack). */
static void emit_frame(const uint8_t *frame, uint32_t len, int16_t rssi, uint16_t freq_100khz)
{
    if (!s_rb || !g_stream) return;
    if (len > MON_MAX_FRAME) len = MON_MAX_FRAME;

    /* static: emit_frame is only ever called from the single Morse RX task, and a ~2 KB
     * record on that task's small stack would risk an overflow. */
    static uint8_t rec[MON_REC_MAX];
    uint16_t rtlen = 15, freq_mhz = (uint16_t)(freq_100khz / 10), chflags = 0;
    uint32_t present = 0x2Au;  /* bits 1(FLAGS) 3(CHANNEL) 5(DBM_ANTSIGNAL) */

    int64_t us = esp_timer_get_time();
    uint32_t ts_s = (uint32_t)(us / 1000000), ts_us = (uint32_t)(us % 1000000);
    uint32_t incl = rtlen + len, orig = incl;
    /* record header */
    memcpy(rec + 0, &ts_s, 4); memcpy(rec + 4, &ts_us, 4);
    memcpy(rec + 8, &incl, 4); memcpy(rec + 12, &orig, 4);
    /* radiotap */
    memset(rec + 16, 0, 15);
    memcpy(rec + 18, &rtlen, 2); memcpy(rec + 20, &present, 4);
    /* rec[24]=FLAGS: 0x10 = the frame ends in its 4-byte FCS. The MM6108 RX path hands up
     * MPDUs with the FCS attached (verified: valid CRC-32 on every captured S1G beacon);
     * without this flag Wireshark parses the FCS as a trailing tag and marks the frame
     * malformed. rec[25]=pad for 2-byte CHANNEL alignment */
    rec[24] = 0x10;
    memcpy(rec + 26, &freq_mhz, 2); memcpy(rec + 28, &chflags, 2);  /* CHANNEL */
    rec[30] = (uint8_t)(int8_t)rssi;                                 /* DBM_ANTSIGNAL (signed) */
    /* frame */
    memcpy(rec + 31, frame, len);

    if (xRingbufferSend(s_rb, rec, 31 + len, 0) != pdTRUE) {
        s_dropped++;
    }
}

/* The ONLY task that writes to USB: it answers a pending host START (marker + global
 * header) and then streams captured records from the ring buffer. Being the sole writer
 * means usb_serial_jtag_write_bytes is never called concurrently, so no lock is needed
 * and there is no concurrent-write corruption. */
static void writer_task(void *arg)
{
    (void)arg;
    for (;;) {
        if (s_caps_req) {
            s_caps_req = 0;
            writer_emit_caps();
        }
        if (s_start_req) {
            s_start_req = 0;
            writer_emit_start(s_start_nonce);
        }
        size_t sz = 0;
        void *item = xRingbufferReceive(s_rb, &sz, pdMS_TO_TICKS(100));
        if (item != NULL) {
            if (g_stream) port_write((const uint8_t *)item, sz);
            vRingbufferReturnItem(s_rb, item);
        }
    }
}

/* Is the whole string alphanumeric and 1..NONCE_MAX_LEN long (board.py's nonce rule)? */
static bool nonce_is_valid(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > NONCE_MAX_LEN) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return false;
    }
    return true;
}

/* Do two S1G channel-number sets request the same scan set? An empty set (count 0) means the
 * default 8 MHz set {12,28,44}. Order and duplicates are ignored. */
static bool same_channel_set(const uint8_t *a, unsigned na, const uint8_t *b, unsigned nb)
{
    static const uint8_t def[] = { 12, 28, 44 };
    if (na == 0) { a = def; na = 3; }
    if (nb == 0) { b = def; nb = 3; }
    if (na != nb) return false;
    for (unsigned i = 0; i < na; i++) {
        bool found = false;
        for (unsigned j = 0; j < nb; j++) if (a[i] == b[j]) { found = true; break; }
        if (!found) return false;
    }
    return true;
}

/* Parse a CHANNELS spec ("n[,n...]", each optionally "n/bw" which we ignore because the
 * number alone fixes the bandwidth) into the requested S1G channel-number set and, ONLY if it
 * differs from the set already requested, raise g_reconfig_pending so the scan loop re-tunes.
 * "*", "auto", or an empty spec request the default 8 MHz set. Skipping an unchanged set is
 * essential: the host app re-sends CHANNELS with every START (and it re-STARTs on every resync),
 * and a reconfigure reboots the transceiver — reconfiguring on each would be a resync storm.
 * Called only from command_task. */
static void parse_channels(const char *spec)
{
    uint8_t nums[MON_MAX_CHANNELS];
    unsigned count = 0;
    int all = 0;
    if (spec && *spec) {
        if (strcmp(spec, "*") == 0 || strcasecmp(spec, "all") == 0) {
            all = 1;                                   /* every channel of the active region */
        } else if (strcasecmp(spec, "auto") != 0) {    /* "auto"/empty fall through to the default set */
            const char *p = spec;
            while (*p && count < MON_MAX_CHANNELS) {
                while (*p == ',' || *p == ' ' || *p == '\t') p++;
                if (*p < '0' || *p > '9') { if (*p) p++; continue; }
                char *end;
                long n = strtol(p, &end, 10);
                p = end;
                if (*p == '/') { (void)strtol(p + 1, &end, 10); p = end; }  /* skip optional "/bw" */
                /* numbers run to 59 across regions (AU); build_active_list keeps only those that
                 * actually exist in the active region, so an out-of-range number is harmless. */
                if (n >= 1 && n <= 255) nums[count++] = (uint8_t)n;
            }
        }
    }
    mmosal_mutex_get(g_cfg_mutex, UINT32_MAX);
    bool changed = (all != g_req_all) ||
                   (!all && !same_channel_set(nums, count, g_req_nums, g_req_count));
    if (changed) {
        g_req_all = all;
        g_req_count = count;
        if (count) memcpy(g_req_nums, nums, count);
    }
    mmosal_mutex_release(g_cfg_mutex);
    if (changed) g_reconfig_pending = 1;
}

/* Parse a REGION command: "REGION <cc>" selects a regulatory domain (e.g. EU), "REGION ALL"
 * (or "*") the cross-region union. Unknown codes are ignored. Raises g_region_pending only on
 * a real change (the host may re-send REGION, like CHANNELS). Called only from command_task. */
static void parse_region(const char *cc)
{
    char want[3] = { 0 };
    if (cc && (strcasecmp(cc, "ALL") == 0 || strcmp(cc, "*") == 0)) {
        want[0] = '*';
    } else if (cc && cc[0] && cc[1]) {
        want[0] = (cc[0] >= 'a' && cc[0] <= 'z') ? (char)(cc[0] - 32) : cc[0];
        want[1] = (cc[1] >= 'a' && cc[1] <= 'z') ? (char)(cc[1] - 32) : cc[1];
        if (mmwlan_lookup_regulatory_domain(get_regulatory_db(), want) == NULL) return;  /* unknown */
    } else {
        return;
    }
    mmosal_mutex_get(g_cfg_mutex, UINT32_MAX);
    bool changed = (want[0] != g_req_region[0] || want[1] != g_req_region[1]);
    if (changed) { g_req_region[0] = want[0]; g_req_region[1] = want[1]; g_req_region[2] = 0; }
    mmosal_mutex_release(g_cfg_mutex);
    if (changed) g_region_pending = 1;
}

/* Parse one host command line. MODE is accepted silently (HaLow is the only radio);
 * CHANNELS selects the scan set, DWELL sets the per-channel dwell, and START <time>
 * <nonce> replies with the marker + global header and begins streaming. */
static void handle_command(char *line)
{
    char *save = NULL;
    char *cmd = strtok_r(line, " \t\r", &save);
    if (cmd == NULL) return;
    if (strcmp(cmd, "START") == 0) {
        (void)strtok_r(NULL, " \t\r", &save);            /* time (unused: free-running clock) */
        char *nonce = strtok_r(NULL, " \t\r", &save);
        if (nonce && nonce_is_valid(nonce)) {
            send_start(nonce);
        } else {
            send_start("0");                             /* a START without a nonce still starts */
        }
    } else if (strcmp(cmd, "CHANNELS") == 0) {
        parse_channels(strtok_r(NULL, " \t\r", &save));
    } else if (strcmp(cmd, "REGION") == 0) {
        parse_region(strtok_r(NULL, " \t\r", &save));
    } else if (strcmp(cmd, "DWELL") == 0) {
        char *ms = strtok_r(NULL, " \t\r", &save);
        if (ms) {
            long v = strtol(ms, NULL, 10);
            if (v >= 50 && v <= 10000) g_dwell_ms = (uint16_t)v;
        }
    } else if (strcmp(cmd, "CAPS") == 0 || strcmp(cmd, "CAP") == 0 || strcasecmp(cmd, "IDENTIFY") == 0) {
        s_caps_req = 1;                 /* writer_task emits the reply (single-writer rule) */
    }
    /* MODE: accepted silently — HaLow is the only mode. */
}

static void command_task(void *arg)
{
    (void)arg;
    char line[256];
    size_t len = 0;
    bool overflow = false;
    for (;;) {
        uint8_t rx[32];
        int n = usb_serial_jtag_read_bytes(rx, sizeof(rx), pdMS_TO_TICKS(200));
        for (int i = 0; i < n; i++) {
            if (rx[i] == '\n') {
                line[len] = '\0';
                if (!overflow) handle_command(line);
                len = 0; overflow = false;
            } else if (len < sizeof(line) - 1) {
                line[len++] = (char)rx[i];
            } else {
                overflow = true;
            }
        }
    }
}

/* Append one channel to g_active_chans[*out], skipping one that is already there. */
static void add_scan_channel(const struct mmwlan_s1g_channel *c, unsigned *out)
{
    for (unsigned k = 0; k < *out; k++) {
        if (g_active_chans[k].centre_freq_hz == c->centre_freq_hz &&
            g_active_chans[k].bw_mhz == c->bw_mhz) {
            return;
        }
    }
    if (*out < MON_MAX_UNION) g_active_chans[(*out)++] = *c;
}

/* Add a channel to the scan set the way the chip can actually scan it.
 *
 * The SDK's hardware scan (morselib umac/scan/hw_scan.c, hw_scan_construct_channel_list_tlv)
 * only puts channels of 1 or 2 MHz into the list it hands the chip: a 4 or 8 MHz entry is
 * silently dropped. A scan set of wide channels alone (the US 8 MHz 12/28/44, say) therefore
 * left the chip on whatever it was last tuned to - every 8 MHz choice "stayed on 916 MHz".
 *
 * A wide BSS beacons and exchanges its control/management frames on a 2 MHz (or 1 MHz) primary
 * channel inside its band, so a wide channel is scanned as the region's 2 MHz channels that lie
 * inside it (US 44 = 920-928 MHz -> 2 MHz 38/42/46/50), or its 1 MHz channels where the region
 * has no 2 MHz ones there. Frames then carry the frequency of that sub-channel. */
static void add_scannable(const struct mmwlan_s1g_channel *c, unsigned *out)
{
    if (c->bw_mhz <= 2) {
        add_scan_channel(c, out);
        return;
    }
    uint32_t half = (uint32_t)c->bw_mhz * 500000u;          /* half the width, in Hz */
    uint32_t lo = c->centre_freq_hz - half, hi = c->centre_freq_hz + half;
    for (uint8_t sub_bw = 2; sub_bw >= 1; sub_bw--) {
        bool found = false;
        for (unsigned i = 0; i < g_full_list->num_channels; i++) {
            const struct mmwlan_s1g_channel *s = &g_full_list->channels[i];
            uint32_t sh = (uint32_t)s->bw_mhz * 500000u;
            if (s->bw_mhz == sub_bw && s->centre_freq_hz - sh >= lo && s->centre_freq_hz + sh <= hi) {
                add_scan_channel(s, out);
                found = true;
            }
        }
        if (found) return;
    }
}

/* Fill g_active_list from g_full_list, selecting the channels whose s1g_chan_num appears
 * in nums[0..count). count == 0 selects the default 8 MHz set {12,28,44}. Requested
 * numbers not present in the region are skipped; if nothing matches, the whole region is
 * scanned. 4 and 8 MHz channels are scanned through the 2 MHz channels inside them (see
 * add_scannable). Updates s_mon_freq_100khz to the first selected channel. Returns the
 * number of channels the chip will dwell on. */
static unsigned build_active_list(const uint8_t *nums, unsigned count, int all)
{
    static const uint8_t default_set[] = { 12, 28, 44 };   /* the three US 8 MHz channels */
    unsigned out = 0;

    if (all) {
        /* Every channel of the active region (or the cross-region union). */
        for (unsigned i = 0; i < g_full_list->num_channels; i++) {
            add_scannable(&g_full_list->channels[i], &out);
        }
    } else {
        const uint8_t *sel = nums;
        unsigned nsel = count;
        if (nsel == 0) { sel = default_set; nsel = 3; }    /* no CHANNELS: the default 8 MHz set */
        for (unsigned r = 0; r < nsel; r++) {
            for (unsigned i = 0; i < g_full_list->num_channels; i++) {
                if (g_full_list->channels[i].s1g_chan_num == sel[r]) {
                    add_scannable(&g_full_list->channels[i], &out);
                    break;
                }
            }
        }
        /* Nothing matched (e.g. the US default 12/28/44 in a region that has no such numbers):
         * fall back to the whole region so the board still scans something valid rather than
         * an empty list (which set_channel_list would reject). */
        if (out == 0) {
            for (unsigned i = 0; i < g_full_list->num_channels; i++) {
                add_scannable(&g_full_list->channels[i], &out);
            }
        }
    }

    g_active_list = *g_full_list;              /* copy country_code etc. */
    g_active_list.num_channels = out;
    g_active_list.channels = g_active_chans;
    if (out > 0) s_mon_freq_100khz = (uint16_t)(g_active_chans[0].centre_freq_hz / 100000u);
    return out;
}

/* Build the cross-region union once: every distinct (centre-freq, bandwidth) channel across all
 * domains in the SDK regdb. Receive only, so tuning outside the local domain is listen-only.
 * Returns a channel-list whose lifetime is static. */
static const struct mmwlan_s1g_channel_list *build_union(void)
{
    if (g_union_list.num_channels == 0 && g_union_list.channels == NULL) {
        const struct mmwlan_regulatory_db *db = get_regulatory_db();
        unsigned out = 0;
        for (unsigned d = 0; d < db->num_domains && out < MON_MAX_UNION; d++) {
            const struct mmwlan_s1g_channel_list *dom = db->domains[d];
            for (unsigned i = 0; i < dom->num_channels && out < MON_MAX_UNION; i++) {
                const struct mmwlan_s1g_channel *c = &dom->channels[i];
                int dup = 0;
                for (unsigned k = 0; k < out; k++) {
                    if (g_union_chans[k].centre_freq_hz == c->centre_freq_hz &&
                        g_union_chans[k].bw_mhz == c->bw_mhz) { dup = 1; break; }
                }
                if (!dup) g_union_chans[out++] = *c;
            }
        }
        g_union_list = *db->domains[db->num_domains - 1];   /* US template for country_code etc. */
        g_union_list.num_channels = out;
        g_union_list.channels = g_union_chans;
    }
    return &g_union_list;
}

/* Apply a pending channel-set change at runtime. The SDK requires the channel list to be
 * set while the transceiver is inactive, so shut it down, set the new list, re-boot, and
 * re-create the MON vif. Called ONLY from the scan loop in app_main. */
static void apply_config(void)
{
    char region[3];
    uint8_t nums[MON_MAX_CHANNELS];
    unsigned count;
    int all;
    mmosal_mutex_get(g_cfg_mutex, UINT32_MAX);
    region[0] = g_req_region[0]; region[1] = g_req_region[1]; region[2] = 0;
    count = g_req_count;
    if (count > MON_MAX_CHANNELS) count = MON_MAX_CHANNELS;
    if (count) memcpy(nums, g_req_nums, count);
    all = g_req_all;
    mmosal_mutex_release(g_cfg_mutex);

    /* Resolve the region's channel plan (the union for ALL). Keep the current one if a code is
     * somehow unknown. g_full_list only ever points at static storage (a regdb domain or the
     * union), so build_active_list copying from it after shutdown is safe. */
    const struct mmwlan_s1g_channel_list *full =
        (region[0] == '*') ? build_union()
                           : mmwlan_lookup_regulatory_domain(get_regulatory_db(), region);
    if (full != NULL) {
        g_full_list = full;
        g_region[0] = region[0]; g_region[1] = region[1]; g_region[2] = 0;
    }

    mmwlan_shutdown();                          /* stop any scan; leaves the subsystem idle */
    mmosal_task_sleep(20);                       /* let the shutdown settle before re-setting */
    (void)build_active_list(count ? nums : NULL, count, all);
    /* set_channel_list returns MMWLAN_UNAVAILABLE if the subsystem is still active; retry a
     * few times so a slightly-late shutdown can't drop the channel change on the floor. */
    enum mmwlan_status st = mmwlan_set_channel_list(&g_active_list);
    for (int r = 0; r < 5 && st != MMWLAN_SUCCESS; r++) {
        mmosal_task_sleep(40);
        st = mmwlan_set_channel_list(&g_active_list);
    }
    struct mmwlan_boot_args boot_args = MMWLAN_BOOT_ARGS_INIT;
    (void)mmwlan_boot(&boot_args);
    (void)mmwlan_set_power_save_mode(MMWLAN_PS_DISABLED);
    create_mon_vif();
}

/* stdout/stderr sink: accepts and drops everything (see app_main). */
static int discard_write(void *cookie, const char *buf, int n)
{
    (void)cookie; (void)buf;
    return n;
}

void app_main(void)
{
    enum mmwlan_status status;
    const struct mmwlan_s1g_channel_list* channel_list;

    /* Raw USB-serial-JTAG driver for a clean binary stream and to read host commands.
     * (Debug: ROM putc on channel 2 left ON so a panic/backtrace is visible in the capture.) */
    usb_serial_jtag_driver_config_t usb_cfg = {
        .tx_buffer_size = USB_TX_BUF_SIZE,
        .rx_buffer_size = USB_RX_BUF_SIZE,
    };
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb_cfg));
    /* CRITICAL: detach the ROM stdout from the USB-serial-JTAG (channel 2). Otherwise
     * printf writes via the ROM path and usb_serial_jtag_write_bytes writes via the driver
     * both drive the same peripheral and the driver write wedges after the first flush.
     * The esp32c5 sniffer does exactly this. After this, printf() goes nowhere; all host
     * output must go through port_write(). */
    esp_rom_install_channel_putc(2, NULL);
    /* ALSO CRITICAL: the MM-IoT-SDK prints to stdout on its own — mm_shims' mmhal_log_write
     * (every MMLOG_ERR/WRN) and the "Actual SPI CLK" line on each transceiver boot — and with
     * the IDF console off that text still reached the USB port, landing in the middle of the
     * pcap records on every REGION/CHANNELS reconfigure (host: "damaged PCAP record" resync
     * storms). Point stdout/stderr at a stream that discards everything, for this task and,
     * via _GLOBAL_REENT, for every task created after this (the SDK's tasks included). */
    {
        FILE *discard = fwopen(NULL, discard_write);
        if (discard != NULL) {
            setvbuf(discard, NULL, _IONBF, 0);
            stdout = stderr = discard;
            _GLOBAL_REENT->_stdout = _GLOBAL_REENT->_stderr = discard;
        }
    }
    s_rb = xRingbufferCreate(MON_RB_SIZE, RINGBUF_TYPE_NOSPLIT);

    /* Boot banner over the driver (printf is now detached) so the host can detect boot. */
    {
        static const char banner[] = "\n\nMorse HaLow Monitor (Built " __DATE__ " " __TIME__ ")\n\n";
        port_write((const uint8_t *)banner, sizeof(banner) - 1);
    }

    /* Board power-enable: some carriers (Heltec RC32) gate the MM6108 LDO behind a
     * GPIO. Drive it HIGH and settle before any SPI/HAL init. -1 = always powered. */
#if CONFIG_HALOW_LDO_GPIO >= 0
    {
        gpio_config_t ldo = {
            .pin_bit_mask = 1ULL << CONFIG_HALOW_LDO_GPIO,
            .mode = GPIO_MODE_OUTPUT,
        };
        gpio_config(&ldo);
        gpio_set_level(CONFIG_HALOW_LDO_GPIO, 1);
        mmosal_task_sleep(50);
    }
#endif

    /* Initialize Morse subsystems, note that they must be called in this order. */
    mmhal_init();
    mmwlan_init();

    channel_list = mmwlan_lookup_regulatory_domain(get_regulatory_db(), COUNTRY_CODE);
    if (channel_list == NULL)
    {
        printf("Could not find specified regulatory domain matching country code %s\n",
               COUNTRY_CODE);
        MMOSAL_ASSERT(false);
    }
    /* MONITOR: keep the full regulatory list for runtime channel selection, then bring up
     * the default scan set (the three 8 MHz channels 12/28/44). The host (Kismet Remote
     * app) can change the set at runtime with CHANNELS/DWELL; the scan loop applies it. */
    g_full_list = channel_list;
    (void)build_active_list(NULL, 0, 0);             /* default 8 MHz set 12/28/44 */
    channel_list = &g_active_list;
    printf("MON default scan set: %u channels (8 MHz 12/28/44)\n", channel_list->num_channels);

    status = mmwlan_set_channel_list(channel_list);
    if (status != MMWLAN_SUCCESS)
    {
        printf("Failed to set country code %s\n", channel_list->country_code);
        MMOSAL_ASSERT(false);
    }

    /* Boot the WLAN interface so that we can retrieve the firmware version. */
    struct mmwlan_boot_args boot_args = MMWLAN_BOOT_ARGS_INIT;
    (void)mmwlan_boot(&boot_args);
    app_print_version_info();

    /* Disable 802.11 power save. It defaults to ENABLED, which makes the chip sleep and
     * only wake for an associated AP's DTIM — in unassociated MONITOR mode that drops
     * nearly every frame (the symptom: one frame then silence). The XIAO module also has
     * WAKE/BUSY depopulated, so power save cannot work correctly anyway. */
    (void)mmwlan_set_power_save_mode(MMWLAN_PS_DISABLED);

    /* Bring up a MONITOR interface for promiscuous capture on the active scan set. */
    create_mon_vif();

    /* Mutex guarding the host-requested channel set (command_task writes, scan loop reads).
     * Must exist before command_task could parse a CHANNELS line. */
    g_cfg_mutex = mmosal_mutex_create("cfg");

    /* Silence logging so nothing can corrupt the binary stream, then wait for the host
     * (the Kismet Remote app) to send START. The command task reads the handshake and,
     * on START, writes the marker + pcap global header and flips the tap into emit mode
     * (g_stream). Until then the tap stays quiet. */
    esp_log_level_set("*", ESP_LOG_NONE);
    mmosal_task_create(command_task, NULL, MMOSAL_TASK_PRI_LOW, 1024, "command");
    mmosal_task_create(writer_task, NULL, MMOSAL_TASK_PRI_NORM, 2048, "writer");

    /* Keep the chip's RX engine live by re-issuing a dwell scan across the active channel
     * set (the MM6108 forwards on-channel frames to the MON vif tap only while actively
     * scanning; a single long dwell goes quiet after the first pass). With more than one
     * channel in the list the scan dwells g_dwell_ms on each in turn, so the chip hops
     * natively and every captured frame carries its own channel's frequency in radiotap.
     * This loop does NOT touch the USB or the TX mutex — only command_task (marker/header)
     * and writer_task (frames) write to the port, so it can never wedge on a busy host.
     * The tap feeds the ring buffer whenever the host's START set g_stream. */
    while (1)
    {
        /* Apply a host channel/bandwidth change between scans (requires the transceiver to
         * be inactive, so it shuts down, re-sets the list, re-boots, and re-adds the vif). */
        if (g_region_pending || g_reconfig_pending) {
            g_retuning = 1;                 /* the tap drops frames until the new set is tuned */
            g_region_pending = 0;
            g_reconfig_pending = 0;
            apply_config();                 /* one reconfigure handles region and/or channels */
            g_retuning = 0;
        }

        num_scan_results = 0;
        g_scan_done = 0;
        struct mmwlan_scan_req scan_req = MMWLAN_SCAN_REQ_INIT;
        scan_req.scan_rx_cb = scan_rx_callback;
        scan_req.scan_complete_cb = scan_complete_callback;
        scan_req.args.dwell_time_ms = g_dwell_ms;   /* per-channel dwell */
        (void)mmwlan_scan_request(&scan_req);

        /* Wait for the full sweep (every channel dwelt) to COMPLETE before re-issuing or
         * reconfiguring. Do NOT break early on g_reconfig_pending: apply_channel_config()
         * shuts the transceiver down and re-sets the channel list, and mmwlan_set_channel_list
         * silently fails (MMWLAN_UNAVAILABLE) if a scan is still in flight. Waiting for the
         * scan-complete callback guarantees the transceiver is idle when the change is applied
         * at the top of the next iteration. The budget (dwell x channels + margin) caps the
         * wait so a missed completion callback can't wedge the loop. */
        uint32_t budget = (uint32_t)g_dwell_ms * (g_active_list.num_channels + 1) + 2000;
        uint32_t waited = 0;
        bool aborted = false;
        while (!g_scan_done && waited < budget) {
            /* A host change (live toolbar) should not wait for the rest of the sweep - 13 x 2 MHz
             * or 26 x 1 MHz channels at the default dwell is 20-40 s. Abort the scan once: the SDK
             * then completes it with MMWLAN_SCAN_TERMINATED, which sets g_scan_done, so the change is
             * still applied only once the transceiver is idle (see above). */
            if (!aborted && (g_region_pending || g_reconfig_pending)) {
                (void)mmwlan_scan_abort();
                aborted = true;
            }
            mmosal_task_sleep(50);
            waited += 50;
        }
    }
}

/* ===================================================================== *
 * HaLow monitor capture tap — resolves the weak hook in the patched
 * morselib (skbq.c:morse_skbq_process_rx). Prints a compact one-line
 * summary of every received S1G frame so we can see whether FOREIGN
 * frames (beacons/probes from other APs/clients) reach the host RX path.
 * Runs in the driver RX task; keep it short.
 * ===================================================================== */
#include <stdint.h>
#include <stdio.h>

static volatile uint32_t s_halow_tap_count;

void halow_mon_tap(const uint8_t *frame, uint32_t len, int16_t rssi,
                   uint16_t freq_100khz, int8_t noise_dbm, uint8_t bw_mhz,
                   uint8_t vif_id)
{
    (void)noise_dbm; (void)bw_mhz; (void)vif_id;
    ++s_halow_tap_count;
    /* Streaming pcap to the app: emit binary, no text. Not while a host REGION/CHANNELS change
     * is waiting for the scan loop: the radio is still on the old set until then, and those
     * frames would look as if the new choice had not taken effect. */
    if (g_stream && !g_region_pending && !g_reconfig_pending && !g_retuning) {
        emit_frame(frame, len, rssi, freq_100khz);
    }
    /* No text here: any printf on this path races the writer's USB writes and wedges the
     * USB-serial-JTAG driver. The stream is the only thing that goes out the port. */
}

unsigned long halow_mon_tap_count(void) { return (unsigned long)s_halow_tap_count; }
