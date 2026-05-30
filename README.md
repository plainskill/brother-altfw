# brother-altfw

Tools for investigating and working around Brother printer firmware restrictions,
focused on restoring third-party toner cartridge support.

```
Brother HL-L2395DW (applicable to many Brother laser printers)
FW: ZC (Mar 2024) -> ZG (Apr 2026)
SPEC: 0001  |  Cartridge: TN-730 / TN-760  |  Drum: DR730
```

## The Problem

Brother firmware updates (ZG and later) degrade print quality and block
third-party toner through SHA-1 authenticated chip handshakes.
Older firmware versions are deleted from their servers, preventing rollback.

## Quick Start

```bash
# 1. Block Brother from phoning home (AdGuard / pihole)
#    firmverup.brother.co.jp
#    update-akamai.brother.co.jp

# 2. Disable firmware updates in the web admin
#    http://192.168.1.70/admin/firmwareupdate.html

# 3. Enable Continue Mode on the printer
#    Settings → All Settings → General Setup → Replace Toner → Continue

# 4. Get your admin password (CVE-2024-51978)
python3 tools/admin_password.py <SERIAL>

# 5. Query printer info
python3 brother-fw.py 192.168.1.70
```

## Continue Mode

The printer can keep printing past "empty" — the chip is a page counter,
not a toner sensor. Enable from the LCD:

```
Settings → All Settings → General Setup → Replace Toner → Continue
```

This tells the printer to ignore the "empty" chip. The warning still shows
but it'll never stop. You can print thousands of pages past the rated limit.

**"No Toner" vs "Replace Toner":**
- **Replace Toner** — Chip recognized, page count exceeded. Continue Mode fixes this.
- **No Toner** — Chip not recognized at all. Continue Mode won't help.

## Cartridge Hacks

### 1. Chip Swap (easiest)

Move the chip from a recognized OEM cartridge onto a third-party one.
The chip is held on with double-sided tape — pry it off with a small
screwdriver and press onto the new cartridge. Printer sees it as the
old cartridge and keeps printing with Continue Mode.

### 2. Mechanical Gear Reset

Brother TN-730/TN-760 cartridges have a **physical gear lock** inside
that triggers independently of the chip. When the page count hits the
limit, a scroll wheel rotates and physically locks the toner feed.
This can be manually reset:

1. Remove the 3 screws on the side of the toner cartridge
2. Open it up — there are 5 gears inside
3. Remove the large gear to release tension
4. Spin the scroll wheel lock to the **9 o'clock position**
5. Turn the detector flag to the **12 o'clock position**
6. Screw it back together

The mechanical lock resets independently of the chip's data.
(ref: [umzr/how-to-hack-brother-printer-toner-cartridge-](https://github.com/umzr/how-to-hack-brother-printer-toner-cartridge-))

### 3. Replacement Chips

Pre-programmed replacement chips for TN-730/TN-760 are available from
New Era Toner, The Printer Depot, and Amazon (~$10-15). No programming
needed — just snap onto the cartridge.

### 4. Raspberry Pi I2C

The chip on TN-730/TN-760 cartridges is a custom ASIC with SHA-1
authentication (not a plain I2C EEPROM). It only responds to the
printer's specific power sequencing and authentication handshake.
Standard I2C probing from a Pi won't work without the correct
power-up sequence.

However, if you have a logic analyzer, you can sniff the printer↔chip
communication and clone it. See the [CuVoodoo wiki](https://wiki.cuvoodoo.info/doku.php?id=printer_cartridge)
for a deep-dive on reversing DS2432-based printer chips.

## Firmware Investigation

The printer receives firmware as `.djf` files over TCP port 9100
(PJL datastream). The binary payload is encrypted with a proprietary
algorithm (entropy 7.89). Older firmware files have been removed from
Brother's CDN.

Use `brother-fw.py` to:
- Query the printer's SNMP for model/serial/SPEC/firmware versions
- Query the Brother API for update URLs
- Scan the CDN for old firmware versions
- Download firmware files

## Tools

| Tool | What it does |
|------|-------------|
| `brother-fw.py` | SNMP query, API scan, firmware download/CDN crawl |
| `tools/admin_password.py` | Admin password from serial (CVE-2024-51978) |
| `toner_chip_reset.py` | Pi-based toner chip I2C dump/reset |
| `tools/pisetup.sh` | One-shot Pi setup for I2C |

## References

- [CVE-2024-51978](https://github.com/sfewer-r7/BrotherVulnerabilities) — Admin password derivation
- [CuVoodoo DS2432 chip reversal](https://wiki.cuvoodoo.info/doku.php?id=printer_cartridge) — Full SHA-1 authentication break
- [STAR Labs MFC-J1010DW teardown](https://starlabs.sg/blog/2025/11-breaking-into-a-brother-mfc-j1010dw-three-security-flaws-in-a-seemingly-innocent-printer/)
- [lugu/toner_chip_reset](https://github.com/lugu/toner_chip_reset) — Arduino I2C chip reference
- [Brother White Paper on authentication](http://update.brother.co.jp/pbj/pdf/en/Brother_White_Paper_Genuine_Authentication_Inkjet_EN.pdf)
- [umzr TN-760 gear hack](https://github.com/umzr/how-to-hack-brother-printer-toner-cartridge-)
- [Hacking Printers wiki](https://hacking-printers.net/wiki/index.php?title=Firmware_updates)
- [Consumer Rights Wiki](https://consumerrights.wiki/w/Brother_printers_causing_issues_with_third_party_inks)
- [Reverse Engineering TN760 chip pinout](https://reverseengineering.stackexchange.com/questions/29673/brother-dcp-l2550dw-identify-toner-reset-tn-760-or-tn-730-continued)

## License

AGPL v3
