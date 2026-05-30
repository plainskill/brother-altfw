# brother-altfw

Tools for investigating, downgrading, and working around Brother printer firmware,
focused on restoring third-party toner cartridge support.

```
Brother HL-L2395DW (but applicable to many Brother laser printers)
FW: ZC (Mar 2024) -> ZG (Apr 2026)
SPEC: 0001  |  Chip: TN-730 / TN-760 (24Cxx I2C EEPROM)
```

## The Problem

Brother firmware updates degrade print quality and block third-party toner.
Older firmware versions are deleted from their servers, preventing rollback.
The toner chips on TN-730/TN-760 cartridges are just I2C EEPROMs storing a
page counter — no reason a $10 refill shouldn't work.

## Quick Start

```bash
# 1. Get printer info via SNMP
python3 brother-fw.py 192.168.1.70

# 2. Get your admin password (CVE-2024-51978)
python3 tools/admin_password.py <SERIAL>

# 3. Block Brother from phoning home (add to AdGuard / pihole)
#    firmverup.brother.co.jp
#    update-akamai.brother.co.jp

# 4. Disable firmware updates in the printer web admin
#    http://192.168.1.70/admin/firmwareupdate.html
```

## Tools

| Tool | What it does |
|------|-------------|
| `brother-fw.py` | Query SNMP, scan Brother API for firmware URLs, scan CDN for old versions |
| `tools/admin_password.py` | Generate admin password from serial number (CVE-2024-51978) |
| `toner_chip_reset.py` | Reset toner chip EEPROM via Raspberry Pi I2C |
| `tools/pisetup.sh` | One-shot Pi setup for chip resetting |

## Chip Resetting (Raspberry Pi)

The toner chip on TN-730/TN-760 cartridges is a standard I2C EEPROM
(24C02 or compatible). A $5 Raspberry Pi can read and reset it.

### Wiring

```
Cartridge chip pads (outer edge inward):
  [GND] [VCC] [SDA] [SCL]

Pi GPIO:
  Pin 6  (GND)   -> GND
  Pin 1  (3.3V)  -> VCC
  Pin 3  (SDA)   -> SDA
  Pin 5  (SCL)   -> SCL
```

### Run

```bash
# Dump only (safe)
sudo python3 toner_chip_reset.py --dump-only

# Reset
sudo python3 toner_chip_reset.py

# Write a known-good dump
sudo python3 toner_chip_reset.py --write toner_dump_0x50.bin
```

The script scans all common I2C addresses, dumps the 256-byte EEPROM,
zeroes the page counters, and writes it back.

## Firmware Investigation

The printer receives firmware as `.djf` files over TCP port 9100 (PJL datastream).
The binary payload is encrypted (proprietary algorithm, entropy 7.89).
Older firmware files have been removed from Brother's CDN.

## References

- [CVE-2024-51978](https://github.com/sfewer-r7/BrotherVulnerabilities) — Admin password derivation
- [STAR Labs Brother MFC-J1010DW teardown](https://starlabs.sg/blog/2025/11-breaking-into-a-brother-mfc-j1010dw-three-security-flaws-in-a-seemingly-innocent-printer/)
- [lugu/toner_chip_reset](https://github.com/lugu/toner_chip_reset) — Arduino I2C chip reset reference
- [Hacking Printers wiki](https://hacking-printers.net/wiki/index.php?title=Firmware_updates)
- [Consumer Rights Wiki](https://consumerrights.wiki/w/Brother_printers_causing_issues_with_third_party_inks)
- [Louis Rossmann coverage](https://www.youtube.com/watch?v=uGjG3mDfV6A)

## License

GPL v2
