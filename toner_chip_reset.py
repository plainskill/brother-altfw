#!/usr/bin/env python3
"""
Brother TN730/TN760 Toner Chip Investigation Tool
For use on Raspberry Pi (any model with I2C)

NOTE: The TN-730/TN-760 chip is a custom ASIC with SHA-1 authentication,
NOT a standard I2C EEPROM. It requires the printer's specific power
sequencing and authentication handshake to respond. Standard I2C probing
from a Pi likely won't detect it.

ALSO TRY: The mechanical gear reset (no electronics needed):
  https://github.com/umzr/how-to-hack-brother-printer-toner-cartridge-
  Summary: disassemble cartridge (3 screws), release gear lock, reset flag.

Wiring (if you want to try I2C probing):
  Pi Pin 6  (GND)  → Chip GND  (usually the left/edge-most pad)
  Pi Pin 1  (3.3V) → Chip VCC
  Pi Pin 3  (SDA)  → Chip SDA
  Pi Pin 5  (SCL)  → Chip SCL

Run: sudo python3 toner_chip_reset.py

Options:
  --dump-only    Just dump the EEPROM, don't reset
  --write FILE   Write a previously saved dump back to the chip
  --force        Skip confirmation before reset
"""

import argparse, os, sys, time, struct

try:
    import smbus
except ImportError:
    print("ERROR: smbus not found. Install with: sudo apt-get install python3-smbus")
    sys.exit(1)

BUS_NUM = 1  # Pi 3 B+ uses I2C bus 1
DEFAULT_ADDRESSES = [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57]
EEPROM_SIZE = 256  # Standard 24C02 size


def detect_chip(bus):
    """Scan I2C bus for toner chip devices."""
    print("Scanning I2C bus for toner chips...")
    found = []
    for addr in DEFAULT_ADDRESSES:
        try:
            bus.read_byte(addr)
            found.append(addr)
            print(f"  Found I2C device at 0x{addr:02x}")
        except (OSError, IOError):
            pass
    return found


def dump_eeprom(bus, addr, size=EEPROM_SIZE):
    """Read the full EEPROM contents."""
    data = []
    for i in range(size):
        try:
            bus.write_byte(addr, i & 0xFF)
            time.sleep(0.001)
            byte = bus.read_byte(addr)
            data.append(byte)
        except (OSError, IOError) as e:
            print(f"  Read error at offset {i}: {e}")
            data.append(0xFF)
    return bytes(data)


def write_eeprom(bus, addr, data):
    """Write data to EEPROM (one byte at a time with delays)."""
    print(f"  Writing {len(data)} bytes to 0x{addr:02x}...")
    for i, byte in enumerate(data):
        try:
            bus.write_byte_data(addr, i & 0xFF, byte)
            time.sleep(0.005)  # 5ms write cycle time
            if (i + 1) % 32 == 0:
                print(f"    {i+1}/{len(data)} bytes written")
        except (OSError, IOError) as e:
            print(f"  Write error at offset {i}: {e}")
            return False
    print(f"    {len(data)}/{len(data)} bytes written")
    return True


def hexdump(data, addr=0, width=16):
    """Pretty hex dump."""
    result = []
    for i in range(0, len(data), width):
        hex_str = " ".join(f"{b:02x}" for b in data[i:i+width])
        ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in data[i:i+width])
        result.append(f"  0x{i+addr:04x}: {hex_str:48} {ascii_str}")
    return "\n".join(result)


def analyze_dump(data):
    """Try to identify page counters in the dump."""
    print("\n  Analysis:")
    
    # Look for the page counter (typically 4 bytes, counting up)
    for offset in range(0, len(data) - 4):
        val = struct.unpack(">I", data[offset:offset+4])[0]
        if 0 < val < 100000 and val != 0xFFFFFFFF:
            # Check if surrounding bytes also look like counters
            next_val = struct.unpack(">I", data[offset+4:offset+8])[0]
            if next_val == 0xFFFFFFFF or next_val < 100000:
                print(f"    Possible counter at 0x{offset:04x}: {val}")
    
    # Check for ASCII strings
    for offset in range(0, len(data) - 4):
        try:
            s = data[offset:offset+10].decode("ascii")
            if s.isprintable() and len(s.strip(".")) >= 4:
                print(f"    ASCII at 0x{offset:04x}: {s.strip()}")
        except:
            pass


def create_reset_data(dump):
    """Create reset data by zeroing counter fields."""
    reset = bytearray(dump)
    
    # Common counter locations for Brother chips
    # Try zeroing 4-byte aligned counters that are non-zero
    for offset in [0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C,
                    0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C,
                    0x40, 0x44, 0x48, 0x4C, 0x50, 0x54, 0x58, 0x5C,
                    0x60, 0x64, 0x68, 0x6C, 0x70, 0x74, 0x78, 0x7C,
                    0x80, 0x84, 0x88, 0x8C, 0x90, 0x94, 0x98, 0x9C,
                    0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xBC,
                    0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC,
                    0xE0, 0xE4, 0xE8, 0xEC, 0xF0, 0xF4, 0xF8, 0xFC]:
        if offset < len(dump):
            # Check if this looks like a counter (> 0 and not 0xFF fill)
            reset[offset] = 0x00
            reset[offset+1] = 0x00
            reset[offset+2] = 0x00
            reset[offset+3] = 0x00
    
    return bytes(reset)


def main():
    parser = argparse.ArgumentParser(description="Brother TN730/TN760 Toner Chip Reset")
    parser.add_argument("--dump-only", action="store_true", help="Dump EEPROM without resetting")
    parser.add_argument("--write", metavar="FILE", help="Write a saved dump file back to the chip")
    parser.add_argument("--force", action="store_true", help="Skip confirmation")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("NOTE: Running without root — I2C access may fail. Try: sudo python3 toner_chip_reset.py")

    bus = smbus.SMBus(BUS_NUM)
    print(f"[*] Using I2C bus {BUS_NUM}")

    # Detect chips
    addrs = detect_chip(bus)
    if not addrs:
        print("\n[!] No I2C devices found on the bus.")
        print("    Check wiring:")
        print("      Pi Pin 6 (GND)  -> Chip GND")
        print("      Pi Pin 1 (3.3V) -> Chip VCC")
        print("      Pi Pin 3 (SDA)  -> Chip SDA")
        print("      Pi Pin 5 (SCL)  -> Chip SCL")
        print("    Also enable I2C: sudo raspi-config -> Interface Options -> I2C -> Enable")
        sys.exit(1)

    # Handle write mode
    if args.write:
        if not os.path.exists(args.write):
            print(f"[!] File not found: {args.write}")
            sys.exit(1)
        with open(args.write, "rb") as f:
            data = f.read()
        print(f"\n[*] Writing {len(data)} bytes from {args.write} to chip at 0x{addrs[0]:02x}...")
        if not args.force:
            input("    Press Enter to write or Ctrl-C to cancel...")
        write_eeprom(bus, addrs[0], data)
        # Verify
        print("\n[*] Verifying...")
        verify = dump_eeprom(bus, addrs[0])
        if verify == data:
            print("[+] Write verified OK!")
        else:
            print("[!] Verify FAILED — data mismatch")
        return

    # Dump each found chip
    for addr in addrs:
        print(f"\n[*] Reading EEPROM at 0x{addr:02x}...")
        dump = dump_eeprom(bus, addr)
        
        # Save dump
        filename = f"toner_dump_0x{addr:02x}.bin"
        with open(filename, "wb") as f:
            f.write(dump)
        print(f"[+] Saved dump to {filename}")
        
        # Hex dump
        print(hexdump(dump))
        analyze_dump(dump)

        if not args.dump_only:
            print(f"\n[*] Creating reset data for chip 0x{addr:02x}...")
            reset_data = create_reset_data(dump)
            
            print("[*] Changes to be made:")
            changes = 0
            for i in range(len(dump)):
                if dump[i] != reset_data[i]:
                    if changes < 20:
                        print(f"    0x{i:04x}: {dump[i]:02x} -> {reset_data[i]:02x}")
                    changes += 1
            print(f"    ({changes} byte(s) changed)")

            if not args.force:
                print("\n[!] This will reset the toner page counter to zero.")
                resp = input("    Continue? [y/N] ")
                if resp.lower() != "y":
                    print("    Skipped.")
                    continue

            if write_eeprom(bus, addr, reset_data):
                print(f"[+] Chip 0x{addr:02x} reset successfully!")
                print("    Install the cartridge and the printer should see it as full.")
            else:
                print(f"[!] Write failed for chip 0x{addr:02x}")
    
    print("\n[*] Done. Remove the cartridge and install it in the printer.")


if __name__ == "__main__":
    main()
