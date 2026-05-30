#!/bin/bash
# Raspberry Pi setup for Brother toner chip reset
# Run: curl -sL https://raw.githubusercontent.com/YOURUSER/brother-altfw/main/tools/pisetup.sh | bash

set -e

echo "[*] Installing dependencies..."
sudo apt-get update
sudo apt-get install -y python3-smbus i2c-tools

echo "[*] Enabling I2C..."
sudo raspi-config nonint do_i2c 0

echo "[*] Enabling SPI..."
sudo raspi-config nonint do_spi 0

echo "[+] Pi is ready for toner chip shenanigans."
echo ""
echo "    Wiring: Pi Pin 6 (GND) -> Chip GND"
echo "            Pi Pin 1 (3.3V) -> Chip VCC"
echo "            Pi Pin 3 (SDA)  -> Chip SDA"
echo "            Pi Pin 5 (SCL)  -> Chip SCL"
echo ""
echo "    Then run: sudo python3 toner_chip_reset.py"
