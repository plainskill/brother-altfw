#!/usr/bin/env python3
"""
Brother HL-L2395DW Firmware Investigation & Downgrade Tool
Usage: python3 brother-fw.py <printer-ip> [options]

Scenarios:
  1) No printer on network:     python3 brother-fw.py --discover-only
  2) Query printer's firmware:  python3 brother-fw.py 192.168.1.100
  3) Brute-force old versions:  python3 brother-fw.py 192.168.1.100 --scan-old
  4) Download a specific FW:    python3 brother-fw.py 192.168.1.100 --get D00xxx_ZC.djf
  5) Upload/downgrade:          python3 brother-fw.py 192.168.1.100 --upload file.djf
"""

import xml.etree.ElementTree as ET
import urllib.request
import urllib.error
import argparse
import sys
import socket
import re
import os
import string

# API endpoints
BROTHER_API = "https://firmverup.brother.co.jp/kne_bh7_update_nt_ssl/ifax2.asmx/fileUpdate"
CDN_BASE = "http://update-akamai.brother.co.jp/CS/"

# SNMP OID for Brother printer info
SNMP_OID = "1.3.6.1.4.1.2435.2.4.3.99.3.1.6.1.2"

REQ_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<REQUESTINFO>
  <FIRMUPDATETOOLINFO>
    <FIRMCATEGORY>{category}</FIRMCATEGORY>
    <OS>WIN_NATIVE</OS>
    <INSPECTMODE>0</INSPECTMODE>
  </FIRMUPDATETOOLINFO>
  <FIRMUPDATEINFO>
    <MODELINFO>
      <NAME>{model}</NAME>
      <SPEC>{spec}</SPEC>
      <DRIVER>EWS</DRIVER>
      <FIRMINFO>
        <FIRM>
          <ID>{firm_id}</ID>
          <VERSION>{version}</VERSION>
        </FIRM>
      </FIRMINFO>
    </MODELINFO>
    <DRIVERCNT>1</DRIVERCNT>
    <LOGNO>2</LOGNO>
    <NEEDRESPONSE>1</NEEDRESPONSE>
  </FIRMUPDATEINFO>
</REQUESTINFO>"""


def parse_snmp_output(table):
    """Parse SNMP table data from printer."""
    data = {"serial": None, "model": None, "spec": None, "firmwares": []}
    firm_id = None

    for row in table:
        for name, value in row:
            value = str(value)
            if "=" in value:
                k, v = value.split("=", 1)
                k = k.strip()
                v = v.strip(' "\\r\\n')
                if k == "MODEL":
                    data["model"] = v
                elif k == "SERIAL":
                    data["serial"] = v
                elif k == "SPEC":
                    data["spec"] = v
                elif k == "FIRMID":
                    firm_id = v
                elif k == "FIRMVER" and firm_id and v:
                    data["firmwares"].append({"id": firm_id, "version": v})
    return data


def query_api(model, spec, category, version, firm_id=None):
    """Query Brother's firmware API. Returns response XML or None."""
    if firm_id is None:
        firm_id = category
    xml_body = REQ_TEMPLATE.format(
        category=category, model=model, spec=spec,
        firm_id=firm_id, version=version
    )
    req = urllib.request.Request(
        BROTHER_API,
        xml_body.encode("utf-8"),
        {"Content-Type": "text/xml", "User-Agent": "BrHttpc/1.00"}
    )
    try:
        resp = urllib.request.urlopen(req, timeout=30)
        return resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        print(f"  API error: {e.code} {e.reason}")
        return None
    except Exception as e:
        print(f"  API request failed: {e}")
        return None


def parse_fw_response(xml_text):
    """Extract firmware URL and version from API response."""
    if not xml_text:
        return None
    try:
        root = ET.fromstring(xml_text)
        vc = root.findtext("FIRMUPDATEINFO/VERSIONCHECK")
        if vc == "1":
            return {"status": "uptodate"}
        path = root.findtext("FIRMUPDATEINFO/PATH")
        version = root.findtext("FIRMUPDATEINFO/LATESTVERSION")
        if path:
            return {"status": "available", "url": path, "version": version}
        return {"status": "none"}
    except ET.ParseError:
        return None


def try_older_versions(base_url, firmware_code):
    """Try decrementing version letters to find old firmware files."""
    print(f"\n[*] Scanning for older firmware versions of {firmware_code}...")
    print(f"[*] Base URL: {base_url}")
    
    # Extract the version letter from the URL
    match = re.search(rf"{re.escape(firmware_code)}_([A-Z0-9]+)\.djf", base_url)
    if not match:
        print("[-] Could not parse version from URL")
        return []
    
    current = match.group(1)
    print(f"[*] Current version tag: {current}")
    
    found = []
    # Generate previous version letters (single letter progression)
    versions_to_try = []
    
    if len(current) == 1 and current.isalpha():
        # Single letter: Z -> Y -> X -> ...
        versions_to_try = [chr(c) for c in range(ord(current) - 1, ord("A") - 1, -1)]
    elif len(current) == 2 and current.isalpha():
        # Two letters: ZG -> ZF -> ZE -> ... -> ZA -> Z -> Y -> ...
        first, second = current[0], current[1]
        for c in range(ord(second) - 1, ord("A") - 1, -1):
            versions_to_try.append(f"{first}{chr(c)}")
        for c in range(ord(first) - 1, ord("A") - 1, -1):
            versions_to_try.append(chr(c))
    
    versions_to_try = versions_to_try[:52]  # Limit search
    
    for v in versions_to_try:
        url = f"{CDN_BASE}{firmware_code}_{v}.djf"
        try:
            req = urllib.request.Request(url)
            resp = urllib.request.urlopen(req, timeout=10)
            if resp.status == 200:
                size = resp.headers.get("Content-Length", "unknown")
                found.append({"version_tag": v, "url": url, "size": size})
                print(f"  [+] FOUND: {firmware_code}_{v}.djf ({size} bytes)")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                print(f"  [?] {firmware_code}_{v}.djf -> HTTP {e.code}")
        except Exception:
            pass
    
    return found


def upload_firmware(ip, filepath, port=9100):
    """Upload firmware to printer via raw TCP port 9100."""
    print(f"[*] Uploading {filepath} to {ip}:{port}...")
    print("[!] DO NOT INTERRUPT OR REMOVE POWER!")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(60)
            sock.connect((ip, port))
            with open(filepath, "rb") as f:
                sent = 0
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    sock.sendall(chunk)
                    sent += len(chunk)
                    print(f"  Sent {sent // 1024} KB", end="\\r")
            print(f"\\n[+] Upload complete ({sent // 1024} KB)")
            return True
    except Exception as e:
        print(f"[-] Upload failed: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Brother HL-L2395DW Firmware Investigation Tool"
    )
    parser.add_argument("ip", nargs="?", help="Printer IP address")
    parser.add_argument("--scan-old", action="store_true",
                        help="Scan for older firmware versions from CDN")
    parser.add_argument("--get", metavar="FILENAME",
                        help="Download a specific firmware file from CDN")
    parser.add_argument("--upload", metavar="FILE",
                        help="Upload firmware file to printer")
    parser.add_argument("--query-only", action="store_true",
                        help="Only query printer info via SNMP")
    parser.add_argument("--community", default="public",
                        help="SNMP community string (default: public)")
    args = parser.parse_args()

    if not args.ip and not args.get:
        print("[!] Please provide printer IP address or use --get <filename>")
        print("    Example: python3 brother-fw.py 192.168.1.100")
        print("    Example: python3 brother-fw.py --get D00xxx_ZC.djf")
        sys.exit(1)

    # === Mode: Direct download ===
    if args.get:
        filename = args.get
        if not filename.startswith("http"):
            url = f"{CDN_BASE}{filename}"
        else:
            url = filename
            filename = url.split("/")[-1]

        print(f"[*] Downloading {url}...")
        try:
            urllib.request.urlretrieve(url, filename)
            size = os.path.getsize(filename)
            print(f"[+] Saved to {filename} ({size // 1024} KB)")
        except Exception as e:
            print(f"[-] Download failed: {e}")
        return

    # === Mode: Upload ===
    if args.upload:
        if not args.ip:
            print("[-] --upload requires printer IP")
            sys.exit(1)
        upload_firmware(args.ip, args.upload)
        return

    # === Mode: Query printer via SNMP ===
    print(f"[*] Querying printer at {args.ip} via SNMP...")

    try:
        from pysnmp.entity.rfc3413.oneliner import cmdgen
    except ImportError:
        print("[-] pysnmp not installed. Install with: pip install pysnmp")
        sys.exit(1)

    cg = cmdgen.CommandGenerator()
    error, status, index, table = cg.nextCmd(
        cmdgen.CommunityData(args.community),
        cmdgen.UdpTransportTarget((args.ip, 161)),
        SNMP_OID
    )

    if error:
        print(f"[-] SNMP error: {error}")
        print("    Make sure SNMP is enabled on the printer")
        sys.exit(1)

    data = parse_snmp_output(table)

    if not data["serial"]:
        print("[-] No printer data found via SNMP")
        print("    Verify printer is powered on and SNMP v1/v2c is enabled")
        sys.exit(1)

    print(f"\n[+] Printer Information:")
    print(f"    Model:  {data['model']}")
    print(f"    Serial: {data['serial']}")
    print(f"    SPEC:   {data['spec']}")
    print(f"    Firmwares:")
    for fw in data["firmwares"]:
        print(f"      - {fw['id']}: {fw['version']}")

    if args.query_only:
        return

    # === Query Brother API for latest firmware ===
    print(f"\n[*] Querying Brother update server...")

    for fw in data["firmwares"]:
        cat = fw["id"]
        ver = fw["version"]
        print(f"\n  [{cat}] Current: {ver}")

        # Map category for API
        api_cat = "MAIN" if cat == "FIRM" else cat
        api_id = cat

        resp_xml = query_api(
            data["model"], data["spec"], api_cat, ver, api_id
        )
        result = parse_fw_response(resp_xml)

        if result is None:
            print(f"  [-] Could not parse API response")
            print(f"  [-] Raw: {resp_xml}")
            continue

        if result.get("status") == "uptodate":
            print(f"  [-] No new firmware available (up to date)")
        elif result.get("status") == "available":
            url = result["url"]
            version = result.get("version", "?")
            print(f"  [+] Latest: {version}")
            print(f"  [+] URL: {url}")

            # Extract firmware code
            match = re.search(r"/([A-Za-z0-9]+)_([A-Z0-9]+)\.djf", url)
            if match:
                code = match.group(1)
                ver_tag = match.group(2)
                print(f"  [+] Firmware code: {code}")
                print(f"  [+] Version tag: {ver_tag}")
                print(f"\n  [*] To download: python3 brother-fw.py --get {code}_{ver_tag}.djf")

                if args.scan_old:
                    found = try_older_versions(url, code)
                    if found:
                        print(f"\n[+] Found {len(found)} older firmware versions:")
                        for f in found:
                            print(f"    {f['version_tag']}: {f['url']} ({f['size']} bytes)")
                    else:
                        print("\n[-] No older firmware versions found on CDN")
                        print("    Brother has likely deleted them.")
                        print("    Check community archives:")
                        print("    - https://mega.nz/folder/gjgiXA4Z#VHJqPNUx8wgcPYyfq44zag")
        else:
            print(f"  [-] No firmware path in response")
            if resp_xml:
                print(f"  [-] Response: {resp_xml[:200]}")

    print(f"\n[*] Done.")


if __name__ == "__main__":
    main()
