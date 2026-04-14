#!/usr/bin/env python3
"""
WiFi Device Monitor - Local Network Scanner
Run: python app.py
Then open: http://localhost:5000
"""

import subprocess
import socket
import json
import re
import os
import platform
import ipaddress
from flask import Flask, jsonify, render_template_string
from datetime import datetime
import threading
import time

try:
    from mac_vendor_lookup import MacLookup
except Exception:
    MacLookup = None

app = Flask(__name__)

# Cache to track devices over time
device_cache = {}
cache_lock = threading.Lock()
vendor_cache = {}
mac_lookup = MacLookup() if MacLookup else None

# ─── Network Helpers ──────────────────────────────────────────────────────────

def get_local_ip():
    """Get this machine's local IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "192.168.1.1"

def get_network_prefix():
    """Derive subnet like 192.168.1 from local IP."""
    ip = get_local_ip()
    parts = ip.split(".")
    return ".".join(parts[:3])

def get_hostname(ip):
    """Try to resolve hostname for an IP."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

def ping_host(ip):
    """Return True if host responds to ping."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=2)
        return result.returncode == 0
    except Exception:
        return False

def get_arp_table():
    """Parse the system ARP table for known devices."""
    devices = {}
    try:
        # Use numeric output to avoid DNS resolution stalls on macOS.
        result = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=10)
        lines = result.stdout.splitlines()
        for line in lines:
            # Match IP and MAC addresses
            ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            mac_match = re.search(r'([0-9a-fA-F]{1,2}[:\-][0-9a-fA-F]{1,2}[:\-][0-9a-fA-F]{1,2}[:\-][0-9a-fA-F]{1,2}[:\-][0-9a-fA-F]{1,2}[:\-][0-9a-fA-F]{1,2})', line)
            if ip_match and mac_match:
                ip = ip_match.group(1)
                mac = mac_match.group(1).upper().replace("-", ":")
                try:
                    ip_obj = ipaddress.ip_address(ip)
                except ValueError:
                    continue

                # Skip non-device network addresses and multicast MACs.
                first_octet = int(mac.split(":")[0], 16)
                is_multicast_mac = (first_octet & 1) == 1
                if (
                    ip_obj.is_multicast
                    or ip_obj.is_loopback
                    or ip_obj.is_unspecified
                    or ip_obj.is_reserved
                    or ip.endswith(".255")
                    or mac == "FF:FF:FF:FF:FF:FF"
                    or is_multicast_mac
                ):
                    continue

                devices[ip] = mac
    except Exception as e:
        print(f"ARP error: {e}")
    return devices

def normalize_mac(mac):
    """Normalize MAC format to uppercase 2-digit groups."""
    if not mac:
        return mac
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        return mac.upper().replace("-", ":")
    return ":".join(p.zfill(2).upper() for p in parts)

def lookup_vendor_by_mac(mac):
    """Best-effort vendor lookup from MAC address."""
    if not mac_lookup:
        return None

    nmac = normalize_mac(mac)
    if nmac in vendor_cache:
        return vendor_cache[nmac]

    try:
        vendor = mac_lookup.lookup(nmac)
        vendor_cache[nmac] = vendor
        return vendor
    except Exception:
        vendor_cache[nmac] = None
        return None

def get_default_gateway_ip():
    """Try to get default gateway IP for router labeling."""
    system = platform.system().lower()
    try:
        if system == "darwin":
            result = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3)
            match = re.search(r"gateway:\s+(\d+\.\d+\.\d+\.\d+)", result.stdout)
            if match:
                return match.group(1)
        elif system == "linux":
            result = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3)
            match = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", result.stdout)
            if match:
                return match.group(1)
    except Exception:
        return None
    return None

def scan_network():
    """Ping sweep to populate ARP table, then read it."""
    prefix = get_network_prefix()
    print(f"Scanning {prefix}.1-254 ...")

    # Ping sweep in threads
    threads = []
    for i in range(1, 255):
        ip = f"{prefix}.{i}"
        t = threading.Thread(target=ping_host, args=(ip,), daemon=True)
        threads.append(t)
        t.start()
        if len(threads) % 50 == 0:
            for th in threads[-50:]:
                th.join(timeout=2)

    for t in threads:
        t.join(timeout=2)

    # Now read ARP table
    return get_arp_table()

def guess_device_type(hostname, mac):
    """Guess device type from hostname or MAC OUI prefix."""
    name = (hostname or "").lower()
    mac_prefix = mac[:8].upper() if mac else ""

    # OUI hints (very common vendors)
    oui_map = {
        "AC:DE:48": ("Apple", "phone"),
        "F0:18:98": ("Apple", "phone"),
        "3C:22:FB": ("Apple", "laptop"),
        "A4:C3:F0": ("Apple", "laptop"),
        "B8:27:EB": ("Raspberry Pi", "server"),
        "DC:A6:32": ("Raspberry Pi", "server"),
        "00:50:F2": ("Microsoft", "laptop"),
        "7C:67:A2": ("Samsung", "phone"),
        "F8:1A:67": ("Samsung", "tv"),
        "70:9E:29": ("Sony", "gaming"),
        "A0:AB:1B": ("Sony", "gaming"),
        "00:04:20": ("Slim Devices", "media"),
    }

    for prefix, (vendor, dtype) in oui_map.items():
        if mac_prefix.startswith(prefix[:5]):
            return vendor, dtype

    # Hostname hints
    if any(k in name for k in ["iphone", "ipad"]):
        return "iPhone/iPad", "phone"
    if any(k in name for k in ["macbook", "mac-"]):
        return "MacBook", "laptop"
    if any(k in name for k in ["android", "samsung", "galaxy"]):
        return "Android", "phone"
    if any(k in name for k in ["tv", "firetv", "appletv", "roku", "chromecast"]):
        return "Smart TV", "tv"
    if any(k in name for k in ["ps4", "ps5", "playstation"]):
        return "PlayStation", "gaming"
    if any(k in name for k in ["xbox"]):
        return "Xbox", "gaming"
    if any(k in name for k in ["printer", "hp-", "canon", "epson"]):
        return "Printer", "printer"
    if any(k in name for k in ["router", "gateway", "modem"]):
        return "Router", "router"

    vendor = lookup_vendor_by_mac(mac)
    if vendor:
        return vendor, "unknown"

    return hostname or "Unknown device", "unknown"

# ─── API Routes ───────────────────────────────────────────────────────────────

@app.route("/api/devices")
def api_devices():
    """Return all detected devices as JSON."""
    my_ip = get_local_ip()
    gateway_ip = get_default_gateway_ip()
    arp = get_arp_table()
    if not arp:
        # If ARP cache is cold, actively scan once and re-read table.
        scan_network()
        arp = get_arp_table()

    devices = []
    for ip, mac in arp.items():
        hostname = get_hostname(ip)
        vendor, dtype = guess_device_type(hostname, mac)
        if ip == gateway_ip:
            vendor, dtype = "Router/Gateway", "router"
        display_name = hostname or (vendor if vendor != "Unknown device" else None) or f"Device {ip}"
        is_me = ip == my_ip

        with cache_lock:
            if ip not in device_cache:
                device_cache[ip] = {"first_seen": datetime.now().isoformat(), "blocked": False}
            entry = device_cache[ip]
            entry["last_seen"] = datetime.now().isoformat()

        devices.append({
            "ip": ip,
            "mac": mac,
            "hostname": display_name,
            "vendor": vendor,
            "type": dtype,
            "is_me": is_me,
            "blocked": entry.get("blocked", False),
            "first_seen": entry["first_seen"],
        })

    # Sort: my device first, then by IP
    devices.sort(key=lambda d: (0 if d["is_me"] else 1, d["ip"]))

    return jsonify({
        "devices": devices,
        "my_ip": my_ip,
        "scanned_at": datetime.now().isoformat(),
        "total": len(devices),
    })

@app.route("/api/scan")
def api_scan():
    """Trigger a full network scan (takes ~5 seconds)."""
    devices = scan_network()
    return jsonify({"found": len(devices), "scanned_at": datetime.now().isoformat()})

@app.route("/api/block/<ip>", methods=["POST"])
def api_block(ip):
    """Mark a device as blocked (UI only — to actually block, needs router API or iptables)."""
    with cache_lock:
        if ip not in device_cache:
            device_cache[ip] = {"first_seen": datetime.now().isoformat()}
        device_cache[ip]["blocked"] = True
    return jsonify({"status": "blocked", "ip": ip})

@app.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    """Unblock a device."""
    with cache_lock:
        if ip in device_cache:
            device_cache[ip]["blocked"] = False
    return jsonify({"status": "unblocked", "ip": ip})

# ─── Main HTML Page ───────────────────────────────────────────────────────────

HTML = open(os.path.join(os.path.dirname(__file__), "index.html")).read()

@app.route("/")
def index():
    return HTML

# ─── Background Scanner ───────────────────────────────────────────────────────

def background_scan():
    """Periodically ping the network to keep ARP table fresh."""
    while True:
        try:
            prefix = get_network_prefix()
            for i in range(1, 255):
                ping_host(f"{prefix}.{i}")
        except Exception as e:
            print(f"Background scan error: {e}")
        time.sleep(60)  # rescan every 60 seconds

if __name__ == "__main__":
    print("=" * 50)
    print("  WiFi Monitor starting...")
    print(f"  Your IP: {get_local_ip()}")
    print(f"  Network: {get_network_prefix()}.0/24")
    print("  Open: http://localhost:5000")
    print("=" * 50)

    # Start background scanner
    scanner = threading.Thread(target=background_scan, daemon=True)
    scanner.start()

    app_port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=app_port, debug=False)
