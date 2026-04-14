# WiFi Monitor

A local web app to see all devices on your WiFi network.

## Setup

1. Install Python 3 if you don't have it already.

2. Install the required package:
   ```
   pip install flask
   ```

3. Run the app:
   ```
   python app.py
   ```

4. Open your browser and go to:
   ```
   http://localhost:5000
   ```

## What it does

- Scans your local network (e.g. 192.168.1.x) using ARP and ping
- Shows every device: name, IP address, MAC address, device type
- Marks "unknown" devices you don't recognize
- Lets you mark devices as "blocked" (note: this is a UI label only — see below)
- Auto-refreshes every 15 seconds

## Notes

**Bandwidth per device** — The app shows estimated usage. Real per-device bandwidth
requires access to your router's admin API (TP-Link, ASUS, OpenWRT all have APIs).
Let me know your router model and I can add that integration.

**Blocking devices for real** — The "block" button in the UI is a label only right now.
To actually cut off a device, you can:
  - Log into your router at 192.168.1.1 and block by MAC address
  - On Linux, use iptables rules (I can add this feature)

**Mac users**: You may need to run with sudo for full ARP access:
   ```
   sudo python app.py
   ```

**Windows users**: Run as Administrator for best results.
