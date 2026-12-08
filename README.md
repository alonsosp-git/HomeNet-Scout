# HomeNet-Scout
Home network scanner and intrusion monitor in a single Python file. Finds and identifies every device, flags security risks with plain-language fixes, and watches live for ARP spoofing, port scans, rogue DHCP and unknown devices. Built-in packet viewer, offline, no dependencies, no cloud.
# HomeNet Scout

Find every device on your home network, see what each one is, check it for security problems, and watch for intruders in real time. Everything runs on your own computer.

- **Nothing to install** beyond Python 3.8+. No third-party packages.
- **Never connects to the internet.** No downloads, accounts, telemetry or cloud, and a built-in guard enforces it.
- **No database.** A few small files in your user folder, deletable from Settings.

## Screenshots

*All screenshots use the built-in demo data: the devices and traffic are invented.*

### Network map
Every device on your network around your router, with icons by type, risk colours and filters.

![Network map](docs/images/network-map.png)

### Device details
Click any device to see what it is, how it was identified, its open ports, and plain-language fixes for each problem.

![Device details](docs/images/device-details.png)

### Devices
A sortable, searchable inventory with IP and MAC addresses, manufacturer, open ports and risk.

![Devices table](docs/images/devices.png)

### Security findings
All issues across your network, ranked by severity, each with an explanation and how to fix it.

![Security findings](docs/images/security-findings.png)

### Traffic & intrusions
Live alerts for router impersonation (ARP spoofing), port scans, rogue DHCP servers and unknown devices, plus a packet viewer.

![Traffic and intrusion monitor](docs/images/traffic-intrusions.png)

### Expert filters with Run
Each check runs on the captured packets inside the app and shows the matches and top sources.

<img src="docs/images/expert-filters.png" alt="Expert filters with results" width="420">

### A device's traffic
Activity, who it talks to, protocols, sites contacted and its packets, with .pcap download.

![Device traffic](docs/images/device-traffic.png)

### Scanning
The app opens on a start screen and only scans when you click **Scan network**, with live progress.

| Start screen | Scan in progress |
|---|---|
| ![Start screen](docs/images/start-screen.png) | ![Scan progress](docs/images/scan-progress.png) |

## Run it

```
python homenet_scout.py
```

On macOS/Linux use `python3`. Your browser opens HomeNet Scout through a private one-time link; nothing is scanned until you click **Scan network**.

- Keep the HomeNet Scout window open while you use the app. Close it, or use **Quit** in the app, to stop.
- If you close the browser tab, press **Enter** in the HomeNet Scout window to open it again.
- On Windows, if the firewall asks about Python, choose **Allow** on private networks so device announcements can be received.

### Device makers (optional, one time)

The app never downloads anything, so to name device manufacturers:

1. In your browser, download the IEEE public list from `standards-oui.ieee.org/oui/oui.csv`.
2. In HomeNet Scout, open **Settings → Manufacturer list → Import**.

You can also import it from the command line: `python homenet_scout.py --import-oui oui.csv`.

## What it does

**Discovery and identification.** It finds devices using ping, the ARP table, local service announcements (mDNS/Bonjour and SSDP/UPnP), NetBIOS and router hostnames. It then works out what each device is from its own announcements, its manufacturer prefix, open services and its "who are you" responses. Labels are as specific as the evidence allows (for example a brand's streaming stick, smart speaker or phone). Machine-generated hostnames (serial numbers, random tokens) are never used as names. A name a device reported once is remembered, even if it's asleep during a later scan. You can also give any device a nickname.

**Security checks.** It looks for:

- Telnet and FTP
- Exposed camera streams and camera-recorder control ports
- Android debugging (ADB), with a handshake that tells "open to anyone" from "needs approval"
- Remote desktop and screen sharing
- Unencrypted smart-home messaging (MQTT)
- Open databases
- File sharing on appliances
- UPnP enabled on the router
- Admin logins over plain HTTP

Each finding comes with a plain-language fix. You also get an overall security score.

**Traffic & intrusion monitor.** Its built-in watch (no administrator rights needed) covers:

- Someone impersonating your router (ARP spoofing)
- Unknown devices appearing
- Address conflicts
- Remote sessions into this PC

**Enable packet capture** (Windows administrator via the system prompt; `sudo` on macOS/Linux) adds:

- Port scans and rogue DHCP servers
- Devices joining, with the name they report
- MAC flooding
- A live packet viewer per device
- `.pcap` export

**Expert filters with Run.** Ready-made network-wide and per-device checks (spoofing, stealth scans, clear-text passwords, suspicious DNS, old file-sharing protocols and more). **Run** checks every packet captured so far, inside the app. The filter text is standard packet-analyser syntax you can copy.

**What a single computer can see.** On Wi-Fi or a switch, a computer sees its own traffic plus everyone's broadcasts, which is where intruders reveal themselves. Other devices' normal internet traffic only goes to its destination, so no single computer on the network can see it.

## Command-line options

| Option | Purpose |
|---|---|
| *(none)* | Open the app |
| `--port N` / `--no-open` | Choose the local port / don't open the browser |
| `--scan`, `--watch MIN` | Scan without the app and save a report (`--subnet`, `--fast`, `--no-ports`, `--out`, `--json`) |
| `--import-oui FILE` | Import the IEEE manufacturer list |
| `--demo` | Save a sample report with invented devices |

## Security

See `SECURITY.md`, `docs/SECURITY_REVIEW.md` (threat model, CWE/OWASP-mapped findings) and `docs/HARDENING_CHECKLIST.md`. Run the security tests with:

```
python -m unittest discover -s tests -v
```

## License

Apache License 2.0. See `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.md`.
