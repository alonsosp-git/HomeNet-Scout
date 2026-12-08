#!/usr/bin/env python3
"""
HomeNet Scout - home network device scanner
==================================================

Finds every device on your home network, works out what it is (IP, MAC,
manufacturer, name, device type, running services), checks it for common
common security problems, and writes an interactive HTML report with a network
topology map, device inventory and security findings.

  * Pure Python 3.8+ standard library - nothing to install.
  * Works on Windows, macOS and Linux. No admin/root rights needed.
  * Non-intrusive: ping, ARP, mDNS/Bonjour, SSDP/UPnP, NetBIOS and TCP
    connect checks on common ports. It never tries passwords or exploits.

Usage
-----
  python homenet_scout.py                 scan your network and open the report
  python homenet_scout.py --demo          sample report with made-up devices
  python homenet_scout.py --watch 15      rescan every 15 min, alert on new devices
  python homenet_scout.py --help          all options

Only scan networks that you own or have permission to test.
"""

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import http.client
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

APP = "HomeNet Scout"
VERSION = "1.0"
SYSTEM = platform.system()
IS_WIN = SYSTEM == "Windows"
IS_MAC = SYSTEM == "Darwin"
DATA_DIR = Path(os.environ.get("HOMENET_SCOUT_HOME", Path.home() / ".homenet_scout"))

try:  # never crash on consoles that can't print some characters
    sys.stdout.reconfigure(errors="replace")
except Exception:
    pass

# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP (alt)",
    88: "HTTP (alt)", 135: "MS-RPC", 139: "NetBIOS", 443: "HTTPS", 445: "SMB file sharing",
    548: "AFP file sharing", 554: "RTSP video stream", 631: "IPP printing", 1883: "MQTT",
    2323: "Telnet (alt)", 3306: "MySQL", 3389: "Remote Desktop", 5000: "Web / UPnP",
    5001: "Web (HTTPS alt)", 5432: "PostgreSQL", 5555: "Android Debug Bridge",
    5900: "VNC remote screen", 6379: "Redis", 6668: "Tuya local control", 7000: "AirPlay",
    8000: "HTTP (alt)", 8001: "Samsung TV control", 8008: "Google Cast", 8009: "Google Cast",
    8060: "Roku control", 8080: "HTTP (alt)", 8123: "Home Assistant", 8291: "MikroTik Winbox",
    8443: "HTTPS (alt)", 8883: "MQTT over TLS", 9000: "HTTP (alt)", 9100: "Printer (RAW)",
    9999: "TP-Link Kasa control", 27017: "MongoDB", 32400: "Plex Media Server",
    34567: "DVR control (XMEye)", 37777: "DVR control (Dahua)", 49152: "UPnP",
    62078: "Apple device sync", 1400: "Sonos control", 4070: "Spotify Connect",
}
HTTP_PORTS = {80, 81, 88, 443, 5000, 5001, 8000, 8080, 8123, 8443, 9000}
TLS_PORTS = {443, 5001, 8443}
BANNER_PORTS = {21, 22, 23, 2323}

CATEGORIES = {  # order = order on the map
    "router":    {"label": "Router / Gateway",    "icon": "\U0001F4E1", "color": "#4da3ff"},
    "network":   {"label": "Network equipment",   "icon": "\U0001F500", "color": "#6f8bff"},
    "computer":  {"label": "Computer",            "icon": "\U0001F4BB", "color": "#a78bfa"},
    "phone":     {"label": "Phone / Tablet",      "icon": "\U0001F4F1", "color": "#34d399"},
    "tv":        {"label": "TV / Streaming",      "icon": "\U0001F4FA", "color": "#f472b6"},
    "speaker":   {"label": "Speaker / Assistant", "icon": "\U0001F50A", "color": "#f59e0b"},
    "camera":    {"label": "Camera / Doorbell",   "icon": "\U0001F4F7", "color": "#f87171"},
    "printer":   {"label": "Printer",             "icon": "\U0001F5A8️", "color": "#7dd3fc"},
    "smarthome": {"label": "Smart home",          "icon": "\U0001F4A1", "color": "#facc15"},
    "nas":       {"label": "Storage / Server",    "icon": "\U0001F5C4️", "color": "#2dd4bf"},
    "console":   {"label": "Game console",        "icon": "\U0001F3AE", "color": "#c084fc"},
    "iot":       {"label": "Connected device",          "icon": "\U0001F50C", "color": "#fb923c"},
    "unknown":   {"label": "Unidentified",        "icon": "❓", "color": "#94a3b8"},
}

MDNS_TYPES = [
    "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_hap._tcp.local",
    "_homekit._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local",
    "_pdl-datastream._tcp.local", "_uscan._tcp.local", "_spotify-connect._tcp.local",
    "_sonos._tcp.local", "_companion-link._tcp.local", "_apple-mobdev2._tcp.local",
    "_device-info._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local", "_adisk._tcp.local",
    "_workstation._tcp.local", "_ssh._tcp.local", "_http._tcp.local", "_matter._tcp.local",
    "_matterc._udp.local", "_hue._tcp.local", "_amzn-wplay._tcp.local", "_esphomelib._tcp.local",
    "_home-assistant._tcp.local", "_androidtvremote2._tcp.local", "_mediaremotetv._tcp.local",
    "_rfb._tcp.local", "_sleep-proxy._udp.local", "_nvstream._tcp.local", "_miio._udp.local",
]
MDNS_PRETTY = {
    "_googlecast": "Google Cast", "_airplay": "AirPlay", "_raop": "AirPlay audio",
    "_hap": "HomeKit", "_homekit": "HomeKit", "_ipp": "Printing (IPP)", "_ipps": "Printing (IPPS)",
    "_printer": "Printing (LPD)", "_pdl-datastream": "Printing (RAW)", "_uscan": "Scanner",
    "_spotify-connect": "Spotify Connect", "_sonos": "Sonos", "_companion-link": "Apple Continuity",
    "_apple-mobdev2": "Apple device sync", "_device-info": "Device info", "_smb": "File sharing (SMB)",
    "_afpovertcp": "File sharing (AFP)", "_adisk": "Time Machine", "_workstation": "Workstation",
    "_ssh": "SSH", "_sftp-ssh": "SFTP", "_http": "Web page", "_matter": "Matter",
    "_matterc": "Matter (commissioning)", "_hue": "Philips Hue", "_amzn-wplay": "Amazon Fire TV",
    "_esphomelib": "ESPHome", "_home-assistant": "Home Assistant", "_androidtvremote2": "Android TV remote",
    "_mediaremotetv": "Apple TV remote", "_rfb": "Screen sharing (VNC)", "_sleep-proxy": "Bonjour sleep proxy",
    "_nvstream": "NVIDIA GameStream", "_miio": "Xiaomi Mi Home",
}
TXT_KEEP = {"fn", "md", "model", "am", "ty", "product", "usb_mfg", "usb_mdl", "mfg", "rpmd", "manufacturer",
            "friendly_name", "project_name", "board", "cpath", "devicename", "dn", "modelid"}


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
PENALTY = {"critical": 30, "high": 18, "medium": 7, "low": 2, "info": 0}

MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:-])")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

_TOOL_CACHE = {}


def _system_dir():
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260):
            return buf.value
    except Exception:
        pass
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def sys_tool(name):
    """Absolute path of an operating-system tool. Never searches the current folder or PATH,
    so a look-alike program dropped next to the app can't be run instead (CWE-427)."""
    if name in _TOOL_CACHE:
        return _TOOL_CACHE[name]
    path = None
    if IS_WIN:
        cand = os.path.join(_system_dir(), name + ".exe")
        path = cand if os.path.isfile(cand) else None
    else:
        for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
            cand = os.path.join(d, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                path = cand
                break
    _TOOL_CACHE[name] = path
    return path


def run(cmd, timeout=10):
    """Run an OS tool (absolute path, no shell); return stdout ('' on any failure)."""
    exe = sys_tool(cmd[0])
    if not exe:
        return ""
    try:
        kw = {"creationflags": 0x08000000} if IS_WIN else {}
        r = subprocess.run([exe] + list(cmd[1:]), capture_output=True, text=True, timeout=timeout,  # nosec B603
                           errors="replace", stdin=subprocess.DEVNULL, shell=False, **kw)
        return r.stdout or ""
    except Exception:
        return ""


# --------------------------------------------------------------------------
# Egress guard: this app must never talk to the internet (defense in depth)
# --------------------------------------------------------------------------

LINK_MCAST = (ipaddress.ip_network("224.0.0.0/24"), ipaddress.ip_network("239.255.255.250/32"))


def _dest_allowed(host):
    if host in ("", None):
        return True
    if host == "localhost":
        return True
    try:
        a = ipaddress.ip_address(host.split("%")[0] if isinstance(host, str) else host)
    except ValueError:
        return False                    # hostnames are never used by this app
    if a.is_multicast:
        return any(a in n for n in LINK_MCAST)
    if a.version == 4 and a == ipaddress.IPv4Address("255.255.255.255"):
        return True
    return a.is_private or a.is_loopback or a.is_link_local


class EgressBlocked(PermissionError):
    pass


def install_egress_guard():
    """Refuse any socket connection to a non-local address, process-wide."""
    if getattr(socket.socket, "_hns_guarded", False):
        return
    orig_connect, orig_connect_ex, orig_sendto = socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto

    def _check(sock, addr):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and isinstance(addr, tuple) and not _dest_allowed(addr[0]):
            raise EgressBlocked("HomeNet Scout blocked a connection to %s: it only talks to your local network." % (addr[0],))

    def connect(self, addr):
        _check(self, addr)
        return orig_connect(self, addr)

    def connect_ex(self, addr):
        _check(self, addr)
        return orig_connect_ex(self, addr)

    def sendto(self, data, *args):
        addr = args[-1]
        _check(self, addr)
        return orig_sendto(self, data, *args)
    socket.socket.connect, socket.socket.connect_ex, socket.socket.sendto = connect, connect_ex, sendto
    socket.socket._hns_guarded = True


# --------------------------------------------------------------------------
# Safe local storage and logging
# --------------------------------------------------------------------------

def ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not IS_WIN:
        try:
            os.chmod(DATA_DIR, 0o700)
        except OSError:
            pass


def write_private(path, text):
    """Atomic write, readable only by the current user (CWE-732 / partial-write corruption)."""
    ensure_data_dir()
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    if not IS_WIN:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe_text(s, limit=200):
    """Strip control / bidi characters from network-supplied text before it reaches a
    console or log (CWE-117 log injection, CWE-150 terminal escape injection)."""
    if s is None:
        return ""
    return _CTRL.sub("", str(s))[:limit]


def safe_xml(data, limit=300_000):
    """Parse XML from an untrusted device. DTDs/entities are refused outright (CWE-776, CWE-611)."""
    if not data or len(data) > limit:
        return None
    raw = data if isinstance(data, bytes) else data.encode("utf-8", "ignore")
    up = raw.upper()
    if b"<!DOCTYPE" in up or b"<!ENTITY" in up:
        return None
    try:
        return ET.fromstring(data)  # nosec B314 - DTD/entities rejected above, size capped
    except Exception:
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None                     # never follow a device's redirect off the LAN (CWE-918)


_LAN_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def norm_mac(mac):
    if not mac:
        return None
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    try:
        return ":".join("%02x" % int(p, 16) for p in parts)
    except ValueError:
        return None


def valid_unicast_mac(mac):
    if not mac or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    return not (int(mac[:2], 16) & 1)  # multicast bit


def is_random_mac(mac):
    return bool(mac) and bool(int(mac[:2], 16) & 2)  # locally administered bit


def ip_key(ip):
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except Exception:
        return default


def now_iso():
    return dt.datetime.now().replace(microsecond=0).isoformat()


def clean_text(s, limit=120):
    if not s:
        return None
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"&nbsp;|&#160;", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit] or None


# --------------------------------------------------------------------------
# MAC vendor (OUI) database
# --------------------------------------------------------------------------

def _parse_oui(raw):
    """Parse the IEEE oui.csv (or a tab-separated prefix list) into {aabbcc: vendor}."""
    entries = {}
    if raw.lstrip().startswith("Registry,") or "MA-L," in raw[:2000]:
        for row in csv.reader(io.StringIO(raw)):
            if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1] or ""):
                entries[row[1].lower()] = row[2].strip()
    else:
        for line in raw.splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) >= 2 and re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){2}", cols[0]):
                entries[cols[0].replace(":", "").lower()] = (cols[2] if len(cols) > 2 else cols[1]).strip()
    return entries


class OUIDatabase:
    """MAC-prefix -> manufacturer list. Never downloaded by the app: the user imports the public
    IEEE registry file (oui.csv) once, from the app or with --import-oui."""
    def __init__(self):
        self.lock = threading.Lock()
        self.map = {}
        self.source = "not imported"
        self.status = "missing"         # missing | ready
        self.error = None
        self.load()

    def load(self):
        path = DATA_DIR / "oui.txt"
        if not path.exists():
            return False
        try:
            entries = {}
            for line in path.read_text("utf-8", errors="replace").splitlines():
                k, _, v = line.partition("\t")
                if re.fullmatch(r"[0-9a-f]{6}", k) and v:
                    entries[k] = safe_text(v, 80)
            if len(entries) > 1000:
                with self.lock:
                    self.map = entries
                    self.source = "IEEE registry (%d manufacturers)" % len(entries)
                    self.status = "ready"
                return True
        except OSError:
            pass
        return False

    def import_text(self, raw):
        entries = _parse_oui(raw)
        if len(entries) < 1000:
            self.error = "That file doesn't look like the IEEE OUI list (oui.csv)."
            return False, self.error
        write_private(DATA_DIR / "oui.txt", "\n".join("%s\t%s" % (k, safe_text(v, 80)) for k, v in sorted(entries.items())))
        self.error = None
        self.load()
        return True, None

    def lookup(self, mac):
        if not mac:
            return None
        return self.map.get(mac.replace(":", "")[:6].lower())


# --------------------------------------------------------------------------
# Local network detection
# --------------------------------------------------------------------------

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))  # TEST-NET address: no packet is actually sent
        return s.getsockname()[0]
    except OSError:
        try:
            ip = socket.gethostbyname(socket.gethostname())
            return None if ip.startswith("127.") else ip
        except OSError:
            return None
    finally:
        s.close()


def interface_block(ip):
    if IS_WIN:
        out = run(["ipconfig", "/all"])
    elif IS_MAC:
        out = run(["ifconfig"])
    else:
        out = run(["ip", "addr"]) or run(["ifconfig"])
    blocks, cur = [], []
    for line in out.splitlines():
        if line and not line[0].isspace():
            if cur:
                blocks.append("\n".join(cur))
            cur = [line]
        else:
            cur.append(line)
    if cur:
        blocks.append("\n".join(cur))
    pat = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?!\d)")
    for b in blocks:
        if pat.search(b):
            return b
    return ""


def _mask_prefix(mask):
    try:
        return ipaddress.IPv4Network("0.0.0.0/" + mask).prefixlen
    except ValueError:
        return None


def parse_prefix(block, ip):
    m = re.search(re.escape(ip) + r"/(\d{1,2})\b", block)
    if m:
        return int(m.group(1))
    m = re.search(r"netmask\s+(0x[0-9a-fA-F]{8})", block)
    if m:
        return bin(int(m.group(1), 16)).count("1")
    for cand in IP_RE.findall(block):
        if cand.startswith("255.") and cand != "255.255.255.255":
            p = _mask_prefix(cand)
            if p is not None:
                return p
    return None


def parse_iface_name(block):
    first = block.splitlines()[0] if block else ""
    for pat in (r"^\d+:\s*([^:@\s]+)", r"^.*adapter\s+(.+?):\s*$", r"^([^:\s]+):?"):
        m = re.match(pat, first)
        if m:
            return m.group(1)
    return "?"


def parse_own_mac(block):
    for m in MAC_RE.findall(block):
        mac = norm_mac(m)
        if valid_unicast_mac(mac):
            return mac
    return None


def get_gateway():
    m = None
    if IS_WIN:
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run(["route", "print", "-4", "0.0.0.0"]), re.M)  # nosec B104 - text match, not a bind
    elif IS_MAC:
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", run(["route", "-n", "get", "default"]))
    else:
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", run(["ip", "-4", "route", "show", "default"]))
        if not m:
            try:
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    f = line.split()
                    if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
                        return socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
            except Exception:
                pass
    return m.group(1) if m else None


def validate_scan_net(text):
    """Only private IPv4 ranges, at most a /16. Public addresses are refused (no internet scanning)."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ValueError("'%s' isn't a valid network. Use a form like 192.168.1.0/24." % safe_text(text, 40))
    if net.version != 4:
        raise ValueError("Only IPv4 home networks are supported.")
    if net.num_addresses > 65536:
        raise ValueError("That network range is too large (the maximum is a /16).")
    if not net.is_private or net.is_loopback or net.is_multicast or net.is_link_local:
        raise ValueError("HomeNet Scout only scans private home-network ranges (10.x, 172.16-31.x, 192.168.x).")
    return net


def detect_network(subnet_arg, log):
    ip = get_local_ip()
    if not ip:
        raise ValueError("Couldn't find this computer's IP address - is it connected to a network?")
    block = interface_block(ip)
    prefix = parse_prefix(block, ip) or 24
    if subnet_arg:
        net = validate_scan_net(subnet_arg)
    else:
        net = ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)
        if not net.is_private:
            raise ValueError("This computer's network (%s) isn't a private home network, so it won't be scanned." % net)
        if net.num_addresses > 1024:
            log("Your network is a /%d (%d addresses); scanning the /24 around this computer. "
                "Use --subnet to scan more." % (prefix, net.num_addresses))
            net = ipaddress.ip_network(ip + "/24", strict=False)
    return {
        "ip": ip, "mac": parse_own_mac(block), "iface": parse_iface_name(block),
        "gateway": get_gateway(), "network": str(net), "net": net,
        "hostname": socket.gethostname(), "os": platform.platform(terse=True),
    }


# --------------------------------------------------------------------------
# Discovery: ping sweep + ARP table
# --------------------------------------------------------------------------

def ping(ip, timeout_ms=900):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]
    out = run(cmd, timeout=timeout_ms / 1000 + 4)
    m = re.search(r"ttl[=:\s]+(\d+)", out, re.I)
    return int(m.group(1)) if m else None


def nudge(targets):
    """Send one empty UDP datagram to each address so the OS resolves its MAC
    (finds devices that ignore ping)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for ip in targets:
        try:
            s.sendto(b"", (ip, 9))
        except OSError:
            pass
    s.close()


def read_arp_table():
    table = {}
    if not IS_WIN and not IS_MAC:
        try:
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                f = line.split()
                if len(f) >= 4 and f[2] != "0x0":
                    mac = norm_mac(f[3])
                    if valid_unicast_mac(mac):
                        table[f[0]] = mac
        except Exception:
            pass
        out = run(["ip", "-4", "neigh"])
        for line in out.splitlines():
            if "lladdr" in line and not re.search(r"FAILED|INCOMPLETE", line):
                ip = line.split()[0]
                m = MAC_RE.search(line)
                mac = norm_mac(m.group(1)) if m else None
                if valid_unicast_mac(mac):
                    table.setdefault(ip, mac)
        if table:
            return table
    out = run(["arp", "-a"] if IS_WIN else ["arp", "-an"])
    for line in out.splitlines():
        ips, macs = IP_RE.findall(line), MAC_RE.findall(line)
        if ips and macs:
            mac = norm_mac(macs[0])
            if valid_unicast_mac(mac):
                table[ips[0]] = mac
    return table


# --------------------------------------------------------------------------
# DNS / mDNS packet helpers
# --------------------------------------------------------------------------

def dns_encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("utf-8")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def dns_query(name, qtype, qid=0):
    return struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0) + dns_encode_name(name) + struct.pack("!HH", qtype, 1)


def dns_read_name(data, off):
    labels, end, hops = [], None, 0
    while True:
        if off >= len(data):
            raise ValueError("truncated")
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 30:
                raise ValueError("loop")
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def dns_parse(data):
    records = []
    try:
        _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _, off = dns_read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = dns_read_name(data, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rd, start = data[off:off + rdlen], off
            off += rdlen
            rec = {"name": name, "type": rtype, "value": None}
            if rtype == 12:
                rec["value"] = dns_read_name(data, start)[0]
            elif rtype == 1 and rdlen == 4:
                rec["value"] = socket.inet_ntoa(rd)
            elif rtype == 33 and rdlen > 6:
                rec["port"] = struct.unpack("!H", rd[4:6])[0]
                rec["value"] = dns_read_name(data, start + 6)[0]
            elif rtype == 16:
                items, i = [], 0
                while i < len(rd):
                    ln = rd[i]
                    items.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                    i += 1 + ln
                rec["value"] = items
            records.append(rec)
    except Exception:
        pass
    return records


def _strip_local(name):
    return re.sub(r"\.local\.?$", "", name or "") or None


# --------------------------------------------------------------------------
# Multicast discovery: mDNS / Bonjour and SSDP / UPnP
# --------------------------------------------------------------------------

def _mcast_socket(local_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)   # never leaves the local link
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
    except OSError:
        pass
    s.bind((local_ip, 0))              # only the LAN interface, ephemeral port
    s.settimeout(0.3)
    return s


def _collect(sock, seconds, handler):
    until = time.time() + seconds
    while time.time() < until:
        try:
            data, addr = sock.recvfrom(9000)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            handler(data, addr[0])
        except Exception:
            pass


def mdns_browse(local_ip, wait=2.5):
    info = defaultdict(lambda: {"services": set(), "instances": set(), "txt": {}, "hostnames": set(), "srv": {}})
    found_types = set()
    a_records = {}

    def handle(data, src):
        for r in dns_parse(data):
            n, v, t = r["name"], r["value"], r["type"]
            if t == 12 and v:
                if n == "_services._dns-sd._udp.local":
                    found_types.add(v)
                    info[src]["services"].add(v)
                elif re.search(r"\._(tcp|udp)\.local$", n):
                    info[src]["services"].add(n)
                    inst = v[:-len(n) - 1] if v.endswith("." + n) else v.split("._")[0]
                    if inst:
                        info[src]["instances"].add(inst.replace("\\032", " "))
            elif t == 16 and isinstance(v, list):
                for kv in v:
                    k, _, val = kv.partition("=")
                    if k.lower() in TXT_KEEP and val:
                        info[src]["txt"].setdefault(k.lower(), val[:80])
            elif t == 1 and v:
                a_records[v] = _strip_local(n)
            elif t == 33 and v:
                info[src]["hostnames"].add(_strip_local(v))
                m = re.search(r"(_[^.]+\._(?:tcp|udp)\.local)$", n)
                if m and r.get("port"):
                    info[src]["srv"].setdefault(m.group(1), r["port"])

    try:
        s = _mcast_socket(local_ip)
    except OSError:
        return {}
    try:
        s.sendto(dns_query("_services._dns-sd._udp.local", 12), ("224.0.0.251", 5353))
        _collect(s, wait, handle)
        types = sorted(set(MDNS_TYPES) | {t for t in found_types if t.endswith(".local")})
        for t in types:
            try:
                s.sendto(dns_query(t, 12), ("224.0.0.251", 5353))
            except OSError:
                pass
            time.sleep(0.01)
        _collect(s, wait, handle)
    finally:
        s.close()
    for ip, host in a_records.items():
        if host:
            info[ip]["hostnames"].add(host)
    return dict(info)


def mdns_reverse(ip, timeout=0.8):
    """Ask the device itself (unicast mDNS) for its .local name."""
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(dns_query(rev, 12, qid=0x4e53), (ip, 5353))
        data, _ = s.recvfrom(4096)
        for r in dns_parse(data):
            if r["type"] == 12 and r["value"]:
                return _strip_local(r["value"])
    except OSError:
        pass
    finally:
        s.close()
    return None


def ssdp_discover(local_ip, wait=3.0):
    found = defaultdict(lambda: {"server": None, "locations": set(), "st": set()})
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()

    def handle(data, src):
        text = data.decode("utf-8", "replace")
        hdr = {}
        for line in text.split("\r\n")[1:]:
            k, _, v = line.partition(":")
            if v:
                hdr[k.strip().lower()] = v.strip()
        f = found[src]
        f["server"] = f["server"] or hdr.get("server")
        if hdr.get("location"):
            f["locations"].add(hdr["location"])
        if hdr.get("st"):
            f["st"].add(hdr["st"])

    try:
        s = _mcast_socket(local_ip)
    except OSError:
        return {}
    try:
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
            time.sleep(0.1)
        _collect(s, wait, handle)
    finally:
        s.close()
    return dict(found)


def fetch_upnp(location, net):
    try:
        u = urllib.parse.urlparse(location)
        if u.scheme != "http" or ipaddress.ip_address(u.hostname) not in net:
            return None
        with _LAN_OPENER.open(location, timeout=2.5) as r:  # nosec B310 - LAN http only, redirects refused
            data = r.read(300_001)
        root = safe_xml(data)
    except Exception:
        return None
    if root is None:
        return None

    def first(tag):
        for el in root.iter():
            if el.tag.split("}")[-1] == tag and el.text and el.text.strip():
                return el.text.strip()[:100]
        return None
    out = {k: safe_text(first(k), 100) or None for k in ("friendlyName", "manufacturer", "modelName", "modelNumber",
                                                           "modelDescription", "deviceType")}
    return out if any(out.values()) else None


# --------------------------------------------------------------------------
# Per-host probes
# --------------------------------------------------------------------------

def netbios_name(ip, timeout=0.8):
    q = (struct.pack("!HHHHHH", 0x4E53, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\x00"
         + struct.pack("!HH", 0x21, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (ip, 137))
        data, _ = s.recvfrom(2048)
        _, off = dns_read_name(data, 12)
        off += 10
        count = data[off]
        off += 1
        for _ in range(count):
            entry = data[off:off + 18]
            off += 18
            name = entry[:15].decode("ascii", "replace").strip()
            if entry[15] == 0 and not (struct.unpack("!H", entry[16:18])[0] & 0x8000) and name:
                return name
    except Exception:
        pass
    finally:
        s.close()
    return None


def reverse_dns(ip, dns_server=None, timeout=1.5):
    """PTR lookup sent straight to your router (a LAN address) - never to an internet resolver."""
    if not dns_server:
        return None
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        qid = secrets.randbelow(65535)
        s.sendto(dns_query(rev, 12, qid=qid)[:2] + b"\x01\x00" + dns_query(rev, 12, qid=qid)[4:], (dns_server, 53))
        data, src = s.recvfrom(4096)
        if src[0] != dns_server or struct.unpack("!H", data[:2])[0] != qid:
            return None
        for r in dns_parse(data):
            if r["type"] == 12 and r["value"]:
                return safe_text(r["value"], 120)
    except Exception:
        return None
    finally:
        s.close()
    return None


def tcp_open(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def grab_banner(ip, port, timeout=2.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(512)
    except Exception:
        return None
    data = re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf0-\xfa]", b"", data)  # strip telnet negotiation
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in data.decode("latin-1"))
    return clean_text(text, 120)


def http_probe(ip, port, timeout=2.5):
    tls = port in TLS_PORTS
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "Mozilla/5.0 (HomeNet Scout)", "Connection": "close"})
        r = conn.getresponse()
        body = r.read(65536).decode("utf-8", "replace")
        conn.close()
    except Exception:
        return None
    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    auth = r.getheader("WWW-Authenticate")
    realm = re.search(r'realm="?([^",]+)', auth or "")
    return {"port": port, "tls": tls, "status": r.status, "server": clean_text(r.getheader("Server"), 80),
            "title": clean_text(t.group(1) if t else None, 80),
            "realm": clean_text(realm.group(1) if realm else None, 60),
            "login": bool(auth) or r.status in (401, 403) or bool(re.search(r"type=[\"']?password", body, re.I))}


# --------------------------------------------------------------------------
# Device-specific identification probes (read-only "who are you?" requests)
# --------------------------------------------------------------------------

UA = "Mozilla/5.0 (HomeNet Scout)"


def http_get(ip, port, path, timeout=2.5, tls=False, limit=200_000):
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": UA, "Connection": "close", "Accept": "*/*"})
        r = conn.getresponse()
        body = r.read(limit).decode("utf-8", "replace")
        conn.close()
        return r.status, body
    except Exception:
        return None, None


def _jget(ip, port, path, **kw):
    st, body = http_get(ip, port, path, **kw)
    if st == 200 and body:
        try:
            j = json.loads(body)
            return j if isinstance(j, dict) else None
        except ValueError:
            return None
    return None


def _xml_fields(body, *tags):
    out = {}
    root = safe_xml(body.encode("utf-8", "ignore") if isinstance(body, str) else body)
    if root is None:
        return out
    for el in root.iter():
        t = el.tag.split("}")[-1]
        if t in tags and t not in out and el.text and el.text.strip():
            out[t] = el.text.strip()[:80]
    return out


def _pinfo(name, model, maker, kind, source):
    c = lambda x: clean_text(str(x), 60) if x else None
    info = {"name": c(name), "model": c(model), "maker": c(maker), "kind": kind, "source": source}
    return info if (info["name"] or info["model"]) else None


SPOTIFY_KIND = {"SPEAKER": "speaker", "AVR": "speaker", "AUDIO_DONGLE": "speaker", "TV": "tv", "STB": "tv",
                "CAST_VIDEO": "tv", "GAME_CONSOLE": "console", "COMPUTER": "computer", "SMARTPHONE": "phone",
                "TABLET": "phone", "SMARTWATCH": "phone"}


def identify_probe(ip, what):
    try:
        if what == "cast":
            j = _jget(ip, 8008, "/setup/eureka_info?params=name,device_info")
            if j:
                di = j.get("device_info") or {}
                return _pinfo(j.get("name"), di.get("model_name") or di.get("product_name"),
                              di.get("manufacturer"), None, "Google Cast")
        elif what == "samsung":
            j = _jget(ip, 8001, "/api/v2/")
            if j:
                dev = j.get("device") or {}
                kind = "tv" if "tv" in str(dev.get("type", "")).lower() else None
                return _pinfo(dev.get("name") or j.get("name"), dev.get("modelName") or dev.get("model"),
                              "Samsung", kind, "Samsung TV")
        elif what == "roku":
            st, body = http_get(ip, 8060, "/query/device-info")
            if st == 200 and body:
                f = _xml_fields(body, "user-device-name", "friendly-model-name", "model-name", "vendor-name")
                return _pinfo(f.get("user-device-name"), f.get("friendly-model-name") or f.get("model-name"),
                              f.get("vendor-name") or "Roku", "tv", "Roku")
        elif what == "sonos":
            st, body = http_get(ip, 1400, "/xml/device_description.xml")
            if st == 200 and body:
                f = _xml_fields(body, "roomName", "displayName", "modelName")
                return _pinfo(f.get("roomName"), f.get("displayName") or f.get("modelName"), "Sonos", "speaker", "Sonos")
        elif what == "hue":
            j = _jget(ip, 80, "/api/config")
            if j and (j.get("bridgeid") or j.get("modelid")):
                return _pinfo(j.get("name"), "Hue Bridge " + str(j.get("modelid") or ""), "Philips Hue", "smarthome", "Hue bridge")
        elif what == "shelly":
            j = _jget(ip, 80, "/shelly")
            if j and (j.get("type") or j.get("model") or j.get("app")):
                return _pinfo(j.get("name"), j.get("model") or j.get("type") or j.get("app"), "Shelly", "smarthome", "Shelly")
        elif isinstance(what, tuple) and what[0] == "spotify":
            _, port, path = what
            path = path if path.startswith("/") else "/" + path
            j = _jget(ip, port, path + "?action=getInfo&version=2.7.1")
            if j and (j.get("remoteName") or j.get("modelDisplayName")):
                return _pinfo(j.get("remoteName"), j.get("modelDisplayName"), j.get("brandDisplayName"),
                              SPOTIFY_KIND.get(str(j.get("deviceType", "")).upper()), "Spotify Connect")
    except Exception:
        return None
    return None


def probe_adb(ip, timeout=2.5):
    """Send the standard ADB 'connect' greeting (no commands are run) to learn whether the
    debug port accepts connections without on-screen approval."""
    payload = b"host::\x00"
    cmd = 0x4E584E43  # 'CNXN'
    hdr = struct.pack("<6I", cmd, 0x01000000, 4096, len(payload), sum(payload) & 0xFFFFFFFF, cmd ^ 0xFFFFFFFF)
    try:
        with socket.create_connection((ip, 5555), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(hdr + payload)
            data = b""
            while len(data) < 24:
                chunk = s.recv(24 - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) < 24:
                return {"state": "unknown"}
            tag = data[:4]
            if tag == b"AUTH":
                return {"state": "auth"}
            if tag == b"CNXN":
                n = min(struct.unpack("<I", data[12:16])[0], 4096)
                body = b""
                try:
                    while len(body) < n:
                        chunk = s.recv(n - len(body))
                        if not chunk:
                            break
                        body += chunk
                except OSError:
                    pass
                txt = body.decode("latin-1", "replace")
                m = re.search(r"ro\.product\.model=([^;\x00]+)", txt)
                return {"state": "open", "model": m.group(1).strip()[:40] if m else None}
            return {"state": "unknown"}
    except Exception:
        return None


# --------------------------------------------------------------------------
# Full scan
# --------------------------------------------------------------------------

class Cancelled(Exception):
    pass


class Progress:
    """Tracks scan progress so the web UI (or the console) can show it."""
    STAGES = ["Finding devices", "Listening for announcements", "Asking devices for names",
              "Checking services", "Identifying devices"]

    def __init__(self, log=print):
        self.log_fn = log
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.state = "idle"     # idle | running | done | error | cancelled
        self.stage = 0
        self.done = self.total = 0
        self.found = 0
        self.lines = []
        self.error = None
        self.started = None

    def log(self, msg):
        with self.lock:
            self.lines = (self.lines + [msg])[-40:]
        self.log_fn(msg)

    def set_stage(self, i, msg, total=0):
        self.check()
        with self.lock:
            self.stage, self.done, self.total = i, 0, total
        self.log("[%d/5] %s" % (i, msg))

    def tick(self, n=1):
        with self.lock:
            self.done += n

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()

    def snapshot(self):
        with self.lock:
            frac = (self.done / self.total) if self.total else 0.0
            pct = 0 if self.state == "idle" else 100 if self.state == "done" else \
                int(((max(self.stage, 1) - 1) + min(frac, 1)) / 5 * 100)
            return {"state": self.state, "stage": self.stage, "stages": self.STAGES, "percent": pct,
                    "done": self.done, "total": self.total, "found": self.found, "log": self.lines[-12:],
                    "error": self.error, "elapsed": round(time.time() - self.started, 1) if self.started else 0}


def _pmap(fn, items, workers, prog):
    """Thread-pool map that updates progress and stops early on cancel."""
    out = [None] * len(items)
    if not items:
        return out
    with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, len(items)))) as ex:
        futs = {ex.submit(fn, it): i for i, it in enumerate(items)}
        try:
            for f in cf.as_completed(futs):
                out[futs[f]] = f.result()
                prog.tick()
                if prog.cancel.is_set():
                    for g in futs:
                        g.cancel()
                    raise Cancelled()
        except Cancelled:
            raise
    return out


def scan(ctx, opts, prog):
    """opts: dict with ports(bool), fast(bool), timeout(float), ping_timeout(int)."""
    net, me = ctx["net"], ctx["ip"]
    targets = [str(h) for h in net.hosts() if str(h) != me]
    t0 = time.time()
    fast = opts.get("fast", False)
    ping_to = opts.get("ping_timeout", 500 if fast else 900)
    tcp_to = opts.get("timeout", 0.35 if fast else 0.6)

    prog.set_stage(1, "Looking for devices on %s (%d addresses)..." % (net, len(targets)), len(targets))
    nudge(targets)
    ttl = {}
    for ip, t in zip(targets, _pmap(lambda h: ping(h, ping_to), targets, 128, prog)):
        if t:
            ttl[ip] = t
    prog.found = len(ttl) + 1

    prog.set_stage(2, "Listening for Bonjour/mDNS and UPnP announcements...", 0)
    res = {}
    th = [threading.Thread(target=lambda: res.__setitem__("mdns", mdns_browse(me, 1.5 if fast else 2.5)), daemon=True),
          threading.Thread(target=lambda: res.__setitem__("ssdp", ssdp_discover(me, 2.0 if fast else 3.0)), daemon=True)]
    for t in th:
        t.start()
    deadline = time.time() + 12
    for t in th:
        while t.is_alive() and time.time() < deadline:
            t.join(0.2)
            prog.check()
    mdns, ssdp = res.get("mdns", {}), res.get("ssdp", {})

    arp = read_arp_table()
    in_net = lambda ip: ip != me and ipaddress.ip_address(ip) in net
    alive = {ip for ip in arp if in_net(ip)} | set(ttl)
    alive |= {ip for ip in list(mdns) + list(ssdp) if in_net(ip)}
    alive.add(me)
    prog.found = len(alive)
    prog.log("      %d devices found." % len(alive))

    hosts = {}
    for ip in alive:
        md = mdns.get(ip, {})
        hosts[ip] = {
            "ip": ip, "mac": ctx["mac"] if ip == me else arp.get(ip), "ttl": ttl.get(ip),
            "rdns": None, "netbios": None,
            "mdns_name": next(iter(sorted(h for h in md.get("hostnames", ()) if h)), None),
            "mdns": {"services": sorted(md.get("services", ())), "instances": sorted(md.get("instances", ())),
                     "txt": md.get("txt", {}), "srv": md.get("srv", {})},
            "ssdp": None, "upnp": None, "ports": [], "banners": {}, "http": [], "probe": None, "adb": None,
        }
        if ip in ssdp:
            sd = ssdp[ip]
            hosts[ip]["ssdp"] = {"server": sd["server"], "st": sorted(sd["st"])[:12]}

    prog.set_stage(3, "Asking devices for their names...", len(hosts))

    def names(ip):
        h = hosts[ip]
        h["rdns"] = reverse_dns(ip, ctx.get("gateway"))
        h["netbios"] = netbios_name(ip)
        if not h["mdns_name"]:
            h["mdns_name"] = mdns_reverse(ip)
        if ip in ssdp:
            for loc in sorted(ssdp[ip]["locations"])[:3]:
                info = fetch_upnp(loc, net)
                if info:
                    h["upnp"] = info
                    break
    _pmap(names, list(hosts), 48, prog)
    hosts[me]["rdns"] = hosts[me]["rdns"] or ctx["hostname"]

    if opts.get("ports", True):
        ports = sorted(PORTS)
        jobs = [(ip, p) for ip in hosts for p in ports]
        prog.set_stage(4, "Checking %d common service ports on %d devices..." % (len(ports), len(hosts)), len(jobs))
        for (ip, p), ok in zip(jobs, _pmap(lambda j: tcp_open(j[0], j[1], tcp_to), jobs, 256, prog)):
            if ok:
                hosts[ip]["ports"].append(p)

        vendor_of = opts.get("vendor") or (lambda mac: None)
        probes = []
        for ip, h in hosts.items():
            P = set(h["ports"])
            for p in h["ports"]:
                if p in HTTP_PORTS:
                    probes.append(("http", ip, p))
                elif p in BANNER_PORTS and not fast:
                    probes.append(("banner", ip, p))
            v = (vendor_of(h["mac"]) or "").lower()
            svcs = " ".join(h["mdns"]["services"])
            if 8008 in P:
                probes.append(("id", ip, "cast"))
            if 8001 in P:
                probes.append(("id", ip, "samsung"))
            if 8060 in P:
                probes.append(("id", ip, "roku"))
            if 1400 in P:
                probes.append(("id", ip, "sonos"))
            sp = h["mdns"]["srv"].get("_spotify-connect._tcp.local")
            if sp or 4070 in P:
                probes.append(("id", ip, ("spotify", sp or 4070, h["mdns"]["txt"].get("cpath") or "/zc")))
            if 80 in P and ("_hue" in svcs or "philips" in v or "signify" in v):
                probes.append(("id", ip, "hue"))
            if 80 in P and any(x in v for x in ("espressif", "shelly", "allterco")):
                probes.append(("id", ip, "shelly"))
            if 5555 in P:
                probes.append(("adb", ip, 5555))
        prog.set_stage(5, "Identifying devices (web pages, banners, device APIs)...", len(probes))

        def probe(job):
            kind, ip, p = job
            if kind == "http":
                return http_probe(ip, p)
            if kind == "banner":
                return grab_banner(ip, p)
            if kind == "adb":
                return probe_adb(ip)
            return identify_probe(ip, p)
        for (kind, ip, p), result in zip(probes, _pmap(probe, probes, 48, prog)):
            if not result:
                continue
            h = hosts[ip]
            if kind == "http":
                h["http"].append(result)
            elif kind == "banner":
                h["banners"][str(p)] = result
            elif kind == "adb":
                h["adb"] = result
            else:
                cur = h["probe"] or {}
                for k, val in result.items():
                    if val and not cur.get(k):
                        cur[k] = val
                h["probe"] = cur
    else:
        prog.log("Service checks skipped.")

    return list(hosts.values()), round(time.time() - t0, 1)


# --------------------------------------------------------------------------
# Identification
# --------------------------------------------------------------------------

CAMERA_V = ("hikvision", "dahua", "reolink", "wyze", "arlo", "amcrest", "uniview", "axis communications",
            "foscam", "hanwha", "lorex", "swann", "ezviz", "immedia", "eufy", "imou")
PRINTER_V = ("canon", "seiko epson", "epson", "brother industries", "lexmark", "kyocera", "xerox", "ricoh",
             "konica", "sharp corporation")
NAS_V = ("synology", "qnap", "western digital", "buffalo", "asustor", "seagate", "terramaster")
NETWORK_V = ("ubiquiti", "netgear", "tp-link", "asustek", "linksys", "eero", "mikrotik", "routerboard", "cisco",
             "aruba", "d-link", "zyxel", "arris", "technicolor", "sagemcom", "tenda", "mercusys", "plume",
             "cudy", "juniper", "ruckus", "fortinet", "engenius", "huawei", "zte", "commscope", "sercomm",
             "askey", "actiontec", "calix", "nokia", "vantiva", "humax", "gl technologies", "openmesh")
PHONE_V = ("samsung", "xiaomi", "oneplus", "oppo", "vivo", "huawei", "motorola", "honor", "realme", "zte",
           "hmd global", "htc", "nothing technology", "fairphone")
TV_V = ("lg electronics", "vizio", "tcl", "hisense", "sony", "samsung", "panasonic", "sharp", "philips",
        "funai", "toshiba", "skyworth", "roku")
PC_V = ("intel", "dell", "lenovo", "micro-star", "giga-byte", "gigabyte", "asustek", "realtek", "liteon",
        "lite-on", "hewlett packard", "hp inc", "microsoft", "acer", "pegatron", "quanta", "compal", "wistron",
        "framework", "rivet networks", "killer")
IOT_MODULE_V = ("espressif", "murata", "azurewave", "hon hai", "foxconn", "universal global", "gaoshengda",
                "beken", "silicon labs", "texas instruments", "amlogic", "allwinner", "rockchip", "cypress",
                "nordic", "particle", "seeed", "chongqing", "hangzhou", "shenzhen", "guangdong", "realtek",
                "mediatek", "tuya", "ampak", "bouffalo", "winner micro", "lumi united")
SMART_V = [
    (("philips lighting", "signify"), "Philips Hue bridge / smart light"),
    (("ecobee", "honeywell", "resideo"), "Smart thermostat"),
    (("nest labs",), "Google Nest device"),
    (("tuya",), "Tuya smart device (plug / bulb / sensor)"),
    (("shelly", "allterco"), "Shelly smart relay"),
    (("itead",), "Sonoff smart switch"),
    (("lifx", "wiz ", "sengled", "govee", "nanoleaf", "yeelight"), "Smart light"),
    (("belkin",), "Wemo smart plug"),
    (("irobot", "ecovacs", "roborock", "dreame"), "Robot vacuum"),
    (("chamberlain",), "Smart garage door opener"),
    (("ikea",), "IKEA smart home hub"),
    (("lumi united", "aqara"), "Aqara smart home hub"),
    (("meross",), "Meross smart plug"),
    (("rachio",), "Smart sprinkler controller"),
    (("august home", "yale", "assa abloy", "schlage", "allegion"), "Smart lock"),
    (("smartthings", "samjin"), "SmartThings hub"),
    (("espressif",), "Smart device (ESP Wi-Fi chip)"),
]


def classify(d):
    """Return (category, label, basis) for a device record."""
    v = (d.get("vendor") or "").lower()
    svcs = " ".join(d["mdns"]["services"]).lower()
    txt = d["mdns"]["txt"]
    pr = d.get("probe") or {}
    adb = d.get("adb") or {}
    model = " ".join(str(txt.get(k, "")) for k in ("md", "model", "am", "rpmd", "ty", "product", "usb_mdl", "modelid",
                                                    "project_name", "board")).lower()
    model += " " + " ".join(str(pr.get(k) or "") for k in ("model", "maker")).lower() + " " + str(adb.get("model") or "").lower()
    up = d.get("upnp") or {}
    upblob = " ".join(str(x) for x in up.values() if x).lower()
    names = " ".join(filter(None, [d.get("rdns"), d.get("netbios"), d.get("mdns_name")] + d["mdns"]["instances"]
                            + [up.get("friendlyName"), pr.get("name"), txt.get("friendly_name")])).lower()
    web = " ".join("%s %s %s" % (h.get("title") or "", h.get("server") or "", h.get("realm") or "") for h in d["http"]).lower()
    ban = " ".join(d["banners"].values()).lower()
    ssdp = " ".join((d.get("ssdp") or {}).get("st", [])).lower() + " " + str((d.get("ssdp") or {}).get("server") or "").lower()
    allt = " ".join([v, model, upblob, names, web, ban, svcs, ssdp])
    P = set(d["ports"])
    ttl = d.get("ttl") or 0
    has = lambda s, *w: any(x in s for x in w)

    if d.get("is_self"):
        return "computer", "This computer (scanner)", "This is the computer running the scan"
    if d.get("is_gateway"):
        brand = short_vendor(d.get("vendor")) or next((b.title() for b in ("huawei", "zte", "nokia", "sagemcom", "technicolor",
                                                                            "arris", "tp-link", "mercusys", "netgear", "asus")
                                                       if b in allt), None)
        if has(allt, "ont", "gpon", "echolife", "hg8", "eg8", "fiber", "fibra", "optical"):
            return "router", "%sfiber modem / router (ONT)" % (brand + " " if brand else ""), "Default gateway; fiber terminal web page"
        return "router", ("%s router / gateway" % brand) if brand else "Router / Gateway", "Default gateway of your network"

    # a device API told us exactly what it is
    if pr.get("kind") and (pr.get("model") or pr.get("maker")):
        return pr["kind"], brand_model(pr.get("maker"), pr.get("model")) or CATEGORIES[pr["kind"]]["label"], \
            "Asked the device directly (%s)" % pr.get("source")

    # Google Cast family
    if "_googlecast" in svcs or (P & {8008, 8009} and "google" in v):
        if has(model, "google home", "nest mini", "nest audio", "nest hub", "home mini", "google nest", "nest wifi"):
            return "speaker", "Google Nest speaker / display", "Announces Google Cast (mDNS)"
        if has(model + names, "chromecast", "google tv"):
            return "tv", "Chromecast / Google TV", "Announces Google Cast (mDNS)"
        if has(allt, "tv", "bravia", "shield"):
            return "tv", "Smart TV (Google Cast)", "Announces Google Cast (mDNS)"
        return "tv", "Google Cast device", "Announces Google Cast (mDNS)"

    # Apple
    apple_model = re.search(r"(iphone|ipad|appletv|audioaccessory|macbook|imac|macmini|macpro|mac\d+,\d+|watch\d)", model)
    if "apple" in v or apple_model or has(names, "iphone", "ipad", "macbook", "imac", "homepod", "apple-tv", "appletv"):
        src = "Apple model ID (mDNS)" if apple_model else ("MAC manufacturer" if "apple" in v else "Device name")
        if has(model + names, "appletv", "apple tv", "apple-tv"):
            return "tv", "Apple TV", src
        if has(model + names, "audioaccessory", "homepod"):
            return "speaker", "HomePod", src
        if has(model + names, "iphone"):
            return "phone", "iPhone", src
        if has(model + names, "ipad"):
            return "phone", "iPad", src
        if has(model + names, "macbook", "imac", "macmini", "macpro", "mac") or P & {22, 445, 548, 5900}:
            return "computer", "Mac", src
        if 62078 in P:
            return "phone", "iPhone / iPad", "Apple sync port 62078 open"
        return "phone", "Apple device (iPhone / iPad / Watch)", src
    if 62078 in P:
        return "phone", "iPhone / iPad", "Apple sync port 62078 open"

    if "_sonos" in svcs or "sonos" in v or "sonos" in upblob:
        return "speaker", "Sonos speaker", "Sonos identification"
    if "roku" in v or 8060 in P or "roku" in upblob:
        return "tv", "Roku streaming device", "Roku identification"
    if "amazon" in v or "_amzn-wplay" in svcs or has(names, "amazon-", "echo", "kindle", "fire-tv", "firetv"):
        if 5555 in P or str(adb.get("model") or "").upper().startswith("AFT"):
            return "tv", "Amazon Fire OS device (Fire TV / Echo Show)", "Amazon device with Android debug port"
        if "_amzn-wplay" in svcs or has(names + upblob, "fire tv", "firetv", "fire-tv", "aft"):
            return "tv", "Amazon Fire TV", "Amazon identification"
        if "kindle" in names:
            return "phone", "Amazon Kindle / Fire tablet", "Device name"
        if has(v + names, "ring"):
            return "camera", "Ring doorbell / camera", "Device name"
        return "speaker", "Amazon Echo / Alexa device", "MAC manufacturer (Amazon)"
    if "ring llc" in v or has(names, "ring-"):
        return "camera", "Ring doorbell / camera", "MAC manufacturer"

    # cameras & recorders
    if has(v, *CAMERA_V) or P & {554, 34567, 37777} or has(allt, "ipcam", "ip camera", "nvr", "dvr", "netsurveillance", "webcam"):
        if P & {34567, 37777} or has(allt, "nvr", "dvr", "netsurveillance"):
            return "camera", "Video recorder (DVR / NVR)", "Recorder ports / web page"
        return "camera", "IP camera", "Camera maker or video stream port (RTSP)"

    # printers
    if (has(svcs, "_ipp", "_printer", "_pdl-datastream", "_uscan") or P & {9100, 631}
            or has(v, *PRINTER_V) or has(allt, "printer", "laserjet", "officejet", "deskjet", "envy ", "pixma", "ecotank")):
        mk = next((x for x in ("hp", "canon", "epson", "brother", "lexmark", "kyocera", "xerox", "ricoh")
                   if x in (v + " " + model + " " + names)), None)
        return "printer", ("%s printer" % mk.upper() if mk == "hp" else "%s printer" % mk.title()) if mk else "Printer", "Printing service / port"

    # game consoles
    if has(v, "nintendo", "sony interactive", "valve") or has(names + upblob, "xbox", "playstation", "ps5", "ps4", "nintendo", "steamdeck", "steam deck", "game-console"):
        lab = ("Nintendo Switch" if "nintendo" in allt else "PlayStation" if has(allt, "sony interactive", "playstation", "ps5", "ps4")
               else "Xbox" if "xbox" in allt else "Steam Deck" if "valve" in v or "steam" in names else "Game console")
        return "console", lab, "Console maker / name"

    # storage & media servers
    if has(v, *NAS_V) or "_adisk" in svcs or 32400 in P or has(allt, "synology", "diskstation", "qnap", "truenas", "unraid", "openmediavault"):
        if 32400 in P and not has(v, *NAS_V):
            return "nas", "Plex media server", "Plex port 32400 open"
        return "nas", "NAS / network storage", "Storage maker or service"

    # smart-home hubs & devices
    if 8123 in P or "_home-assistant" in svcs or "home assistant" in web:
        return "smarthome", "Home Assistant hub", "Home Assistant service"
    if "_hue" in svcs:
        return "smarthome", "Philips Hue bridge", "Philips Hue service (mDNS)"
    if "_esphomelib" in svcs:
        return "smarthome", "ESPHome smart device", "ESPHome service (mDNS)"
    if 9999 in P and "tp-link" in v:
        return "smarthome", "TP-Link Kasa smart plug / bulb", "Kasa control port 9999"
    if 6668 in P:
        return "smarthome", "Tuya smart device (plug / bulb / sensor)", "Tuya control port 6668"
    for keys, label in SMART_V:
        if has(v, *keys):
            return "smarthome", label, "MAC manufacturer"
    if has(svcs, "_hap", "_homekit"):
        return "smarthome", "HomeKit accessory", "HomeKit service (mDNS)"
    if has(svcs, "_matter"):
        return "smarthome", "Matter smart device", "Matter service (mDNS)"
    if "_miio" in svcs:
        return "smarthome", "Xiaomi Mi Home device", "Mi Home service (mDNS)"

    # TVs
    tv_hint = has(upblob + names + web + ssdp, "mediarenderer", " tv", "tv ", "-tv", "_tv", "bravia", "webos", "tizen",
                  "smarttv", "smart tv", "dial", "androidtv", "android tv") or P & {8001, 8002} or "_androidtvremote2" in svcs
    if tv_hint:
        brand = next((b for b in ("samsung", "lg", "sony", "vizio", "tcl", "hisense", "philips", "panasonic", "roku")
                      if b in (v + " " + upblob + " " + names)), None)
        return "tv", ("%s smart TV" % (brand.upper() if brand in ("lg", "tcl") else brand.title())) if brand else "Smart TV / media player", "TV / media service"

    # phones by name
    if has(names, "android", "galaxy", "pixel", "sm-", "redmi", "oneplus", "phone", "huawei", "moto ", "moto-", "oppo", "vivo"):
        return "phone", "Android phone / tablet" if "iphone" not in names else "iPhone", "Device name"

    # network gear
    if (has(v, *NETWORK_V) and (53 in P or has(allt, "router", "access point", "mesh", "extender", "wifi", "wi-fi",
                                                 "unifi", "deco", "orbi", "eero", "switch", "wlanaccesspoint", "wfa")))\
            or has(upblob + ssdp, "internetgatewaydevice", "wlanaccesspoint", "wfadevice") or 8291 in P:
        return "network", "Wi-Fi access point / mesh / switch", "Network equipment maker / services"

    if has(allt, "dgs-", "des-", "dxs-", "tl-sg", "gs105", "gs108", "gs308", "gs316", "managed switch", "smart switch",
           "web smart", "easy smart", "sg108", "sg116") or has(web, "switch"):
        return "network", "Managed network switch", "Switch management page"

    # computers
    if P & {135, 139, 445, 3389} or (64 < ttl <= 128):
        return "computer", "Windows PC", "Windows services / TTL 128"
    if "raspberry" in v:
        return "computer", "Raspberry Pi", "MAC manufacturer"
    if has(v, "vmware", "virtualbox", "qemu", "pcs systemtechnik"):
        return "computer", "Virtual machine", "Virtual network adapter"
    if "_workstation" in svcs or has(v, *PC_V) and not has(v, *IOT_MODULE_V[:6]):
        return "computer", "Computer / laptop", "MAC manufacturer / workstation service"
    if 22 in P and ttl and ttl <= 64:
        return "computer", "Linux / Unix device", "SSH open, TTL 64"

    # phones by maker
    if has(v, *PHONE_V):
        brand = next(b for b in PHONE_V if b in v)
        return "phone", "%s phone / tablet" % brand.title(), "MAC manufacturer"
    if has(v, *TV_V):
        return "tv", "%s device (TV / media)" % v.split()[0].title(), "MAC manufacturer"
    if "google" in v:
        return "smarthome", "Google / Nest device", "MAC manufacturer"
    if has(v, *NETWORK_V):
        brand = short_vendor(d.get("vendor"))
        if P and P <= {22, 23, 53, 80, 443, 1900, 5000, 8080, 8443, 49152, 20005}:
            return "network", "%s Wi-Fi router / access point" % brand, "Network maker + router-style services"
        return "network", "%s mesh node / extender / access point" % brand, "MAC manufacturer (networking brand)"
    if P & {1883, 8883}:
        return "iot", "Smart-home hub / MQTT broker", "MQTT port open"
    if has(v, *IOT_MODULE_V):
        return "iot", "Connected device (Wi-Fi module)", "MAC manufacturer (chip/module maker)"
    if d.get("random_mac"):
        if ttl and ttl <= 64 and 62078 not in P:
            return "phone", "Likely Android phone", "Private Wi-Fi address, no Apple services"
        return "phone", "Phone / tablet / laptop (private Wi-Fi address)", "Randomized MAC address"
    if v:
        return "unknown", "%s device" % v.split(",")[0][:30], "MAC manufacturer only"
    return "unknown", "Unidentified device", "Not enough information"


def os_hint(d):
    ttl = d.get("ttl")
    b = " ".join(d["banners"].values())
    hints = []
    m = re.search(r"SSH-[\d.]+-(\S+)", b)
    if m:
        hints.append(m.group(1).replace("_", " "))
    if ttl:
        hints.append("Windows family" if 64 < ttl <= 128 else "Embedded / network OS" if ttl > 128
                     else "Linux / Android / macOS / iOS")
    return " - ".join(hints) or None


VENDOR_FIX = {"tp-link": "TP-Link", "tp-link systems": "TP-Link", "d-link": "D-Link", "zte": "ZTE", "lg": "LG",
              "hp": "HP", "tcl": "TCL", "asustek": "ASUS", "hon hai": "Foxconn", "avm": "AVM", "ubiquiti": "Ubiquiti",
              "seiko": "Epson", "hangzhou hikvision": "Hikvision", "zhejiang dahua": "Dahua"}
VENDOR_DROP = r"\b(co|corp|corporation|inc|ltd|limited|llc|gmbh|ag|sa|s\.a|bv|b\.v|plc|pte|technologies|technology|" \
              r"electronics|communications|international|industries|industrial|holdings|group|digital|systems|" \
              r"network|networks|trading|company|mobile|device|devices|computer|incorporated|manufacturing)\b\.?"


CN_PLACES = {"shenzhen", "hangzhou", "guangzhou", "zhejiang", "beijing", "shanghai", "guangdong", "xiamen", "dongguan",
             "fujian", "jiangsu", "chongqing", "suzhou", "ningbo", "qingdao", "wuhan", "chengdu", "nanjing", "huizhou",
             "zhuhai", "foshan", "hefei", "tianjin", "sichuan", "anhui", "shandong", "hunan", "taizhou"}


def short_vendor(v):
    """'TP-LINK TECHNOLOGIES CO.,LTD.' -> 'TP-Link', 'Samsung Electronics Co.,Ltd' -> 'Samsung'."""
    if not v:
        return None
    t = re.sub(r"\(.*?\)", " ", v)
    t = re.sub(VENDOR_DROP, " ", t, flags=re.I)
    t = re.sub(r"[,.]", " ", t)
    words = [w for w in t.split() if w]
    while len(words) > 1 and words[0].lower() in CN_PLACES:
        words = words[1:]
    if not words:
        return v.split()[0]
    t = " ".join(words[:2]) if len(words[0]) <= 3 and len(words) > 1 else words[0]
    key = t.lower()
    for k, fix in VENDOR_FIX.items():
        if key == k or key.startswith(k + " "):
            return fix
    return t.title() if (t.isupper() and len(t) > 3) or t.islower() else t


def brand_model(maker, model):
    maker = short_vendor(maker) if maker else None
    if model and maker and maker.lower().split()[0] not in model.lower():
        return "%s %s" % (maker, model)
    return model or maker


GENERIC_NAMES = {"localhost", "android", "unknown", "espressif", "esp", "host", "device", "none", "(none)", "router",
                 "gateway", "index", "login", "default", "client", "wlan0", "eth0", "dhcp", "pc", "linux", "debian",
                 "raspberrypi", "openwrt", "mobile", "phone"}


def meaningful_name(n):
    """Return a cleaned, human-friendly name, or None for machine-generated ones
    (MAC addresses, serial numbers, random tokens like 'I1k3MEz8n14AAA')."""
    if not n:
        return None
    n = n.strip().strip(".").replace("\\032", " ")
    if " " not in n and "." in n:
        n = n.split(".")[0]
    n = n.strip()
    low = n.lower()
    if len(n) < 2 or low in GENERIC_NAMES:
        return None
    if re.fullmatch(r"[0-9a-f]{8,}", low) or re.fullmatch(r"([0-9a-f]{2}[-_:]?){6}", low):
        return None                                           # serials / MAC addresses
    if re.fullmatch(r"[0-9a-f-]{20,}", low):
        return None                                           # UUIDs
    if re.search(r"\d{1,3}[-_.]\d{1,3}[-_.]\d{1,3}[-_.]\d{1,3}", n):
        return None                                           # ip-192-168-1-5
    if re.fullmatch(r"(android|esp|espressif|wlan|host|dhcp|unknown|amazon|ip|client|device|tuya|wiz|shelly\w*|"
                    r"ring|lwip|mxchip|hf-lpb\w*|wifi|iot|cam|ipcam|smartplug|plug)[-_ ]?[0-9a-z]{4,}", low) \
            and re.search(r"\d", low[3:]):
        return None                                           # brand-xxxxxx default names
    if re.fullmatch(r"[A-Za-z0-9]{10,}", n) and re.search(r"[a-z]", n) and re.search(r"[A-Z]", n) \
            and re.search(r"\d", n) and len(re.findall(r"\d", n)) >= 2:
        return None                                           # random tokens
    return n[:40]


GENERIC_TITLES = re.compile(r"^(login|log in|sign in|index|home|web ?server|welcome|redirect\w*|document|untitled|"
                            r"loading\.*|401.*|403.*|404.*|error.*|unauthorized|forbidden|object moved|302 found|"
                            r"web user login|default page|main page|http server test page|it works!?)$", re.I)


def model_of(d):
    pr, adb, up, txt = d.get("probe") or {}, d.get("adb") or {}, d.get("upnp") or {}, d["mdns"]["txt"]
    if pr.get("model"):
        return brand_model(pr.get("maker"), pr["model"])
    m = up.get("modelName")
    if m:
        num = up.get("modelNumber")
        if num and num.lower() not in m.lower() and len(num) <= 24:
            m = "%s %s" % (m, num)
        return m[:60]
    for k in ("md", "model", "ty", "usb_mdl", "modelid", "project_name", "rpmd", "am"):
        if txt.get(k):
            return txt[k][:60]
    if adb.get("model"):
        return adb["model"]
    if d.get("remembered_model"):
        return d["remembered_model"]
    if d.get("category") in ("router", "network", "camera", "nas", "printer", "smarthome", "iot"):
        for h in d["http"]:
            for t in (h.get("title"), h.get("realm")):
                if t and not GENERIC_TITLES.match(t.strip()) and len(t) <= 48:
                    return t
    return None


def name_device(d):
    d["name"], d["name_src"] = display_name(d, d["label"])
    if d["name_src"] == "label" and d.get("model"):
        d["name"] = (brand_model(d.get("vendor"), d["model"]) or d["label"])[:40]


def display_name(d, label):
    txt, up, pr = d["mdns"]["txt"], d.get("upnp") or {}, d.get("probe") or {}
    if d.get("known_name"):
        return d["known_name"], "nickname"
    for n in (txt.get("fn"), txt.get("friendly_name"), pr.get("name")):
        if meaningful_name(n):
            return n.strip()[:40], "device"
    inst = [meaningful_name(i) for i in d["mdns"]["instances"]]
    inst = [i for i in inst if i]
    if inst:
        return sorted(inst, key=len)[0], "device"
    for n in (up.get("friendlyName"), d.get("netbios"), d.get("mdns_name"), d.get("rdns")):
        m = meaningful_name(n)
        if m:
            return m, "device"
    return label, "label"


# --------------------------------------------------------------------------
# Security assessment
# --------------------------------------------------------------------------

def assess(d):
    f = []
    P = set(d["ports"])
    cat = d["category"]

    def add(sev, title, detail, fix):
        f.append({"severity": sev, "title": title, "detail": detail, "fix": fix})

    adb_state = (d.get("adb") or {}).get("state")
    adb_fix = ("Turn off 'ADB debugging' / 'Network debugging' in Developer options (Fire TV: Settings > My Fire TV > "
               "Developer options > ADB debugging = OFF).")
    if 5555 in P and adb_state == "open":
        add("critical", "Android debugging (ADB) is open with no approval needed",
            "Port 5555 accepted an ADB connection without asking for approval. Anyone on your network - or malware "
            "on another device - can install apps and run commands on it. Botnets actively look for this on TV boxes.",
            adb_fix + " If you never turned it on, the device may have shipped compromised: factory-reset or replace it.")
    elif 5555 in P and adb_state == "auth":
        add("medium", "Android debugging (ADB) is switched on",
            "Port 5555 answers ADB connections. New connections must be approved on the device itself, so it isn't "
            "open to everyone - but it's a developer setting that is usually left on by accident.",
            adb_fix)
    elif 5555 in P:
        add("high", "Android debugging (ADB) port is open",
            "Port 5555 is used by Android's debugging service. HomeNet Scout couldn't confirm whether connections "
            "need approval on the device.",
            adb_fix)
    if P & {23, 2323}:
        add("high", "Telnet remote login is enabled",
            "Telnet sends passwords unencrypted and is the main way botnets such as Mirai take over cameras, "
            "routers and recorders - usually by trying factory-default passwords.",
            "Disable Telnet in the device settings, update the firmware and change the default password. "
            "If it can't be disabled, move the device to a separate guest Wi-Fi network.")
    if P & {34567, 37777}:
        add("high", "Camera recorder control port is open",
            "This port belongs to low-cost DVR/NVR protocols with a long history of login-bypass vulnerabilities.",
            "Update the recorder's firmware, set a strong admin password, make sure your router does not forward "
            "this port to the internet, and isolate the recorder on a separate network if possible.")
    if 5900 in P:
        add("high", "VNC remote screen access is open",
            "VNC lets someone view and control this device's screen. Many VNC setups use weak or no passwords.",
            "Turn off screen sharing/VNC if you don't use it, or require a strong password and only allow it locally.")
    if 3389 in P:
        add("medium", "Remote Desktop is enabled",
            "Remote Desktop is a common target for password guessing and ransomware.",
            "Disable it if unused. Otherwise keep Windows updated, use a strong password, require Network Level "
            "Authentication, and never forward port 3389 on your router.")
    if 21 in P:
        add("medium", "FTP file transfer is enabled",
            "FTP sends usernames, passwords and files unencrypted, and often allows anonymous access on devices.",
            "Disable FTP, or switch to SFTP/FTPS. Check that anonymous login is off.")
    if 1883 in P:
        add("medium", "Unencrypted MQTT broker",
            "MQTT on port 1883 is unencrypted and frequently has no login, so any device on the network can read "
            "or send smart-home commands.",
            "Enable username/password authentication on the broker and prefer TLS (port 8883).")
    if 554 in P:
        add("medium", "Camera video stream (RTSP) is reachable",
            "The live video stream can be opened by anyone on your network if the camera uses a weak or default password.",
            "Change the camera's default password, update its firmware, and don't forward port 554 on your router.")
    if P & {3306, 5432, 6379, 27017}:
        add("medium", "Database server reachable on the network",
            "A database port is open to every device on the network. Redis and MongoDB in particular are often "
            "installed without a password.",
            "Bind the database to localhost or require authentication, unless other devices really need it.")
    if 8291 in P:
        add("medium", "MikroTik Winbox management is open",
            "Older RouterOS versions had serious Winbox vulnerabilities.",
            "Update RouterOS and restrict Winbox access to your admin computer.")
    if P & {139, 445}:
        if cat in ("computer", "nas"):
            add("low", "File sharing (SMB) is turned on",
                "Normal for PCs and storage devices, but shared folders are visible to every device on your network.",
                "Share only the folders you need, require a password, and keep the device updated.")
        else:
            add("medium", "File sharing (SMB) on a non-computer device",
                "Unexpected file sharing on an appliance can expose its storage or indicate old, vulnerable software.",
                "Check the device's settings and turn file sharing off if you don't use it.")
    plain_admin = [h for h in d["http"] if not h["tls"] and h.get("login")]
    has_tls = bool(P & TLS_PORTS)
    if plain_admin and not has_tls and cat in ("router", "network", "camera", "nas", "printer", "smarthome", "iot"):
        add("low", "Admin login page uses plain HTTP",
            "The device's login page on port %d is not encrypted, so the admin password crosses the network in "
            "clear text." % plain_admin[0]["port"],
            "Enable HTTPS in the device's settings if available, and use a unique admin password.")
    if d.get("is_gateway") and "internetgatewaydevice" in " ".join((d.get("ssdp") or {}).get("st", [])).lower():
        add("medium", "UPnP is enabled on your router",
            "UPnP lets any device on your network open ports to the internet automatically - including malware "
            "on an infected smart device.",
            "Turn off UPnP in your router's settings unless a game console or app really needs it.")
    if 9999 in P:
        add("low", "Unauthenticated local control (TP-Link Kasa)",
            "Any device on your network can switch this plug or bulb on and off without a password.",
            "Keep the firmware updated, or put smart plugs on a separate guest network.")
    if 6668 in P:
        add("low", "Tuya local control port open",
            "Local control of this smart device is possible from your network.",
            "Keep firmware updated and consider an isolated guest network.")
    if d.get("new"):
        add("info", "New device since your last scan",
            "This device wasn't on your network the last time you scanned.",
            "Make sure you recognize it. If you don't, change your Wi-Fi password.")
    if d["category"] == "unknown" and not d.get("vendor") and not d.get("random_mac"):
        add("info", "Device couldn't be identified",
            "It didn't announce a name, and its manufacturer isn't known.",
            "Check your router's client list to confirm it's one of yours, then give it a nickname in the report.")
    f.sort(key=lambda x: SEVERITY_ORDER.index(x["severity"]))
    return f


# --------------------------------------------------------------------------
# Build the report data
# --------------------------------------------------------------------------

WEAK_BASIS = ("MAC manufacturer", "Randomized MAC", "Not enough information", "Private Wi-Fi address", "Device name")


def _weak_basis(b):
    return any(str(b or "").startswith(w) for w in WEAK_BASIS)


def build_report(raw_hosts, ctx, oui, duration, demo=False, history=None, save_history=True, known=None):
    known = known if known is not None else load_json(DATA_DIR / "known_devices.json", {})
    known = {norm_mac(k): ({"name": safe_text((v or {}).get("name") if isinstance(v, dict) else v, 60)})
             for k, v in list(known.items())[:5000] if norm_mac(str(k))} if isinstance(known, dict) else {}
    history = history if history is not None else load_json(DATA_DIR / "history.json", {"scans": 0, "devices": {}})
    if not isinstance(history, dict) or not isinstance(history.get("devices"), dict):
        history = {"scans": 0, "devices": {}}
    first_scan = history.get("scans", 0) == 0
    now = now_iso()
    devices, seen = [], set()

    for i, h in enumerate(sorted(raw_hosts, key=lambda x: ip_key(x["ip"]))):
        d = dict(h)
        mac = d.get("mac")
        d["id"] = i
        d["is_self"] = d["ip"] == ctx["ip"]
        d["is_gateway"] = d["ip"] == ctx.get("gateway")
        d["random_mac"] = is_random_mac(mac)
        d["vendor"] = d.get("vendor") or (oui.lookup(mac) if oui else None)
        if not d["vendor"] and d["random_mac"]:
            d["vendor"] = None
        k = known.get(mac) if mac else None
        d["known_name"] = (k or {}).get("name") if isinstance(k, dict) else (k if isinstance(k, str) else None)
        key = mac or "ip:" + d["ip"]
        seen.add(key)
        prev = history.get("devices", {}).get(key)
        d["first_seen"] = prev["first_seen"] if prev else now
        d["last_seen"] = now
        d["new"] = (not prev) and not first_scan and not d["is_self"]
        cat, label, basis = classify(d)
        d["category"], d["label"], d["basis"] = cat, label, basis
        # a sleeping device answers fewer questions: keep what it told us in an earlier scan
        if prev and _weak_basis(basis) and prev.get("label") and prev.get("category") in CATEGORIES \
                and prev.get("basis") and not _weak_basis(prev["basis"]) and not d["is_gateway"] and not d["is_self"]:
            d["category"], d["label"] = prev["category"], safe_text(prev["label"], 60)
            d["basis"] = safe_text(prev["basis"], 80) + " (remembered from an earlier scan)"
            if prev.get("model") and not d.get("upnp") and not d.get("probe"):
                d["remembered_model"] = safe_text(prev["model"], 60)
        d["model"] = model_of(d)
        name_device(d)
        if d["name_src"] == "label" and prev and prev.get("name_src") == "device" and prev.get("name"):
            d["name"], d["name_src"] = safe_text(prev["name"], 40), "remembered"
        d["hostname"] = d.get("mdns_name") or d.get("netbios") or d.get("rdns")
        d["os_hint"] = os_hint(d)
        d["ports"] = sorted(d["ports"])
        d["port_info"] = [{"port": p, "service": PORTS.get(p, "?")} for p in d["ports"]]
        d["services"] = sorted({MDNS_PRETTY.get(s.split(".")[0], s.split(".")[0].lstrip("_"))
                                for s in d["mdns"]["services"]})
        d["findings"] = assess(d)
        pen = sum(PENALTY[x["severity"]] for x in d["findings"])
        d["score"] = max(0, 100 - pen)
        sevs = [x["severity"] for x in d["findings"]]
        d["risk"] = next((s for s in SEVERITY_ORDER if s in sevs), "ok")
        devices.append(d)

    # several unnamed devices of the same kind: add the last part of the IP so they can be told apart
    label_names = defaultdict(int)
    for d in devices:
        if d["name_src"] == "label":
            label_names[d["name"]] += 1
    for d in devices:
        if d["name_src"] == "label" and label_names[d["name"]] > 1:
            d["name"] = "%s (.%s)" % (d["name"], d["ip"].rsplit(".", 1)[-1])

    # history / missing devices
    missing = []
    for key, h in history.get("devices", {}).items():
        if key not in seen:
            missing.append({"name": h.get("name"), "ip": h.get("ip"), "mac": None if key.startswith("ip:") else key,
                            "label": h.get("label"), "last_seen": h.get("last_seen")})
    missing.sort(key=lambda m: m.get("last_seen") or "", reverse=True)
    if save_history:
        hd = history.setdefault("devices", {})
        for d in devices:
            key = d["mac"] or "ip:" + d["ip"]
            old = hd.get(key) or {}
            keep = d["name_src"] == "label" and old.get("name_src") == "device"
            hd[key] = {"first_seen": d["first_seen"], "last_seen": now, "ip": d["ip"],
                       "name": old.get("name") if keep else d["name"],
                       "name_src": "device" if keep or d["name_src"] in ("device", "remembered") else d["name_src"],
                       "label": d["label"], "category": d["category"], "basis": d["basis"].replace(" (remembered from an earlier scan)", ""),
                       "model": d.get("model") or old.get("model")}
        history["scans"] = history.get("scans", 0) + 1
        history["last_scan"] = now
        try:
            write_private(DATA_DIR / "history.json", json.dumps(history, indent=1))
        except OSError:
            pass

    counts = {s: 0 for s in SEVERITY_ORDER}
    for d in devices:
        for x in d["findings"]:
            counts[x["severity"]] += 1
    penalty = sum(PENALTY[s] * n for s, n in counts.items())
    score = round(100 * pow(2.718281828, -penalty / 150))
    if counts["critical"]:
        score = min(score, 55)
    elif counts["high"]:
        score = min(score, 74)
    grade, verdict = next((g, v) for lim, g, v in ((90, "A", "Looking good"), (75, "B", "Minor issues"),
                                                     (60, "C", "Needs attention"), (40, "D", "At risk"),
                                                     (-1, "F", "Serious risks")) if score > lim or lim == -1)
    by_cat = defaultdict(int)
    for d in devices:
        by_cat[d["category"]] += 1

    net = {k: v for k, v in ctx.items() if k != "net"}
    return {
        "app": APP, "version": VERSION, "generated": now, "duration": duration, "demo": demo,
        "network": net, "oui_source": oui.source if oui else "demo data",
        "categories": CATEGORIES, "devices": devices, "missing": missing[:20],
        "summary": {"score": score, "grade": grade, "verdict": verdict, "counts": counts,
                    "by_category": dict(by_cat), "new": sum(1 for d in devices if d["new"]),
                    "first_scan": first_scan},
        "known": {m: (v.get("name") if isinstance(v, dict) else v) for m, v in known.items()},
    }


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, default=lambda o: sorted(o) if isinstance(o, set) else str(o))


def _script_json(obj):
    """JSON safe to embed inside <script type=application/json> (CWE-79)."""
    return _json(obj).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_page(data, app_cfg=None, nonce=None):
    static = nonce is None
    nonce = nonce or secrets.token_urlsafe(18)
    if isinstance(data, dict):
        data = dict(data, categories=CATEGORIES)      # always show the current category names
    meta = ""
    if static:   # saved report: no server to send headers, so the policy goes in a meta tag
        meta = ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'nonce-%s\'; '
                'style-src \'unsafe-inline\'; img-src data:; connect-src \'none\'; base-uri \'none\'; '
                'form-action \'none\'">' % nonce)
    return (REPORT_TEMPLATE.replace("__CSP_META__", meta).replace("__NONCE__", nonce)
            .replace("__SCAN_DATA__", _script_json(data)).replace("__APP_CONFIG__", _script_json(app_cfg or {"mode": "static"})))


def write_report(data, path):
    Path(path).write_text(render_page(data), "utf-8")


def print_summary(data):
    devs = data["devices"]
    print()
    print("%-15s %-17s %-26s %-28s %s" % ("IP", "MAC", "Type", "Name", "Risk"))
    print("-" * 100)
    for d in devs:
        print("%-15s %-17s %-26s %-28s %s" % (d["ip"], d["mac"] or "-", safe_text(d["label"], 26), safe_text(d["name"], 28),
                                              d["risk"].upper() if d["risk"] != "ok" else "ok"))
    s = data["summary"]
    c = s["counts"]
    print("-" * 100)
    print("Security score: %d/100 (grade %s - %s)   critical %d, high %d, medium %d, low %d"
          % (s["score"], s["grade"], s["verdict"], c["critical"], c["high"], c["medium"], c["low"]))
    if s["new"]:
        print("New devices since last scan: %d" % s["new"])


# --------------------------------------------------------------------------
# Demo data (made-up network so you can preview the report)
# --------------------------------------------------------------------------

def demo_hosts():
    def H(ip, mac, vendor, ttl=64, ports=(), rdns=None, netbios=None, mdns_name=None, services=(), instances=(),
          txt=None, upnp=None, ssdp=None, http=(), banners=None, probe=None, adb=None):
        return {"ip": "192.168.1.%d" % ip, "mac": mac, "vendor": vendor, "ttl": ttl, "ports": list(ports),
                "rdns": rdns, "netbios": netbios, "mdns_name": mdns_name,
                "mdns": {"services": list(services), "instances": list(instances), "txt": txt or {}, "srv": {}},
                "upnp": upnp, "ssdp": ssdp, "http": list(http), "banners": banners or {}, "probe": probe, "adb": adb}
    W = lambda port, title, login=True, server=None, tls=False: {"port": port, "tls": tls, "status": 200, "server": server,
                                                                 "title": title, "realm": None, "login": login}
    return [
        H(1, "0c:10:00:00:00:01", "Demo Router Co.", 64, (53, 80, 443, 49152), rdns="router.home",
          upnp={"friendlyName": "Demo AX3000", "manufacturer": "Demo Router Co.", "modelName": "AX3000 Wi-Fi 6 Router",
                "deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
          ssdp={"server": "DemoOS/1.0 UPnP/1.0", "st": ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "upnp:rootdevice"]},
          http=[W(80, "Router login"), W(443, "Router login", tls=True)]),
        H(2, "0c:10:00:00:00:02", "Demo Router Co.", 64, (53, 80), rdns="mesh-upstairs.home",
          upnp={"friendlyName": "Mesh node - upstairs", "deviceType": "urn:schemas-wifialliance-org:device:WFADevice:1"}),
        H(10, "0c:20:00:00:00:10", "Example Computers Ltd", 128, (135, 139, 445), netbios="OFFICE-LAPTOP", rdns="office-laptop.home"),
        H(11, "0c:20:00:00:00:11", "Example Computers Ltd", 64, (22, 445, 5900), mdns_name="annas-laptop",
          services=("_smb._tcp.local", "_rfb._tcp.local", "_workstation._tcp.local"), instances=("Anna's Laptop",)),
        H(12, "5a:11:c7:20:3d:8e", None, 64, (62078,), mdns_name="daniels-phone", services=("_companion-link._tcp.local",),
          instances=("Daniel's Phone",), txt={"model": "Phone15,3"}),
        H(13, "ce:9a:07:5b:e1:42", None, 64, (), rdns="I1k3MEz8n14AAA.home"),
        H(14, "92:44:af:0c:73:19", None, 64, ()),
        H(20, "0c:30:00:00:00:20", "Sample Media Inc.", 64, (8008, 8009, 8443), services=("_googlecast._tcp.local",),
          instances=("Streamer-4K-1e9a2c",), txt={"fn": "Living Room TV", "md": "Streamer 4K"}),
        H(21, "0c:30:00:00:00:21", "Demo Vision Electronics", 64, (49152,),
          upnp={"friendlyName": "Demo Vision 55 TV", "manufacturer": "Demo Vision Electronics", "modelName": "DV-55Q",
                "deviceType": "urn:schemas-upnp-org:device:MediaRenderer:1"},
          ssdp={"server": "DemoTV/4.1 UPnP/1.0", "st": ["urn:schemas-upnp-org:device:MediaRenderer:1"]}),
        H(22, "0c:40:00:00:00:22", "Sample Audio Co.", 64, (4070,), rdns="AC416AB0663A.home",
          probe={"name": "Kitchen Speaker", "model": "Smart Speaker Mini", "maker": "Sample Audio Co.", "kind": "speaker",
                 "source": "music-streaming receiver"}),
        H(23, "0c:40:00:00:00:23", "Sample Audio Co.", 64, (1400,), services=("_spotify-connect._tcp.local",),
          probe={"name": "Bedroom", "model": "SoundBar One", "maker": "Sample Audio Co.", "kind": "speaker",
                 "source": "speaker control API"}),
        H(30, "0c:50:00:00:00:30", "Demo Cam Systems", 64, (23, 80, 554, 8000),
          http=[W(80, "Network Camera", server="cam-webs/")], banners={"23": "(none) login:"}),
        H(31, "0c:50:00:00:00:31", "Demo Cam Systems", 64, (80, 554, 34567), http=[W(80, "NVR Web Service")]),
        H(40, "0c:60:00:00:00:40", "Demo Print Works", 255, (80, 443, 631, 9100), mdns_name="DPW-INKJET-9000",
          services=("_ipp._tcp.local", "_uscan._tcp.local", "_pdl-datastream._tcp.local"),
          instances=("InkJet 9000",), txt={"ty": "Demo Print Works InkJet 9000"}, http=[W(80, "InkJet 9000", login=False)]),
        H(50, "0c:70:00:00:00:50", "Demo Lighting Ltd", 64, (80, 443), services=("_hue._tcp.local", "_hap._tcp.local"),
          instances=("Lighting Bridge - 129B30",)),
        H(51, "0c:80:00:00:00:51", "Sample Smart Modules", 255, (6668,)),
        H(52, "0c:80:00:00:00:52", "Sample Smart Modules", 64, (80,), rdns="SmartPlug-1.home", services=("_hap._tcp.local",)),
        H(53, "0c:90:00:00:00:53", "Demo Boards Ltd", 64, (22, 1883, 8123), mdns_name="smarthub",
          services=("_home-assistant._tcp.local",), http=[W(8123, "Smart Hub", login=True)], banners={"22": "SSH-2.0-DemoSSH_9.3"}),
        H(60, "0c:a0:00:00:00:60", "Demo Storage Inc.", 64, (22, 139, 445, 5000, 5001, 32400), mdns_name="HomeVault",
          services=("_smb._tcp.local", "_adisk._tcp.local", "_http._tcp.local"), instances=("HomeVault",),
          http=[W(5000, "HomeVault NAS")]),
        H(70, "0c:b0:00:00:00:70", "Demo Games Co.", 64, (), rdns="game-console.home"),
        H(77, "0c:c0:00:00:00:77", "Sample Media Inc.", 64, (5555, 8008), rdns="living-tv-box.home",
          adb={"state": "open", "model": "TVBox-X"}),
    ]


def demo_history():
    devs = {}
    for h in demo_hosts():
        if h["ip"].endswith(".77"):
            continue
        devs[h["mac"]] = {"first_seen": "2026-09-14T19:02:11", "last_seen": "2026-12-01T20:15:40", "ip": h["ip"]}
    devs["b2:6f:0e:31:aa:9c"] = {"first_seen": "2026-11-02T08:40:00", "last_seen": "2026-11-29T22:10:05",
                                  "ip": "192.168.1.15", "name": "Guest phone", "label": "Phone / tablet"}
    return {"scans": 6, "devices": devs}


def build_demo():
    ctx = {"ip": "192.168.1.10", "mac": "0c:20:00:00:00:10", "iface": "Wi-Fi", "gateway": "192.168.1.1",
           "network": "192.168.1.0/24", "hostname": "OFFICE-LAPTOP", "os": "Demo OS"}
    known = {"0c:30:00:00:00:21": {"name": "Living room TV"}}
    data = build_report(demo_hosts(), ctx, None, 24.6, demo=True, history=demo_history(), save_history=False, known=known)
    return build_demo_capture(data)


# --------------------------------------------------------------------------
# Demo traffic capture (invented packets, so the report's monitor can be explored)
# --------------------------------------------------------------------------

def _f_mac(m):
    return bytes(int(x, 16) for x in m.split(":"))


def _f_eth(dst, src, et, payload):
    return _f_mac(dst) + _f_mac(src) + struct.pack("!H", et) + payload


def _f_ip(src, dst, proto, l4, ttl=64):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, ttl, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + l4


def _f_udp(sp, dp, pay):
    return struct.pack("!HHHH", sp, dp, 8 + len(pay), 0) + pay


def _f_tcp(sp, dp, flags, pay=b"", win=64240, seq=1):
    return struct.pack("!HHIIBBHHH", sp, dp, seq, 0, 0x50, flags, win, 0, 0) + pay


def _f_arp(op, smac, sip, tmac, tip):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _f_mac(smac) + socket.inet_aton(sip) + _f_mac(tmac) + socket.inet_aton(tip)


def _f_dns(name, qtype=1, qid=0x1234):
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_encode_name(name) + struct.pack("!HH", qtype, 1)


def _f_dhcp(op, mtype, mac, host=None, vendor=None, server=None, yiaddr="0.0.0.0", req=None):  # nosec B104 - demo packet bytes, not a bind
    b = bytearray(240)
    b[0] = op
    b[16:20] = socket.inet_aton(yiaddr)
    b[28:34] = _f_mac(mac)
    b[236:240] = b"\x63\x82\x53\x63"
    opts = bytes([53, 1, mtype])
    if host:
        opts += bytes([12, len(host)]) + host.encode()
    if vendor:
        opts += bytes([60, len(vendor)]) + vendor.encode()
    if server:
        opts += bytes([54, 4]) + socket.inet_aton(server)
    if req:
        opts += bytes([50, 4]) + socket.inet_aton(req)
    return bytes(b) + opts + b"\xff"


def _f_hello(sni):
    s = sni.encode()
    ext = struct.pack("!HH", 0, len(s) + 5) + struct.pack("!HBH", len(s) + 3, 0, len(s)) + s
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build_demo_capture(data):
    """Run invented packets through the real detection engine and keep the results in the report."""
    import random
    rnd = random.Random(2026)
    BC = "ff:ff:ff:ff:ff:ff"
    ME, MEM = "192.168.1.10", "0c:20:00:00:00:10"
    GW, GWM = "192.168.1.1", "0c:10:00:00:00:01"
    MESH = "0c:10:00:00:00:02"
    BAD, BADM = "192.168.1.66", "6a:1f:3c:5e:77:01"
    devs = {d["ip"]: d for d in data["devices"]}
    mac = lambda ip: devs[ip]["mac"]

    class _App:
        result = data
        oui = None
    m = Monitor(_App())
    m.net = ipaddress.ip_network("192.168.1.0/24")
    m.me, m.me_mac, m.gw, m.gw_mac, m.iface = ME, MEM, GW, GWM, "Wi-Fi"
    m.known = {d["mac"] for d in data["devices"] if d.get("mac")}
    m.ip_mac = {d["ip"]: d["mac"] for d in data["devices"] if d.get("mac")}
    m.cap.update(enabled=True, running=True, method="Sample capture (demo data)", link="eth")
    t_end = time.time()
    t0 = t_end - 720
    clock = {"t": t0}
    m.clock = lambda: clock["t"]
    frames = []

    def at(t, f):
        frames.append((t, f))

    def out(t, dst_ip, proto, l4, dmac=GWM):
        at(t, _f_eth(dmac, MEM, 0x0800, _f_ip(ME, dst_ip, proto, l4)))

    def inn(t, src_ip, proto, l4, smac=GWM, ttl=56):
        at(t, _f_eth(MEM, smac, 0x0800, _f_ip(src_ip, ME, proto, l4, ttl)))

    # --- everyday traffic of this computer: lookups, secure sites, some bulk data
    sites = ["www.example.com", "mail.example.org", "news.example.net", "cdn.example.com", "docs.example.org",
             "video.example.net", "updates.example.com", "weather.example.org"]
    for i in range(70):
        t = t0 + 5 + i * 10 + rnd.random() * 4
        site = sites[i % len(sites)]
        out(t, GW, 17, _f_udp(50000 + i, 53, _f_dns(site, qid=4000 + i)))
        inn(t + 0.02, GW, 17, _f_udp(53, 50000 + i, _f_dns(site, qid=4000 + i)[:2] + b"\x81\x80" + _f_dns(site)[4:]), ttl=64)
        pub = "203.0.113.%d" % (10 + i % 40)
        sp = 51000 + i
        out(t + 0.05, pub, 6, _f_tcp(sp, 443, 0x02))
        inn(t + 0.09, pub, 6, _f_tcp(443, sp, 0x12))
        out(t + 0.10, pub, 6, _f_tcp(sp, 443, 0x18, _f_hello(site)))
        for k in range(6):
            inn(t + 0.15 + k * 0.01, pub, 6, _f_tcp(443, sp, 0x18, b"\x17\x03\x03" + bytes(1200)))
    # --- local discovery chatter (broadcast / multicast everyone sees)
    for i in range(24):
        t = t0 + 20 + i * 28
        at(t, _f_eth("01:00:5e:00:00:fb", mac("192.168.1.20"), 0x0800, _f_ip("192.168.1.20", "224.0.0.251", 17,
              _f_udp(5353, 5353, _f_dns("_googlecast._tcp.local", 12, 0)), 255)))
        at(t + 3, _f_eth("01:00:5e:7f:ff:fa", mac("192.168.1.21"), 0x0800, _f_ip("192.168.1.21", "239.255.255.250", 17,
              _f_udp(1900, 1900, b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\n\r\n"), 4)))
        at(t + 9, _f_eth("01:00:5e:00:00:fb", mac("192.168.1.40"), 0x0800, _f_ip("192.168.1.40", "224.0.0.251", 17,
              _f_udp(5353, 5353, _f_dns("_ipp._tcp.local", 12, 0)), 255)))
        at(t + 14, _f_eth(BC, mac("192.168.1.53"), 0x0806, _f_arp(1, mac("192.168.1.53"), "192.168.1.53", "00:00:00:00:00:00", GW)))
        at(t + 18, _f_eth(BC, GWM, 0x0806, _f_arp(1, GWM, GW, "00:00:00:00:00:00", "192.168.1.%d" % (20 + i % 40))))
    # --- a known phone renews its address
    at(t0 + 60, _f_eth(BC, mac("192.168.1.13"), 0x0800, _f_ip("0.0.0.0", "255.255.255.255", 17,  # nosec B104 - demo packet bytes, not a bind
          _f_udp(68, 67, _f_dhcp(1, 3, mac("192.168.1.13"), "Phone-13", "android-dhcp-14", req="192.168.1.13")))))
    # --- Anna's laptop opens this computer's shared folder (SMB) and an old SMBv1 hello to the NAS
    inn(t0 + 95, "192.168.1.11", 6, _f_tcp(49812, 445, 0x02), smac=mac("192.168.1.11"), ttl=64)
    out(t0 + 140, "192.168.1.60", 6, _f_tcp(49900, 445, 0x18, b"\x00\x00\x00\x2f\xffSMBr" + bytes(40)), dmac=mac("192.168.1.60"))
    # --- clear-text logins from this computer: FTP to the NAS, telnet to the camera, plain-HTTP router login
    out(t0 + 180, "192.168.1.60", 6, _f_tcp(50120, 21, 0x18, b"USER admin\r\n"), dmac=mac("192.168.1.60"))
    out(t0 + 181, "192.168.1.60", 6, _f_tcp(50120, 21, 0x18, b"PASS demo-password\r\n"), dmac=mac("192.168.1.60"))
    out(t0 + 200, "192.168.1.30", 6, _f_tcp(50140, 23, 0x18, b"admin\r\n"), dmac=mac("192.168.1.30"))
    out(t0 + 230, GW, 6, _f_tcp(50160, 80, 0x18, b"POST /login.cgi HTTP/1.1\r\nHost: 192.168.1.1\r\n"
                                              b"Content-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=demo"))
    # --- a suspicious, very long DNS TXT lookup (typical of data tunnelling)
    out(t0 + 260, GW, 17, _f_udp(53311, 53, _f_dns("q7f3a9c2e81b44d0a6e5f9c3b7d21e8a4c6f0b9.d3m0-tunnel.example.net", 16, 0x7777)))
    # --- the mesh node starts handing out addresses (rogue DHCP)
    at(t0 + 300, _f_eth(BC, MESH, 0x0800, _f_ip("192.168.1.2", "255.255.255.255", 17,
          _f_udp(67, 68, _f_dhcp(2, 2, "ce:9a:07:5b:e1:42", server="192.168.1.2", yiaddr="10.0.0.23")))))
    # --- INTRUDER: unknown laptop joins, maps the network, scans this PC, then impersonates the router
    tb = t0 + 420
    at(tb, _f_eth(BC, BADM, 0x0800, _f_ip("0.0.0.0", "255.255.255.255", 17,  # nosec B104 - demo packet bytes, not a bind
         _f_udp(68, 67, _f_dhcp(1, 1, BADM, "kali", "dhcpcd-10.0.6:Linux")))))
    at(tb + 1, _f_eth(BC, BADM, 0x0800, _f_ip("0.0.0.0", "255.255.255.255", 17,  # nosec B104 - demo packet bytes, not a bind
         _f_udp(68, 67, _f_dhcp(1, 3, BADM, "kali", "dhcpcd-10.0.6:Linux", req=BAD)))))
    for i in range(2, 60):
        at(tb + 10 + i * 0.25, _f_eth(BC, BADM, 0x0806, _f_arp(1, BADM, BAD, "00:00:00:00:00:00", "192.168.1.%d" % i)))
    for j in range(3):
        at(tb + 30 + j * 0.3, _f_eth(MEM, BADM, 0x0800, _f_ip(BAD, ME, 1, b"\x08\x00\x00\x00\x00\x01\x00%c" % j)))
    for n, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5900, 8080, 8443]):
        t = tb + 40 + n * 0.1
        at(t, _f_eth(MEM, BADM, 0x0800, _f_ip(BAD, ME, 6, _f_tcp(40000 + n, port, 0x02, win=1024))))
        at(t + 0.01, _f_eth(BADM, MEM, 0x0800, _f_ip(ME, BAD, 6, _f_tcp(port, 40000 + n, 0x14, seq=0))))
    for n, port in enumerate([1, 7, 9]):
        at(tb + 50 + n * 0.1, _f_eth(MEM, BADM, 0x0800, _f_ip(BAD, ME, 6, _f_tcp(41000 + n, port, 0x29, win=1024))))
    for k in range(4):
        at(tb + 120 + k * 15, _f_eth(MEM, BADM, 0x0806, _f_arp(2, BADM, GW, MEM, ME)))
    frames.sort(key=lambda x: x[0])
    for t, f in frames:
        clock["t"] = t
        m._frame(t, f, "eth")
    # connections to this computer as the built-in watch would report them
    clock["t"] = t0 + 96
    m.conns = {("192.168.1.11", 445): {"ip": "192.168.1.11", "port": 445, "since": t0 + 96, "service": "file sharing (SMB)"}}
    m.alert("info", "inbound", "Device connected to this computer",
            "%s opened a connection to this computer's file sharing (SMB) (port 445)." % m.who(mac("192.168.1.11"), "192.168.1.11"),
            None, mac=mac("192.168.1.11"), ip="192.168.1.11", key=("in", "192.168.1.11", 445))
    m.listening = [135, 139, 445]
    m.alerts.sort(key=lambda a: a["t"])
    m.started = t0
    snap = m.snapshot()
    snap.update(now=t_end, started=t0, admin=True, can_elevate=False, running=True)
    snap["capture"].update(rate=round(len(frames) / 720.0, 1))
    # results of every expert filter, computed by the same engine the app uses
    res = {}
    net_ids = [k for k, v in ANALYSES.items() if not v[1]]
    for aid in net_ids:
        r = m.analyze(aid)
        r["matches"] = r["matches"][:60]
        res[aid + "|"] = r
    for d in data["devices"]:
        ids = ["d_all", "d_new", "d_in", "d_remote", "d_cleartext", "d_sites", "d_leaving", "d_arp", "d_unusual"]
        if d["category"] in ("camera", "iot", "smarthome", "tv", "speaker"):
            ids.append("d_media")
        if d.get("is_gateway"):
            ids.append("d_admin")
        for aid in ids:
            r = m.analyze(aid, d["ip"], d.get("mac"))
            r["matches"] = r["matches"][:40]
            res["%s|%s" % (aid, d["ip"])] = r
    devpk = {}
    for k in snap["devices"]:
        devpk[k] = m.packets(k, 150)
    import base64
    data["demo_monitor"] = {"snap": snap, "packets": m.packets(None, 400), "devpk": devpk, "analyses": res,
                            "pcap": base64.b64encode(m.pcap()).decode("ascii")}
    return data




# --------------------------------------------------------------------------
# Local web app (the default mode)
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Live traffic & intrusion monitor (built in - no extra software needed)
# --------------------------------------------------------------------------
#
# What one computer can observe on a home network:
#   * all of its own traffic,
#   * every device's broadcast / multicast traffic (DHCP, mDNS, SSDP, NetBIOS, ARP*),
#   * anything other devices send *to* it (connections, scans).
# Wi-Fi and switches deliver other unicast traffic only to its destination, so it
# is not visible here (the same is true for any packet analyser). The detections focus on
# what intruders reveal: ARP spoofing, rogue DHCP, port scans, unknown devices,
# remote-access sessions.
#
# Packet capture uses only what ships with the OS + Python:
#   Windows : raw socket + SIO_RCVALL (needs administrator; IP packets, no ARP*)
#   Linux   : AF_PACKET socket (needs root; full Ethernet frames incl. ARP)
#   macOS   : the built-in tcpdump streaming pcap (needs sudo)
# Without those rights the built-in watch (ARP table, presence, connections to
# this computer) still runs.  *On Windows ARP is watched via the ARP table.

SENSITIVE_LOCAL = {22: "SSH", 23: "Telnet", 135: "MS-RPC", 139: "NetBIOS", 445: "file sharing (SMB)",
                   3389: "Remote desktop (RDP)", 5900: "VNC screen sharing", 5985: "WinRM", 5986: "WinRM (HTTPS)"}
REMOTE_CONTROL = {22, 23, 3389, 5900, 5985, 5986}
PORT_PROTO = {53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS",
              139: "NetBIOS", 443: "TLS", 445: "SMB", 853: "DNS-TLS", 1900: "SSDP", 3389: "RDP", 5353: "mDNS",
              5355: "LLMNR", 22: "SSH", 23: "Telnet", 21: "FTP", 554: "RTSP", 1883: "MQTT", 8883: "MQTT-TLS",
              5555: "ADB", 8008: "Cast", 8009: "Cast", 3478: "STUN", 5900: "VNC", 8080: "HTTP", 8443: "TLS"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo (ping) request",
              11: "Time exceeded"}
SNAPLEN = 384


def is_admin():
    try:
        if IS_WIN:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _mac(b):
    return ":".join("%02x" % x for x in b)


def _ip(b):
    return socket.inet_ntoa(b)


def dns_question(b):
    try:
        if len(b) < 17:
            return None
        flags = struct.unpack("!H", b[2:4])[0]
        qd = struct.unpack("!H", b[4:6])[0]
        if not qd:
            return None
        name, off = dns_read_name(b, 12)
        qtype = struct.unpack("!H", b[off:off + 2])[0]
        return {"name": safe_text(name, 200), "qt": qtype, "type": {1: "A", 28: "AAAA", 12: "PTR", 16: "TXT", 33: "SRV", 5: "CNAME",
                                              65: "HTTPS", 255: "ANY"}.get(qtype, str(qtype)),
                "response": bool(flags & 0x8000)}
    except Exception:
        return None


def parse_dhcp(b):
    if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    opts, i = {}, 240
    while i < len(b):
        code = b[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        ln = b[i + 1]
        opts[code] = b[i + 2:i + 2 + ln]
        i += 2 + ln
    s = lambda c: opts.get(c, b"").decode("utf-8", "replace").strip("\x00 ")[:60] or None
    ipo = lambda c: _ip(opts[c]) if len(opts.get(c, b"")) == 4 else None
    return {"type": (opts.get(53) or b"\x00")[0], "mac": _mac(b[28:34]), "host": s(12), "vendor": s(60),
            "server": ipo(54), "req": ipo(50), "yiaddr": _ip(b[16:20])}


def tls_sni(b):
    try:
        if len(b) < 50 or b[0] != 0x16 or b[5] != 0x01:
            return None
        i = 9 + 2 + 32
        i += 1 + b[i]
        i += 2 + struct.unpack("!H", b[i:i + 2])[0]
        i += 1 + b[i]
        end = i + 2 + struct.unpack("!H", b[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(b)):
            et, ln = struct.unpack("!HH", b[i:i + 4])
            i += 4
            if et == 0:
                nl = struct.unpack("!H", b[i + 3:i + 5])[0]
                return b[i + 5:i + 5 + nl].decode("ascii", "replace")
            i += ln
    except Exception:
        return None
    return None


TCP_FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]


def decode_frame(data, link):
    """Decode an Ethernet frame (link='eth') or raw IPv4 packet (link='ip') into a dict."""
    p = {"len": len(data), "smac": None, "dmac": None, "ips": None, "ipd": None, "proto": "?", "sport": None,
         "dport": None, "flags": 0, "info": "", "arp": None, "dhcp": None, "dns": None, "sni": None, "payload": False,
         "tcp": False, "win": None, "pay": b"", "icmp": None}
    off = 0
    if link == "eth":
        if len(data) < 14:
            return None
        p["dmac"], p["smac"] = _mac(data[0:6]), _mac(data[6:12])
        et = struct.unpack("!H", data[12:14])[0]
        off = 14
        if et == 0x8100 and len(data) >= 18:
            et, off = struct.unpack("!H", data[16:18])[0], 18
        if et == 0x0806 and len(data) >= off + 28:
            a = data[off:off + 28]
            op = struct.unpack("!H", a[6:8])[0]
            arp = {"op": op, "smac": _mac(a[8:14]), "sip": _ip(a[14:18]), "tip": _ip(a[24:28])}
            p.update(proto="ARP", arp=arp, ips=arp["sip"])
            p["info"] = ("Who has %s? Tell %s" % (arp["tip"], arp["sip"])) if op == 1 else \
                        ("%s is at %s" % (arp["sip"], arp["smac"]))
            return p
        if et == 0x86DD:
            p.update(proto="IPv6", info="IPv6 packet")
            return p
        if et != 0x0800:
            p.update(proto="EtherType 0x%04x" % et)
            return p
    ip = data[off:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return p if link == "eth" else None
    ihl = (ip[0] & 15) * 4
    proto = ip[9]
    p["ips"], p["ipd"] = _ip(ip[12:16]), _ip(ip[16:20])
    l4 = ip[ihl:]
    if proto == 6 and len(l4) >= 20:
        sp, dpt = struct.unpack("!HH", l4[:4])
        fl = l4[13]
        pay = l4[(l4[12] >> 4) * 4:]
        p.update(sport=sp, dport=dpt, flags=fl, payload=bool(pay), tcp=True,
                 win=struct.unpack("!H", l4[14:16])[0], pay=bytes(pay[:160]))
        p["proto"] = PORT_PROTO.get(dpt) or PORT_PROTO.get(sp) or "TCP"
        fs = ",".join(n for b_, n in TCP_FLAGS if fl & b_)
        p["info"] = "%d → %d [%s]" % (sp, dpt, fs)
        if pay:
            if pay[:1] == b"\x16":
                sni = tls_sni(pay)
                if sni:
                    p["sni"] = sni
                    p["info"] = "TLS Client Hello → %s" % sni
            elif pay[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ") or pay[:5] == b"HTTP/":
                line = pay.split(b"\r\n", 1)[0][:90].decode("latin-1", "replace")
                host = re.search(rb"\r\nHost: ([^\r\n]+)", pay[:1500])
                p["proto"] = "HTTP"
                p["info"] = line + (("  (" + host.group(1).decode("latin-1", "replace")[:60] + ")") if host else "")
    elif proto == 17 and len(l4) >= 8:
        sp, dpt = struct.unpack("!HH", l4[:4])
        pay = l4[8:]
        p.update(sport=sp, dport=dpt, payload=bool(pay))
        p["proto"] = PORT_PROTO.get(dpt) or PORT_PROTO.get(sp) or ("QUIC" if 443 in (sp, dpt) else "UDP")
        if p["proto"] in ("TCP", "TLS", "HTTP"):
            p["proto"] = "UDP"
        if {53, 5353, 5355} & {sp, dpt}:
            q = dns_question(pay)
            if q:
                p["dns"] = q
                p["info"] = ("%s response %s" if q["response"] else "Query %s %s") % (q["type"], q["name"])
        elif {67, 68} & {sp, dpt}:
            dh = parse_dhcp(pay)
            if dh:
                p["dhcp"] = dh
                p["info"] = "DHCP %s%s%s" % (DHCP_TYPES.get(dh["type"], "?"), (" from '%s'" % dh["host"]) if dh["host"] else "",
                                             (" (%s)" % dh["vendor"]) if dh["vendor"] else "")
        elif 1900 in (sp, dpt):
            p["info"] = pay.split(b"\r\n", 1)[0][:80].decode("latin-1", "replace")
        if not p["info"]:
            p["info"] = "%d → %d  len=%d" % (sp, dpt, len(pay))
    elif proto == 1 and len(l4) >= 2:
        p.update(proto="ICMP", info=ICMP_TYPES.get(l4[0], "ICMP type %d" % l4[0]))
        p["icmp"] = l4[0]
    else:
        p["proto"] = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH"}.get(proto, "IP proto %d" % proto)
    return p


def read_tcp_table():
    """(listening ports, established connections) of this computer, via netstat/ss."""
    if IS_WIN:
        out = run(["netstat", "-ano", "-p", "TCP"])
    elif IS_MAC:
        out = run(["netstat", "-an", "-p", "tcp"])
    else:
        out = run(["ss", "-tan"]) or run(["netstat", "-tan"])
    addr = re.compile(r"(\d+\.\d+\.\d+\.\d+|\*)[:.](\d+|\*)")
    listening, est = set(), []
    for line in out.splitlines():
        up = line.upper()
        a = addr.findall(line)
        if not a:
            continue
        if "LISTEN" in up:
            ip, port = a[0]
            if port.isdigit() and not ip.startswith("127."):
                listening.add(int(port))
        elif "ESTAB" in up and len(a) >= 2 and a[0][1].isdigit() and a[1][1].isdigit():
            est.append((a[0][0], int(a[0][1]), a[1][0], int(a[1][1])))
    return listening, est


def _syn(p):
    return p["tcp"] and p["flags"] & 0x02 and not p["flags"] & 0x10


def _cleartext(p):
    pay = p["pay"] or b""
    if not p["tcp"] or not pay:
        return False
    up = pay[:64].upper()
    return ((p["dport"] in (21, 110) and up.startswith(b"PASS ")) or (p["dport"] == 143 and b" LOGIN " in up)
            or p["dport"] == 23 or b"\r\nAUTHORIZATION: BASIC" in pay.upper())


_PUBLIC = lambda c, ip: ip and not c["in_net"](ip) and not ip.startswith(("224.", "239.", "255.")) and ip != "0.0.0.0"  # nosec B104
# id: (title, needs a device, needs Ethernet/ARP, predicate(p, ctx))
ANALYSES = {
    "arp_dup": ("ARP spoofing (man-in-the-middle)", False, True,
                lambda p, c: bool(p["arp"]) and (c["ip_macs"][p["arp"]["sip"]].add(p["arp"]["smac"]) or
                                                 len(c["ip_macs"][p["arp"]["sip"]]) > 1)),
    "arp_fake_gw": ("Fake router announcements", False, True,
                    lambda p, c: bool(p["arp"]) and p["arp"]["op"] == 2 and p["arp"]["sip"] == c["gw"]
                    and c["gw_mac"] and p["arp"]["smac"] != c["gw_mac"]),
    "syn_scan": ("Port scans (SYN scans)", False, False, lambda p, c: _syn(p) and (p["win"] or 0) <= 1024),
    "stealth": ("Stealth scans (NULL / FIN / Xmas)", False, False,
                lambda p, c: p["tcp"] and (p["flags"] & 0x3F) in (0x00, 0x01, 0x29)),
    "closed_port": ("Closed-port replies", False, False, lambda p, c: p["tcp"] and p["flags"] & 0x14 == 0x14),
    "rogue_dhcp": ("Rogue DHCP server", False, False,
                   lambda p, c: bool(p["dhcp"]) and p["dhcp"]["type"] == 2 and (p["dhcp"]["server"] or p["ips"]) != c["gw"]),
    "dhcp_join": ("Devices joining the network", False, False, lambda p, c: bool(p["dhcp"]) and p["dhcp"]["type"] in (1, 3)),
    "remote_login": ("Remote login attempts", False, False,
                     lambda p, c: _syn(p) and p["dport"] in (22, 23, 2323, 3389, 5900, 5555)),
    "cleartext_pw": ("Passwords in clear text", False, False, lambda p, c: _cleartext(p)),
    "ping_sweep": ("Ping sweeps", False, False, lambda p, c: p["icmp"] == 8),
    "dns_susp": ("Suspicious DNS (tunnelling / malware)", False, False,
                 lambda p, c: bool(p["dns"]) and not p["dns"]["response"] and (len(p["dns"]["name"]) > 50 or p["dns"]["qt"] == 16)),
    "smb1": ("Old, vulnerable file sharing (SMBv1)", False, False,
             lambda p, c: p["tcp"] and bool({p["sport"], p["dport"]} & {139, 445}) and b"\xffSMB" in (p["pay"] or b"")[:16]),
    "http_post": ("Unencrypted web logins / form posts", False, False,
                  lambda p, c: p["proto"] == "HTTP" and (p["pay"] or b"").startswith(b"POST")),
    # per-device checks (scoped to the device's IP / MAC)
    "d_all": ("Everything from or to this device", True, False, lambda p, c: True),
    "d_new": ("New connections it starts", True, False, lambda p, c: _syn(p) and p["ips"] == c["ip"]),
    "d_in": ("Who is connecting to it", True, False, lambda p, c: _syn(p) and p["ipd"] == c["ip"]),
    "d_remote": ("Remote-control / login ports", True, False,
                 lambda p, c: p["tcp"] and bool({p["sport"], p["dport"]} & {22, 23, 2323, 3389, 5900, 5555, 8291})),
    "d_cleartext": ("Passwords sent without encryption", True, False, lambda p, c: _cleartext(p)),
    "d_sites": ("Websites and services it contacts", True, False,
                lambda p, c: p["ips"] == c["ip"] and ((bool(p["dns"]) and not p["dns"]["response"]) or bool(p["sni"]))),
    "d_leaving": ("Traffic leaving your network", True, False, lambda p, c: p["ips"] == c["ip"] and _PUBLIC(c, p["ipd"])),
    "d_arp": ("Its address announcements (ARP)", True, True,
              lambda p, c: bool(p["arp"]) and (p["arp"]["smac"] == c["mac"] or p["arp"]["sip"] == c["ip"])),
    "d_unusual": ("Unusual ports", True, False,
                  lambda p, c: p["ips"] == c["ip"] and p["dport"] is not None
                  and p["dport"] not in (53, 67, 80, 123, 443, 853, 1900, 5353, 5355, 8883) and _PUBLIC(c, p["ipd"])),
    "d_media": ("Video / control streams", True, False,
                lambda p, c: bool({p["sport"], p["dport"]} & {554, 1883, 34567, 37777})),
    "d_admin": ("Admin logins to this device", True, False,
                lambda p, c: _syn(p) and p["ipd"] == c["ip"] and p["dport"] in (80, 443, 8080, 22, 23)),
}


class Monitor:
    def __init__(self, app):
        self.app = app
        self.lock = threading.RLock()
        self.stop_evt = threading.Event()
        self.running = False
        self.started = None
        self.alerts, self.next_id, self.dedupe = [], 1, {}
        self.clock = time.time
        self.stats, self.ip_mac = {}, {}
        self.unknown_seen = set()
        self.conns, self.listening = {}, []
        self.ring = __import__("collections").deque(maxlen=40000)
        self.recent = __import__("collections").deque(maxlen=1500)
        self.sock = self.proc = None
        self.cap = {"enabled": False, "running": False, "error": None, "method": None, "packets": 0, "rate": 0,
                    "link": "eth"}
        self._rate = (time.time(), 0)
        self.net = self.me = self.me_mac = self.gw = self.gw_mac = self.iface = None
        self.known = set()

    # ---- helpers -----------------------------------------------------------
    def in_net(self, ip):
        try:
            return bool(ip) and ipaddress.ip_address(ip) in self.net
        except ValueError:
            return False

    def key_for(self, mac=None, ip=None):
        if mac and valid_unicast_mac(mac):
            return mac
        if ip and self.in_net(ip):
            m = self.ip_mac.get(ip) or (self.me_mac if ip == self.me else None)
            return m or "ip:" + ip
        return None

    def _st(self, key, ip=None):
        s = self.stats.get(key)
        if s is None:
            s = self.stats[key] = {"ip": None, "pi": 0, "po": 0, "bi": 0, "bo": 0, "last": 0, "seen": 0,
                                   "protos": defaultdict(int), "peers": defaultdict(int), "ports": defaultdict(int),
                                   "dns": [], "sites": [], "dhcp": None, "os": None, "arp_t": [], "syn": [],
                                   "pk": __import__("collections").deque(maxlen=300)}
        if ip and self.in_net(ip):
            s["ip"] = ip
        return s

    @staticmethod
    def _top(d, n):
        return sorted(d.items(), key=lambda kv: -kv[1])[:n]

    def vendor(self, mac):
        try:
            return self.app.oui.lookup(mac)
        except Exception:
            return None

    def dev_name(self, mac=None, ip=None):
        for d in (self.app.result or {}).get("devices", []):
            if (mac and d.get("mac") == mac) or (ip and d.get("ip") == ip):
                return d.get("name")
        return None

    def who(self, mac=None, ip=None):
        n = self.dev_name(mac, ip)
        bits = ([n] if n else []) + ([ip] if ip else []) + ([mac] if mac and not n else [])
        return " ".join(bits) if bits else "an unknown device"

    def alert(self, sev, kind, title, detail, fix=None, mac=None, ip=None, key=None, ttl=900):
        now = self.clock()
        k = key or (kind, mac, ip)
        with self.lock:
            if k in self.dedupe and now - self.dedupe[k] < ttl:
                return
            self.dedupe[k] = now
            a = {"id": self.next_id, "t": now, "severity": sev, "kind": kind, "title": title, "detail": detail,
                 "fix": fix, "mac": mac, "ip": ip}
            self.next_id += 1
            self.alerts.append(a)
            if len(self.alerts) > 1500:
                self.alerts = self.alerts[-1000:]
        if self.clock is not time.time:
            return                                    # demo engine: keep everything in memory
        try:
            ensure_data_dir()
            ap = DATA_DIR / "alerts.jsonl"
            if ap.exists() and ap.stat().st_size > 5_000_000:      # bounded log (rotate once)
                os.replace(ap, DATA_DIR / "alerts.1.jsonl")
            with open(ap, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(dict(a, time=dt.datetime.fromtimestamp(now).isoformat(timespec="seconds"))) + "\n")
        except OSError:
            pass
        if sev in ("critical", "high", "medium"):
            print("[%s] %s: %s - %s" % (time.strftime("%H:%M:%S"), sev.upper(), safe_text(title), safe_text(detail, 400)), flush=True)

    def refresh_known(self):
        known = {d["mac"] for d in (self.app.result or {}).get("devices", []) if d.get("mac")}
        hist = load_json(DATA_DIR / "history.json", {}).get("devices", {})
        self.known = known | {k for k in hist if not k.startswith("ip:")}

    def check_new_mac(self, mac, ip):
        if not mac or not valid_unicast_mac(mac) or mac in (self.me_mac, self.gw_mac) or mac in self.known \
                or mac in self.unknown_seen or (ip and not self.in_net(ip)) or (ip and ip == self.me):
            return
        self.unknown_seen.add(mac)
        now = time.time()
        self._unk_t = [x for x in getattr(self, "_unk_t", []) if now - x < 600] + [now]
        if len(self._unk_t) > 25:                     # alert-flooding / MAC-flooding protection (CWE-400)
            self.alert("high", "macflood", "Many unknown devices appearing at once",
                       "More than 25 new hardware addresses appeared in 10 minutes. This can be a MAC-flooding attack "
                       "(used to overload switches and eavesdrop) or a misbehaving device.",
                       "Unplug devices one at a time to find the source, and change your Wi-Fi password.",
                       key=("macflood",), ttl=3600)
            return
        v = self.vendor(mac)
        extra = (" Made by %s." % v.rstrip(".")) if v else (" It uses a private (randomized) address, typical of "
                                                              "phones and laptops." if is_random_mac(mac) else "")
        self.alert("medium", "unknown", "Unknown device on your network",
                   "%s (%s) isn't in your scanned device list.%s" % (ip or "A device", mac, extra),
                   "If you don't recognize it, check your router's client list, change your Wi-Fi password and turn "
                   "off WPS. If it's yours, run a new scan so it's added to your device list.", mac=mac, ip=ip,
                   ttl=10 ** 9)

    # ---- start / stop --------------------------------------------------------
    def start(self, capture=True):
        if self.running:
            return True, None
        try:
            ctx = detect_network(None, lambda m: None)
        except ValueError as e:
            return False, str(e)
        res = self.app.result or {}
        try:
            self.net = ipaddress.ip_network((res.get("network") or {}).get("network") or ctx["network"], strict=False)
        except ValueError:
            self.net = ctx["net"]
        self.me, self.me_mac, self.gw, self.iface = ctx["ip"], ctx["mac"], ctx["gateway"], ctx["iface"]
        gwdev = next((d for d in res.get("devices", []) if d.get("is_gateway")), None)
        arp = read_arp_table()
        self.gw_mac = (gwdev or {}).get("mac") or arp.get(self.gw)
        self.ip_mac.update({ip: m for ip, m in arp.items() if self.in_net(ip)})
        for d in res.get("devices", []):
            if d.get("mac") and d.get("ip"):
                self.ip_mac.setdefault(d["ip"], d["mac"])
        self.refresh_known()
        self.stop_evt.clear()
        self.running, self.started = True, time.time()
        self.cap.update(enabled=False, running=False, error=None, packets=0, rate=0, method=None)
        threading.Thread(target=self._watch_loop, daemon=True).start()
        if capture:
            if not is_admin():
                self.cap["error"] = ("Packet capture needs administrator rights. The built-in watch is running; "
                                     "use 'Enable packet capture' to restart as administrator.") if IS_WIN else \
                                    ("Packet capture needs root. Start HomeNet Scout with: sudo python3 homenet_scout.py")
            else:
                self.cap["enabled"] = True
                threading.Thread(target=self._capture_loop, daemon=True).start()
        self.alert("info", "monitor", "Monitoring started",
                   "Watching %s from %s%s." % (self.net, self.me, " with packet capture" if self.cap["enabled"] else ""),
                   key=("start", self.started))
        return True, None

    def stop(self):
        self.stop_evt.set()
        self.running = False
        try:
            if self.sock is not None:
                if IS_WIN:
                    try:
                        self.sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                    except Exception:
                        pass
                self.sock.close()
        except Exception:
            pass
        self.sock = None
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except Exception:
                pass
        self.cap["running"] = False

    # ---- built-in watch (no special rights needed) ----------------------------
    def _watch_loop(self):
        next_sweep = 0
        targets = [str(h) for h in self.net.hosts()] if self.net.num_addresses <= 4096 else []
        while not self.stop_evt.is_set():
            try:
                if time.time() >= next_sweep and targets:
                    nudge(targets)
                    next_sweep = time.time() + 60
                    self.stop_evt.wait(1.5)
                self._check_arp(read_arp_table())
                self._check_tcp()
            except Exception:
                traceback.print_exc()
            self.stop_evt.wait(8)

    def _check_arp(self, arp):
        now = time.time()
        gw_macs = set()
        for ip, mac in arp.items():
            if not self.in_net(ip):
                continue
            with self.lock:
                self._st(mac, ip)["seen"] = now
                prev = self.ip_mac.get(ip)
                self.ip_mac[ip] = mac
            if ip == self.gw:
                gw_macs.add(mac)
            elif prev and prev != mac:
                self.alert("medium", "conflict", "Address changed owner",
                           "%s moved from %s to %s. Normal if a device was replaced or reconnected, but it can also "
                           "mean an IP conflict or spoofing." % (ip, prev, mac),
                           "If it keeps happening, check both devices.", mac=mac, ip=ip)
            self.check_new_mac(mac, ip)
        for mac in gw_macs:
            if self.gw_mac and mac != self.gw_mac:
                self.alert("critical", "arpspoof", "Someone may be impersonating your router (ARP spoofing)",
                           "Your router %s normally has MAC %s, but this computer now has %s for it (%s). This is how "
                           "man-in-the-middle attacks intercept traffic." % (self.gw, self.gw_mac, mac, self.who(mac)),
                           "Disconnect the device with MAC %s, change your Wi-Fi password, and clear this computer's "
                           "ARP cache (Windows: 'arp -d *' as administrator). If you just replaced your router, run a "
                           "new scan." % mac, mac=mac, ip=self.gw)

    def _check_tcp(self):
        listening, est = read_tcp_table()
        now, current = time.time(), {}
        for lip, lport, rip, rport in est:
            if lip != self.me or not self.in_net(rip) or rip == self.me or lport not in listening:
                continue
            k = (rip, lport)
            svc = SENSITIVE_LOCAL.get(lport) or PORTS.get(lport) or "port %d" % lport
            current[k] = self.conns.get(k) or {"ip": rip, "port": lport, "since": now, "service": svc}
            if k not in self.conns:
                mac = self.ip_mac.get(rip)
                if lport in REMOTE_CONTROL:
                    self.alert("high", "remote", "Remote access session to this computer",
                               "%s is connected to this computer's %s (port %d)." % (self.who(mac, rip), svc, lport),
                               "If you didn't start this, disconnect from the network, change this computer's "
                               "password and turn off %s." % svc, mac=mac, ip=rip, key=("remote", rip, lport), ttl=3600)
                else:
                    self.alert("info", "inbound", "Device connected to this computer",
                               "%s opened a connection to this computer's %s (port %d)." % (self.who(mac, rip), svc, lport),
                               None, mac=mac, ip=rip, key=("in", rip, lport), ttl=3600)
        with self.lock:
            self.conns, self.listening = current, sorted(listening)

    # ---- packet capture ------------------------------------------------------
    def _capture_loop(self):
        try:
            if IS_WIN:
                self.cap.update(method="Windows raw socket (built in)", link="ip")
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((self.me, 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                s.settimeout(1.0)
                self.sock = s
                self.cap["running"] = True
                while not self.stop_evt.is_set():
                    try:
                        data = s.recv(65535)
                    except socket.timeout:
                        continue
                    self._frame(time.time(), data, "ip")
            elif IS_MAC:
                self.cap.update(method="macOS tcpdump (built in)", link="eth")
                td = sys_tool("tcpdump")
                if not td:
                    raise OSError("the system tcpdump tool wasn't found")
                self.proc = subprocess.Popen([td, "-i", safe_text(self.iface, 32), "-U", "-n", "-s", str(SNAPLEN), "-w", "-"],  # nosec B603
                                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
                f = self.proc.stdout
                gh = f.read(24)
                if len(gh) < 24:
                    raise OSError("tcpdump could not start (are you running with sudo?)")
                endian = "<" if gh[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
                nano = gh[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
                self.cap["running"] = True
                while not self.stop_evt.is_set():
                    rh = f.read(16)
                    if len(rh) < 16:
                        break
                    ts, tu, incl, _ = struct.unpack(endian + "IIII", rh)
                    self._frame(ts + tu / (1e9 if nano else 1e6), f.read(incl), "eth")
            else:
                self.cap.update(method="Linux packet socket (built in)", link="eth")
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
                iface = self.iface
                if not iface or not os.path.exists("/sys/class/net/%s" % iface):
                    cands = [n for n in sorted(os.listdir("/sys/class/net")) if n != "lo"]
                    iface = next((n for n in cands if Path("/sys/class/net/%s/operstate" % n).read_text().strip() == "up"),
                                 cands[0] if cands else "lo")
                s.bind((iface, 0))
                s.settimeout(1.0)
                self.sock = s
                self.cap["running"] = True
                while not self.stop_evt.is_set():
                    try:
                        data = s.recv(65535)
                    except socket.timeout:
                        continue
                    self._frame(time.time(), data, "eth")
        except Exception as e:
            if not self.stop_evt.is_set():
                self.cap["error"] = "Packet capture stopped: %s" % e
        self.cap["running"] = False

    def _frame(self, t, data, link):
        """Never let a malformed packet stop the capture (CWE-248)."""
        try:
            self._frame_inner(t, data, link)
        except Exception:
            pass

    def clear(self):
        with self.lock:
            self.alerts, self.dedupe, self.stats = [], {}, {}
            self.ring.clear()
            self.recent.clear()
            self.unknown_seen = set()

    def _frame_inner(self, t, data, link):
        p = decode_frame(data, link)
        if not p:
            return
        ips, ipd, ln = p["ips"], p["ipd"], p["len"]
        me = self.me
        if not self.me_mac and ips == me and p["smac"] and valid_unicast_mac(p["smac"]):
            self.me_mac = p["smac"]
        with self.lock:
            self.cap["packets"] += 1
            self.ring.append((t, data[:SNAPLEN], len(data), ips, ipd, p["smac"], p["dmac"]))
        # bulk data of this computer with the internet: count only, skip detail
        bulk = (p["sport"] is not None and not p["dhcp"] and not p["dns"] and not p["sni"]
                and ((ips == me and not self.in_net(ipd)) or (ipd == me and not self.in_net(ips)))
                and (p["proto"] in ("QUIC", "UDP", "TLS", "TCP") and not (p["flags"] & 0x07)))
        sk = self.key_for(p["smac"], ips)
        dk = self.key_for(p["dmac"] if p["dmac"] and valid_unicast_mac(p["dmac"]) else None, ipd)
        summary = None if bulk else {"t": t, "s": ips or p["smac"], "d": ipd or p["dmac"], "p": p["proto"],
                                     "i": p["info"][:140], "l": ln}
        with self.lock:
            if sk:
                s = self._st(sk, ips)
                s["po"] += 1
                s["bo"] += ln
                s["last"] = t
                s["protos"][p["proto"]] += 1
                if ipd:
                    s["peers"][ipd] += 1
                if p["dport"] is not None and not bulk:
                    s["ports"]["%s/%d" % ("tcp" if p["flags"] or p["proto"] in ("TCP", "TLS", "HTTP") else "udp", p["dport"])] += 1
                if p["dns"] and not p["dns"]["response"] and p["dns"]["name"] not in s["dns"]:
                    s["dns"] = (s["dns"] + [p["dns"]["name"]])[-30:]
                if p["sni"] and p["sni"] not in s["sites"]:
                    s["sites"] = (s["sites"] + [p["sni"]])[-30:]
                if summary:
                    s["pk"].append(summary)
                if len(s["peers"]) > 400:
                    s["peers"] = defaultdict(int, self._top(s["peers"], 150))
                if len(s["ports"]) > 400:
                    s["ports"] = defaultdict(int, self._top(s["ports"], 150))
            if dk and dk != sk:
                d = self._st(dk, ipd)
                d["pi"] += 1
                d["bi"] += ln
                d["last"] = t
                d["protos"][p["proto"]] += 1
                if ips:
                    d["peers"][ips] += 1
                if summary:
                    d["pk"].append(summary)
            if summary:
                self.recent.append(summary)
        if p["smac"] and (not ips or self.in_net(ips)):
            self.check_new_mac(p["smac"], ips if self.in_net(ips) else None)
        self._detect(t, p)

    def _detect(self, t, p):
        ips, ipd = p["ips"], p["ipd"]
        # ARP (Ethernet capture: Linux / macOS)
        a = p["arp"]
        if a:
            amac, aip, tip = a["smac"], a["sip"], a["tip"]
            if aip == self.gw and self.gw_mac and amac != self.gw_mac:
                self.alert("critical", "arpspoof", "Someone is impersonating your router (ARP spoofing)",
                           "%s is announcing that it is your router %s (real router MAC: %s). This is how "
                           "man-in-the-middle attacks intercept everyone's traffic." % (self.who(amac), self.gw, self.gw_mac),
                           "Find and disconnect the device with MAC %s, change your Wi-Fi password and turn off WPS."
                           % amac, mac=amac, ip=aip)
            if aip and aip != "0.0.0.0" and self.in_net(aip):  # nosec B104 - comparison, not a bind
                with self.lock:
                    prev = self.ip_mac.get(aip)
                    self.ip_mac[aip] = amac
                if prev and prev != amac and aip != self.gw:
                    self.alert("medium", "conflict", "Two devices claim the same IP address",
                               "%s was %s and is now claimed by %s: an IP conflict or ARP spoofing." % (aip, prev, amac),
                               "If it repeats, find both devices and give them DHCP reservations in your router.",
                               mac=amac, ip=aip)
            if a["op"] == 1 and amac not in (self.me_mac, self.gw_mac) and aip not in (self.me, self.gw):
                with self.lock:
                    st = self._st(amac, aip)
                    st["arp_t"] = [x for x in st["arp_t"] if t - x[0] < 60] + [(t, tip)]
                    n = len({x[1] for x in st["arp_t"]})
                if n >= 25:
                    self.alert("high", "scan", "Network scan from a device",
                               "%s asked for %d different addresses in one minute. Network scanners do this to map "
                               "your network." % (self.who(amac, aip), n),
                               "If you aren't running a scanner on that device, it may be compromised or an intruder: "
                               "disconnect it and change your Wi-Fi password.", mac=amac, ip=aip)
            return
        # connection attempts / port scans against this computer
        if p["dport"] is not None and p["flags"] & 0x02 and not p["flags"] & 0x10 and ipd == self.me \
                and ips != self.me and self.in_net(ips):
            mac = p["smac"] or self.ip_mac.get(ips)
            with self.lock:
                st = self._st(self.key_for(mac, ips), ips)
                st["syn"] = [x for x in st["syn"] if t - x[0] < 60] + [(t, p["dport"])]
                n = len({x[1] for x in st["syn"]})
            if n >= 15:
                self.alert("high", "portscan", "Port scan against this computer",
                           "%s tried %d different ports on this computer within a minute." % (self.who(mac, ips), n),
                           "Make sure this computer's firewall is on. If you don't recognize the device, disconnect it and "
                           "change your Wi-Fi password.", mac=mac, ip=ips)
            elif p["dport"] in SENSITIVE_LOCAL:
                svc = SENSITIVE_LOCAL[p["dport"]]
                self.alert("medium" if p["dport"] in REMOTE_CONTROL else "info", "attempt",
                           "Connection attempt to this computer's %s" % svc,
                           "%s tried to connect to port %d (%s)." % (self.who(mac, ips), p["dport"], svc),
                           "Expected if you use %s from that device; otherwise block it in the firewall." % svc,
                           mac=mac, ip=ips, key=("attempt", ips, p["dport"]), ttl=3600)
        # DHCP
        dh = p["dhcp"]
        if dh:
            server = dh["server"] or ips
            if dh["type"] in (2, 5) and server and server not in (self.gw, "0.0.0.0") and not (  # nosec B104
                    self.gw_mac and p["smac"] == self.gw_mac):
                self.alert("high", "roguedhcp", "Unexpected DHCP server",
                           "%s is handing out IP addresses, but your router is %s. A rogue DHCP server can redirect all "
                           "traffic through an attacker." % (self.who(p["smac"], server), self.gw),
                           "If it isn't a second router you set up on purpose, disconnect it. Routers used as access "
                           "points should have DHCP turned off.", mac=p["smac"], ip=server)
            if dh["type"] in (1, 3, 8) and dh["mac"] and valid_unicast_mac(dh["mac"]):
                cm = dh["mac"]
                with self.lock:
                    st = self._st(cm, dh["req"])
                    if dh["host"]:
                        st["dhcp"] = dh["host"]
                    if dh["vendor"]:
                        st["os"] = dh["vendor"]
                if cm not in self.known and cm != self.me_mac:
                    self.alert("medium", "joining", "New device joining your network",
                               "A device %s(%s%s) is asking your router for an address." % (
                                   ("named '%s' " % dh["host"]) if dh["host"] else "", cm,
                                   (", reports '%s'" % dh["vendor"]) if dh["vendor"] else ""),
                               "If you don't recognize it, change your Wi-Fi password and check your router's client list.",
                               mac=cm, ip=dh["req"], key=("joining", cm), ttl=3600)

    # ---- exports -------------------------------------------------------------
    def pcap(self, ip=None, mac=None):
        link = 1 if self.cap.get("link") == "eth" else 101
        out = io.BytesIO()
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, link))
        with self.lock:
            rows = list(self.ring)
        for t, data, orig, ips, ipd, smac, dmac in rows:
            if ip and ip not in (ips, ipd) and not (mac and mac in (smac, dmac)):
                continue
            out.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(data), orig))
            out.write(data)
        return out.getvalue()

    def packets(self, key=None, limit=300):
        with self.lock:
            if key:
                s = self.stats.get(key)
                rows = list(s["pk"]) if s else []
            else:
                rows = list(self.recent)
        return rows[-limit:]

    # ---- in-app analysis of captured packets (the "expert filters", run locally) ----
    def analyze(self, aid, ip=None, mac=None):
        if aid not in ANALYSES:
            return {"ok": False, "error": "unknown analysis"}
        try:
            ip = str(ipaddress.IPv4Address(ip)) if ip else None
        except ValueError:
            return {"ok": False, "error": "bad ip"}
        mac = norm_mac(mac) if mac else None
        title, needs_dev, needs_eth, pred = ANALYSES[aid]
        if needs_dev and not (ip or mac):
            return {"ok": False, "error": "this check needs a device"}
        link = "eth" if self.cap.get("link") == "eth" else "ip"
        with self.lock:
            rows = list(self.ring)
        ctx = {"ip": ip, "mac": mac, "gw": self.gw, "gw_mac": self.gw_mac, "in_net": self.in_net,
               "ip_macs": defaultdict(set)}
        matches, total, srcs = [], 0, defaultdict(int)
        for t, data, orig, ips, ipd, smac, dmac in rows:
            try:
                p = decode_frame(data, link)
            except Exception:
                continue
            if not p:
                continue
            total += 1
            if (ip or mac) and not ((ip and ip in (p["ips"], p["ipd"])) or (mac and mac in (p["smac"], p["dmac"]))
                                    or (p["arp"] and mac and p["arp"]["smac"] == mac)):
                continue
            try:
                hit = pred(p, ctx)
            except Exception:
                hit = False
            if hit:
                src = (p["arp"]["smac"] if p["arp"] else p["ips"] or p["smac"]) or "?"   # ARP: the real sender
                srcs[src] += 1
                matches.append({"t": t, "s": src, "d": p["ipd"] or p["dmac"], "p": p["proto"],
                                "i": safe_text(p["info"], 140), "l": orig})
        span = (rows[-1][0] - rows[0][0]) if len(rows) > 1 else 0
        note = None
        if needs_eth and link == "ip":
            note = ("Windows packet capture doesn't include ARP, so this check is done continuously by the built-in "
                    "ARP-table watch instead - any problem appears in Alerts.")
        elif not rows:
            note = "No packets captured yet. Start monitoring with packet capture, then run this again."
        return {"ok": True, "id": aid, "title": title, "total": total, "count": len(matches), "span": round(span),
                "matches": matches[-200:][::-1], "top": self._top(srcs, 5), "note": note}

    # ---- snapshot for the UI -------------------------------------------------
    def snapshot(self, since=0):
        now = time.time()
        with self.lock:
            t0, p0 = self._rate
            if now - t0 >= 2:
                self.cap["rate"] = round((self.cap["packets"] - p0) / (now - t0), 1)
                self._rate = (now, self.cap["packets"])
            devs = {}
            for k, s in self.stats.items():
                devs[k] = {"ip": s["ip"], "pi": s["pi"], "po": s["po"], "bi": s["bi"], "bo": s["bo"],
                           "last": max(s["last"], s["seen"]) or None, "pkt_last": s["last"] or None,
                           "protos": self._top(s["protos"], 8), "peers": self._top(s["peers"], 8),
                           "ports": self._top(s["ports"], 10), "dns": s["dns"][-20:], "sites": s["sites"][-20:],
                           "dhcp": s["dhcp"], "os": s["os"]}
            alerts = [a for a in self.alerts if a["id"] > since][-400:]
            conns = list(self.conns.values())
        return {"running": self.running, "started": self.started, "now": now, "admin": is_admin(),
                "can_elevate": IS_WIN and not is_admin(), "tools": {},
                "capture": dict(self.cap), "me": self.me, "gw": self.gw, "gw_mac": self.gw_mac,
                "net": str(self.net) if self.net else None, "devices": devs, "alerts": alerts,
                "last_id": self.next_id - 1, "conns": conns,
                "listening": [{"port": p, "service": SENSITIVE_LOCAL.get(p) or PORTS.get(p) or ""} for p in self.listening]}


def elevate_windows(port, key):
    """Relaunch HomeNet Scout as administrator (Windows UAC prompt). Python runs in isolated mode (-I)
    so nothing from the current folder or PYTHON* variables is loaded with admin rights."""
    import ctypes
    script = os.path.abspath(sys.argv[0])
    params = subprocess.list2cmdline(["-I", script, "--port", str(port), "--no-open", "--handoff", key,
                                      "--start-monitor"])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, os.path.dirname(script), 1)
    return rc > 32


DATA_FILES = ("history.json", "last_scan.json", "known_devices.json", "alerts.jsonl", "alerts.1.jsonl")


class App:
    def __init__(self, log):
        self.log = log
        self.session = secrets.token_urlsafe(32)     # cookie value (who may use the app)
        self.csrf = secrets.token_urlsafe(32)        # sent in a header on every change request
        self.codes = {}                              # one-time login codes -> expiry
        self.handoff = None
        self.httpd = None
        self.port = None
        self.oui = OUIDatabase()
        self.prog = Progress(log=log)
        res = load_json(DATA_DIR / "last_scan.json", None)
        self.result = res if isinstance(res, dict) and isinstance(res.get("devices"), list) else None
        self.thread = None
        self.monitor = Monitor(self)

    # ---- access ------------------------------------------------------------
    def new_login_url(self):
        now = time.time()
        self.codes = {c: t for c, t in self.codes.items() if t > now}
        code = secrets.token_urlsafe(24)
        self.codes[code] = now + 120
        return "http://127.0.0.1:%d/login?code=%s" % (self.port, code)

    def use_code(self, code):
        exp = self.codes.pop(code or "", None) if code else None
        return bool(exp and exp > time.time())

    def oui_info(self):
        return {"status": self.oui.status, "source": self.oui.source, "error": self.oui.error, "folder": str(DATA_DIR)}

    @staticmethod
    def network_info(subnet=None):
        try:
            ctx = detect_network(subnet, lambda m: None)
            return {k: v for k, v in ctx.items() if k != "net"}
        except Exception as e:
            return {"error": safe_text(e, 200)}

    # ---- scanning ------------------------------------------------------------
    def start_scan(self, params):
        if self.thread and self.thread.is_alive():
            return False, "A scan is already running."
        subnet = safe_text(params.get("subnet") or "", 40).strip() or None
        if subnet:
            try:
                validate_scan_net(subnet)
            except ValueError as e:
                return False, str(e)
        p = self.prog
        p.cancel.clear()
        with p.lock:
            p.state, p.stage, p.done, p.total, p.found = "running", 0, 0, 0, 0
            p.lines, p.error, p.started = [], None, time.time()
        opts = {"ports": params.get("ports", True) is True, "fast": params.get("fast") is True, "vendor": self.oui.lookup}
        self.thread = threading.Thread(target=self._run, args=(subnet, opts), daemon=True)
        self.thread.start()
        return True, None

    def _run(self, subnet, opts):
        p = self.prog
        try:
            ctx = detect_network(subnet, p.log)
            p.log("This computer: %s (%s) on %s, router %s" % (ctx["ip"], safe_text(ctx["iface"], 40), ctx["network"],
                                                                 ctx["gateway"] or "not found"))
            raw, duration = scan(ctx, opts, p)
            p.check()
            data = build_report(raw, ctx, self.oui, duration)
            self.result = data
            try:
                write_private(DATA_DIR / "last_scan.json", _json(data))
            except OSError:
                pass
            s = data["summary"]
            p.log("Done: %d devices, score %d/100 (grade %s)." % (len(data["devices"]), s["score"], s["grade"]))
            p.state = "done"
            self.monitor.refresh_known()
        except Cancelled:
            p.log("Scan cancelled.")
            p.state = "cancelled"
        except ValueError as e:
            p.error = str(e)
            p.log(p.error)
            p.state = "error"
        except Exception:
            p.error = "The scan stopped because of an unexpected error. Details are in the HomeNet Scout window."
            p.log(p.error)
            traceback.print_exc()
            p.state = "error"

    def set_nickname(self, mac, name):
        mac = norm_mac(mac or "")
        if not mac:
            return {"ok": False, "error": "bad MAC address"}
        name = safe_text(name or "", 60).strip()
        path = DATA_DIR / "known_devices.json"
        known = load_json(path, {})
        known = {norm_mac(str(k)): v for k, v in known.items() if norm_mac(str(k))} if isinstance(known, dict) else {}
        if name:
            known[mac] = {"name": name}
        else:
            known.pop(mac, None)
        try:
            write_private(path, json.dumps(known, indent=2, ensure_ascii=False))
        except OSError:
            return {"ok": False, "error": "Couldn't save the nickname."}
        out = {"ok": True}
        for d in (self.result or {}).get("devices", []):
            if d.get("mac") == mac:
                d["known_name"] = name or None
                name_device(d)
                out.update(name=d["name"], name_src=d["name_src"])
        if self.result:
            self.result["known"] = {m: (v.get("name") if isinstance(v, dict) else v) for m, v in known.items()}
            try:
                write_private(DATA_DIR / "last_scan.json", _json(self.result))
            except OSError:
                pass
        return out

    def delete_data(self, include_oui=False):
        self.monitor.stop()
        self.monitor.clear()
        names = DATA_FILES + (("oui.txt",) if include_oui else ())
        for n in names:
            try:
                (DATA_DIR / n).unlink()
            except OSError:
                pass
        self.result = None
        if include_oui:
            self.oui = OUIDatabase()

    def page(self, nonce):
        cfg = {"mode": "app", "token": self.csrf, "network": self.network_info(), "oui": self.oui_info(),
               "state": self.prog.state, "data_dir": str(DATA_DIR), "admin": is_admin()}
        return render_page(self.result, cfg, nonce)

    def shutdown_soon(self, delay=0.6):
        self.monitor.stop()
        if self.httpd:
            threading.Timer(delay, self.httpd.shutdown).start()


LOCKED_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
LOCKED_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>HomeNet Scout</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0f1c;color:#e7ecf7;font:15px/1.5 system-ui,sans-serif}
.b{max-width:520px;padding:28px;border:1px solid #223055;border-radius:16px;background:#121a2f}
h1{font-size:20px;margin:0 0 10px}p{color:#aab5d3}code{background:#070c18;padding:2px 6px;border-radius:6px}
</style></head><body><div class="b"><h1>&#x1F512; HomeNet Scout is locked</h1>
<p>For your security, HomeNet Scout only opens from the private link it creates when it starts.</p>
<p>Switch to the <b>HomeNet Scout</b> window and press <b>Enter</b> to open it again, or start it with
<code>python homenet_scout.py</code>.</p></div></body></html>"""

SEC_HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
    "Cache-Control": "no-store", "Pragma": "no-cache",
}
POST_LIMIT, IMPORT_LIMIT = 65_536, 12_000_000


def make_handler(app):
    import http.cookies

    class Handler(BaseHTTPRequestHandler):
        server_version = "HomeNetScout"
        sys_version = ""
        timeout = 20                                  # slow-client / slowloris protection

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None, csp=None):
            if isinstance(body, (dict, list)):
                body = _json(body)
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SEC_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Security-Policy", csp or "default-src 'none'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _host_ok(self):
            # exact Host match blocks DNS-rebinding attacks (CWE-350)
            return (self.headers.get("Host") or "").lower() in ("127.0.0.1:%d" % app.port, "localhost:%d" % app.port)

        def _origin_ok(self):
            o = self.headers.get("Origin")
            if o and o.lower() not in ("http://127.0.0.1:%d" % app.port, "http://localhost:%d" % app.port):
                return False
            sfs = self.headers.get("Sec-Fetch-Site")
            return sfs in (None, "same-origin", "none")

        def _authed(self):
            try:
                c = http.cookies.SimpleCookie(self.headers.get("Cookie") or "")
                v = c["hns_session"].value if "hns_session" in c else ""
            except http.cookies.CookieError:
                return False
            return bool(v) and secrets.compare_digest(v, app.session)

        def _query(self):
            return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, {"error": "forbidden"})
            path = urllib.parse.urlparse(self.path).path
            q = self._query()
            if path == "/login":
                if not self._origin_ok() or not app.use_code((q.get("code") or [""])[0][:64]):
                    return self._send(403, LOCKED_PAGE, "text/html; charset=utf-8", csp=LOCKED_CSP)
                return self._send(303, "", "text/plain", {
                    "Location": "/", "Set-Cookie": "hns_session=%s; HttpOnly; SameSite=Strict; Path=/" % app.session})
            if path == "/api/ping":
                return self._send(200, {"app": APP})
            if path == "/api/handoff":
                h = app.handoff
                key = (q.get("key") or [""])[0][:64]
                if not h or time.time() > h["until"] or not key or not secrets.compare_digest(key, h["key"]):
                    return self._send(403, {"error": "forbidden"})
                app.handoff = None
                print("\nHomeNet Scout is now running as administrator in its own window. "
                      "This copy is closing - you can close this window.", flush=True)
                app.shutdown_soon(0.4)
                return self._send(200, {"session": app.session, "csrf": app.csrf})
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            if not self._authed():
                if path in ("/", "/index.html"):
                    return self._send(401, LOCKED_PAGE, "text/html; charset=utf-8", csp=LOCKED_CSP)
                return self._send(401, {"error": "locked"})
            if path in ("/", "/index.html"):
                nonce = secrets.token_urlsafe(18)
                csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; img-src data:; "
                       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % nonce)
                return self._send(200, app.page(nonce), "text/html; charset=utf-8", csp=csp)
            if path == "/api/status":
                snap = app.prog.snapshot()
                snap["oui"] = app.oui_info()
                return self._send(200, snap)
            if path == "/api/monitor":
                try:
                    since = int((q.get("since") or ["0"])[0])
                except ValueError:
                    since = 0
                return self._send(200, app.monitor.snapshot(since))
            if path == "/api/packets":
                key = (q.get("key") or [""])[0][:40] or None
                return self._send(200, {"packets": app.monitor.packets(key)})
            if path == "/api/pcap":
                ip = (q.get("ip") or [""])[0][:15] or None
                try:
                    ip = str(ipaddress.IPv4Address(ip)) if ip else None
                except ValueError:
                    return self._send(400, {"error": "bad ip"})
                mac = norm_mac((q.get("mac") or [""])[0][:17])
                name = "homenet-capture%s-%s.pcap" % (("-" + ip.replace(".", "_")) if ip else "", time.strftime("%Y%m%d_%H%M"))
                return self._send(200, app.monitor.pcap(ip, mac), "application/vnd.tcpdump.pcap",
                                  {"Content-Disposition": 'attachment; filename="%s"' % name})
            if path == "/report.html":
                if not app.result:
                    return self._send(404, {"error": "No scan yet"})
                name = "HomeNet-Report-%s.html" % time.strftime("%Y-%m-%d_%H%M")
                return self._send(200, render_page(app.result), "text/html; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="%s"' % name})
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if not self._host_ok() or not self._origin_ok() or not self._authed():
                return self._send(403, {"ok": False, "error": "forbidden"})
            tok = self.headers.get("X-HNS-Token", "")
            if not tok or not secrets.compare_digest(tok, app.csrf):          # CSRF (CWE-352)
                return self._send(403, {"ok": False, "error": "forbidden"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, {"ok": False, "error": "bad request"})
            limit = IMPORT_LIMIT if path == "/api/oui/import" else POST_LIMIT
            if n < 0 or n > limit:
                return self._send(413, {"ok": False, "error": "request too large"})
            raw = self.rfile.read(n) if n else b""
            if path == "/api/oui/import":
                ok, err = app.oui.import_text(raw.decode("utf-8", "replace"))
                return self._send(200, {"ok": ok, "error": err, "oui": app.oui_info()})
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if raw and ctype != "application/json":
                return self._send(415, {"ok": False, "error": "unsupported content type"})
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, {"ok": False, "error": "bad json"})
            b = body if isinstance(body, dict) else {}
            if path == "/api/scan":
                ok, err = app.start_scan(b)
                return self._send(200 if ok else 409, {"ok": ok, "error": err})
            if path == "/api/cancel":
                app.prog.cancel.set()
                return self._send(200, {"ok": True})
            if path == "/api/monitor/start":
                ok, err = app.monitor.start(b.get("capture", True) is not False)
                return self._send(200, {"ok": ok, "error": err})
            if path == "/api/monitor/stop":
                app.monitor.stop()
                return self._send(200, {"ok": True})
            if path == "/api/analyze":
                return self._send(200, app.monitor.analyze(str(b.get("id", ""))[:32], b.get("ip"), b.get("mac")))
            if path == "/api/nickname":
                return self._send(200, app.set_nickname(b.get("mac"), b.get("name")))
            if path == "/api/elevate":
                if not IS_WIN:
                    return self._send(200, {"ok": False, "error": "Start HomeNet Scout with sudo to enable packet capture."})
                if is_admin():
                    return self._send(200, {"ok": True, "already": True})
                key = secrets.token_urlsafe(24)
                app.handoff = {"key": key, "until": time.time() + 120}
                try:
                    ok = elevate_windows(app.port, key)
                except Exception:
                    ok = False
                if not ok:
                    app.handoff = None
                    return self._send(200, {"ok": False, "error": "Administrator permission was not granted."})
                return self._send(200, {"ok": True})
            if path == "/api/data/delete":
                app.delete_data(b.get("include_oui") is True)
                return self._send(200, {"ok": True})
            if path == "/api/quit":
                print("\nHomeNet Scout was closed from the app.", flush=True)
                app.shutdown_soon()
                return self._send(200, {"ok": True})
            return self._send(404, {"ok": False, "error": "not found"})
    return Handler


class _Server(ThreadingHTTPServer):
    allow_reuse_address = not IS_WIN    # on Windows SO_REUSEADDR would let two copies share the port
    daemon_threads = True
    request_queue_size = 16


def _set_console_title(title):
    if IS_WIN:
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        except Exception:
            pass


def serve(port, open_browser, log, handoff_key=None, start_monitor=False):
    app = App(log)
    httpd = None
    adopted = False
    if handoff_key and port:
        # restarted as administrator: take over the running copy's session, then its port
        for _ in range(60):
            try:
                with _LAN_OPENER.open("http://127.0.0.1:%d/api/handoff?key=%s" % (port, urllib.parse.quote(handoff_key)),
                                      timeout=3) as r:  # nosec B310 - loopback only
                    j = json.loads(r.read(4096))
                app.session, app.csrf = str(j["session"]), str(j["csrf"])
                adopted = True
                break
            except Exception:
                time.sleep(0.5)
        for _ in range(60 if adopted else 1):
            try:
                httpd = _Server(("127.0.0.1", port), make_handler(app))
                break
            except OSError:
                time.sleep(0.5)
    for p in ([] if httpd else ([port] if port else []) + [8765, 8766, 8767, 0]):
        try:
            httpd = _Server(("127.0.0.1", p), make_handler(app))
            break
        except OSError:
            continue
    if not httpd:
        raise SystemExit("Couldn't start the local web server.")
    app.httpd, app.port = httpd, httpd.server_address[1]
    admin = is_admin()
    _set_console_title("HomeNet Scout%s - keep this window open (close it to quit)" % (" (administrator)" if admin else ""))
    if start_monitor:
        app.monitor.start(True)
    print("%s %s is running%s." % (APP, VERSION, " as administrator" if admin else ""))
    print("Keep this window open while you use it. Close it, press Ctrl+C, or use Quit in the app to stop.")
    print("Press Enter here at any time to open HomeNet Scout in your browser.\n")
    if open_browser or (handoff_key and not adopted):
        url = app.new_login_url()
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    elif not adopted:
        print("Open this private link within 2 minutes: %s\n" % app.new_login_url())

    def stdin_loop():
        try:
            while True:
                line = sys.stdin.readline()
                if line == "":
                    return
                url = app.new_login_url()
                print("Opening %s" % url, flush=True)
                webbrowser.open(url)
        except Exception:
            return
    if sys.stdin and sys.stdin.isatty():
        threading.Thread(target=stdin_loop, daemon=True).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        app.prog.cancel.set()
        app.monitor.stop()
        httpd.server_close()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        prog="homenet_scout",
        description="%s %s - scan your home network and connected devices. Run with no options to open the app "
                    "in your browser, then click Scan network." % (APP, VERSION))
    ap.add_argument("--port", type=int, help="port for the local web app (default 8765)")
    ap.add_argument("--no-open", action="store_true", help="don't open the browser automatically")
    ap.add_argument("--scan", action="store_true", help="no app: scan right away and save a report file")
    ap.add_argument("--watch", type=float, metavar="MINUTES", help="no app: rescan every N minutes, alert on new devices")
    ap.add_argument("--subnet", help="(with --scan/--watch) network to scan, e.g. 192.168.1.0/24")
    ap.add_argument("--out", help="(with --scan/--watch) report file name")
    ap.add_argument("--json", help="(with --scan/--watch) also save the raw results as JSON")
    ap.add_argument("--no-ports", action="store_true", help="(with --scan/--watch) skip service checks")
    ap.add_argument("--fast", action="store_true", help="(with --scan/--watch) shorter waits")
    ap.add_argument("--demo", action="store_true", help="save a sample report with made-up devices")
    ap.add_argument("--import-oui", metavar="FILE", help="import the IEEE manufacturer list (oui.csv) you downloaded")
    ap.add_argument("--handoff", help=argparse.SUPPRESS)
    ap.add_argument("--start-monitor", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    install_egress_guard()
    if args.import_oui:
        try:
            raw = Path(args.import_oui).read_text("utf-8", errors="replace")[:IMPORT_LIMIT]
        except OSError as e:
            raise SystemExit("Couldn't read %s: %s" % (args.import_oui, e))
        ok, err = OUIDatabase().import_text(raw)
        print("Manufacturer list imported." if ok else err)
        return
    log = lambda m: print(m, flush=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M")

    if args.demo:
        out = Path(args.out or "HomeNet-Demo-Report.html")
        data = build_demo()
        write_report(data, out)
        print_summary(data)
        print("\nDemo report written to %s" % out.resolve())
        if not args.no_open:
            webbrowser.open(out.resolve().as_uri())
        return

    if not (args.scan or args.watch):
        serve(args.port, not args.no_open, log, args.handoff, args.start_monitor)
        return

    # headless mode
    out = Path(args.out or "HomeNet-Report-%s.html" % stamp)
    print("%s %s - home network scanner (command-line mode)" % (APP, VERSION))
    print("Only scan networks you own or have permission to test.\n")
    oui = OUIDatabase()
    if oui.status != "ready":
        log("Tip: import the IEEE manufacturer list once with --import-oui oui.csv to see device makers.")
    opened = False
    while True:
        try:
            ctx = detect_network(args.subnet, log)
        except ValueError as e:
            raise SystemExit(str(e))
        log("This computer: %s (%s) on %s   Router: %s" % (ctx["ip"], safe_text(ctx["iface"], 40), ctx["network"], ctx["gateway"] or "not found"))
        prog = Progress(log=log)
        raw, duration = scan(ctx, {"ports": not args.no_ports, "fast": args.fast, "vendor": oui.lookup}, prog)
        data = build_report(raw, ctx, oui, duration)
        write_report(data, out)
        if args.json:
            Path(args.json).write_text(_json(data), "utf-8")
        print_summary(data)
        print("\nReport: %s   (scan took %ss)" % (out.resolve(), duration))
        if not args.no_open and not opened:
            webbrowser.open(out.resolve().as_uri())
            opened = True
        if not args.watch:
            break
        for d in data["devices"]:
            if d["new"]:
                print("\a*** NEW DEVICE: %s  %s  %s  (%s)" % (d["ip"], d["mac"] or "-", safe_text(d["name"], 40), safe_text(d["label"], 40)))
        print("Next scan in %g minutes (Ctrl+C to stop)..." % args.watch)
        time.sleep(args.watch * 60)


# --------------------------------------------------------------------------
# HTML report / app template (self-contained, works offline)
# --------------------------------------------------------------------------

REPORT_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
__CSP_META__
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HomeNet Scout - Network Report</title>
<style>
:root{
  --bg:#0a0f1c;--bg2:#0e1527;--panel:#121a2f;--panel2:#172140;--line:#223055;--line2:#2c3c69;
  --text:#e7ecf7;--muted:#8d9abb;--dim:#63719a;--accent:#38e0a8;--blue:#5aa8ff;
  --critical:#ff4d6d;--high:#ff8a3d;--medium:#f5c542;--low:#5ab4ff;--info:#9aa6c4;--ok:#38e0a8;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
body{background:radial-gradient(1200px 600px at 80% -10%,#15244a 0%,transparent 60%),var(--bg)}
button{font:inherit;color:inherit;cursor:pointer}
.mono{font-family:var(--mono);font-size:12.5px}
.muted{color:var(--muted)}
a{color:var(--blue)}
.wrap{max-width:1500px;margin:0 auto;padding:0 22px}

/* header */
header.top{display:flex;align-items:center;gap:20px;padding:18px 0 14px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px}
.brand h1{margin:0;font-size:19px;letter-spacing:.2px}
.brand .sub{color:var(--muted);font-size:12.5px}
.logo{width:40px;height:40px;border-radius:11px;background:linear-gradient(135deg,#1fd19a,#2c7cff);display:grid;place-items:center;box-shadow:0 6px 22px #1fd19a33}
.meta{display:flex;gap:18px;flex-wrap:wrap;margin-left:auto;color:var(--muted);font-size:12.5px}
.meta b{color:var(--text);font-weight:600}
.actions{display:flex;gap:8px}
.btn{background:var(--panel2);border:1px solid var(--line2);border-radius:9px;padding:7px 12px;font-size:12.5px}
.btn:hover{border-color:var(--accent)}
.demo{background:#3a2a07;border:1px solid #6b4f10;color:#ffd77a;border-radius:10px;padding:8px 14px;margin-bottom:12px;font-size:13px}

/* KPIs */
.kpis{display:grid;grid-template-columns:minmax(260px,1.3fr) repeat(4,minmax(150px,1fr));gap:12px}
.card{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.score{display:flex;gap:16px;align-items:center}
.score svg{flex:none}
.score .g{font-size:30px;font-weight:700;line-height:1}
.score .v{font-size:15px;font-weight:600;margin-top:4px}
.score .s{color:var(--muted);font-size:12.5px;margin-top:2px}
.kpi .n{font-size:28px;font-weight:700;line-height:1.1}
.kpi .l{color:var(--muted);font-size:12.5px;margin-top:2px}
.kpi .sub{font-size:12px;color:var(--dim);margin-top:6px}
.sevbar{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}
.sevpill{font-size:11.5px;border-radius:999px;padding:2px 8px;border:1px solid currentColor;white-space:nowrap}
.c-critical{color:var(--critical)}.c-high{color:var(--high)}.c-medium{color:var(--medium)}.c-low{color:var(--low)}.c-info{color:var(--info)}.c-ok{color:var(--ok)}

/* tabs */
nav.tabs{display:flex;gap:4px;margin:18px 0 0;border-bottom:1px solid var(--line)}
nav.tabs button{background:none;border:none;padding:10px 16px;color:var(--muted);border-bottom:2px solid transparent;margin-bottom:-1px;font-weight:600}
nav.tabs button.active{color:var(--text);border-bottom-color:var(--accent)}
nav.tabs .cnt{display:inline-block;margin-left:6px;background:var(--panel2);border-radius:999px;padding:0 7px;font-size:11.5px;color:var(--muted)}
.tab{display:none;padding:14px 0 30px}
.tab.active{display:block}

/* map */
.mapgrid{display:grid;grid-template-columns:1fr 370px;gap:12px;height:calc(100vh - 330px);min-height:600px}
.mapbox{position:relative;display:flex;flex-direction:column;background:radial-gradient(circle at 50% 45%,#13204000 0,#0b1224 70%),repeating-radial-gradient(circle at 50% 50%,#ffffff05 0 1px,transparent 1px 60px),var(--bg2);border:1px solid var(--line);border-radius:14px;overflow:hidden}
#map{width:100%;flex:1;min-height:0;display:block;touch-action:none;cursor:grab}
#map.panning{cursor:grabbing}
.chips{display:flex;flex-wrap:wrap;gap:6px;padding:10px 56px 8px 10px;border-bottom:1px solid var(--line);background:#0c142acc}
.chip{background:#0e1730d9;border:1px solid var(--line2);border-radius:999px;padding:3px 10px 3px 8px;font-size:12px;color:var(--muted);display:flex;gap:6px;align-items:center;backdrop-filter:blur(4px)}
.chip.on{color:var(--text);border-color:var(--accent)}
.chip .dot{width:8px;height:8px;border-radius:50%}
.zoom{position:absolute;right:10px;top:10px;display:flex;flex-direction:column;gap:6px}
.zoom button{width:34px;height:34px;border-radius:9px;background:#0e1730e6;border:1px solid var(--line2);font-size:16px}
.legend{position:absolute;left:12px;bottom:10px;font-size:11.5px;color:var(--muted);display:flex;gap:12px;flex-wrap:wrap;background:#0e1730cc;padding:6px 10px;border-radius:9px;border:1px solid var(--line)}
.legend i{display:inline-block;width:10px;height:10px;border-radius:50%;border:2px solid;margin-right:5px;vertical-align:-1px}
.node{cursor:pointer}
.node .lbl{font-size:12px;fill:var(--text);font-weight:600;paint-order:stroke;stroke:#0a0f1c;stroke-width:4px;stroke-linejoin:round}
.node .ip{font-size:10.5px;fill:var(--muted);font-family:var(--mono);paint-order:stroke;stroke:#0a0f1c;stroke-width:4px}
.node:hover .body{stroke-width:3}
.node.sel .body{stroke:#fff;stroke-width:3}
.node.dim,.edge.dim{opacity:.13}
.edge{stroke-width:1.4}
.edge.sel{stroke-width:3;opacity:1}
@keyframes pulse{0%{r:42;opacity:.6}100%{r:62;opacity:0}}
.pulse{animation:pulse 2.2s ease-out infinite}

/* side panel */
.panel{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:14px;overflow:auto;padding:16px}
.ph{display:flex;gap:12px;align-items:center}
.ph .ic{width:48px;height:48px;border-radius:14px;display:grid;place-items:center;font-size:26px;flex:none}
.ph h2{margin:0;font-size:17px;line-height:1.2;word-break:break-word}
.ph .t{color:var(--muted);font-size:12.5px}
.kv{display:grid;grid-template-columns:118px 1fr;gap:6px 10px;margin:14px 0;font-size:13px}
.kv dt{color:var(--muted)}
.kv dd{margin:0;word-break:break-word}
.sec{margin-top:16px}
.sec h3{font-size:11.5px;text-transform:uppercase;letter-spacing:.8px;color:var(--dim);margin:0 0 8px}
.ports{display:flex;flex-wrap:wrap;gap:6px}
.port{background:var(--panel2);border:1px solid var(--line2);border-radius:8px;padding:3px 8px;font-size:12px}
.port b{font-family:var(--mono)}
.port.bad{border-color:var(--high);color:#ffc29e}
.tag{display:inline-block;font-size:11px;border-radius:6px;padding:1px 6px;background:var(--panel2);border:1px solid var(--line2);color:var(--muted);margin-left:6px;vertical-align:1px}
.tag.new{background:#0f3d2e;border-color:#1f7a59;color:#6ff0c0}
.find{border:1px solid var(--line);border-left:3px solid;border-radius:10px;padding:10px 12px;margin-bottom:8px;background:#0d1530}
.find .ft{font-weight:600;font-size:13.5px}
.find p{margin:6px 0 0;color:#c1cbe3;font-size:13px}
.find .fix{color:#bfeedd}
.find .fix b{color:var(--accent)}
.nick{display:flex;gap:6px;margin-top:12px}
.nick input{flex:1;background:var(--bg2);border:1px solid var(--line2);border-radius:8px;padding:6px 10px;color:var(--text);font:inherit;font-size:13px}
.catlist{display:grid;grid-template-columns:1fr auto;gap:6px 10px;font-size:13px}
.catlist span:nth-child(even){color:var(--muted);text-align:right}
.miss{font-size:12.5px;padding:6px 0;border-bottom:1px dashed var(--line)}

/* table */
.toolbar{display:flex;gap:10px;margin-bottom:12px;flex-wrap:wrap;align-items:center}
.toolbar input,.toolbar select{background:var(--panel);border:1px solid var(--line2);border-radius:9px;padding:8px 12px;color:var(--text);font:inherit;font-size:13px}
.toolbar input{min-width:280px}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:middle}
th{background:var(--panel2);color:var(--muted);font-weight:600;font-size:12px;cursor:pointer;user-select:none;white-space:nowrap;position:sticky;top:0}
th .ar{opacity:.6}
tbody tr{cursor:pointer}
tbody tr:hover td{background:#18224199}
tbody tr:last-child td{border-bottom:none}
.dev{display:flex;align-items:center;gap:10px}
.dev .ic{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;font-size:16px;flex:none}
.dev .nm{font-weight:600}
.dev .lb{font-size:12px;color:var(--muted)}
.riskdot{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;white-space:nowrap}
.riskdot i{width:9px;height:9px;border-radius:50%;background:currentColor}
.plist{max-width:230px;color:var(--muted);font-family:var(--mono);font-size:12px}

/* findings */
.sevfilter{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.sevfilter button{background:var(--panel);border:1px solid var(--line2);border-radius:999px;padding:5px 12px;font-size:12.5px}
.sevfilter button.on{border-color:currentColor}
.fcard{display:grid;grid-template-columns:110px 1fr;gap:14px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:10px}
.fcard .sv{font-weight:700;font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.fcard h4{margin:0 0 4px;font-size:15px}
.fcard .dv{display:inline-flex;gap:6px;align-items:center;background:var(--panel2);border:1px solid var(--line2);border-radius:8px;padding:2px 8px;font-size:12px;margin:2px 0 6px}
.fcard p{margin:4px 0;color:#c1cbe3}
.fcard .fix{color:#bfeedd}.fcard .fix b{color:var(--accent)}
.empty{padding:40px;text-align:center;color:var(--muted);background:var(--panel);border:1px dashed var(--line2);border-radius:14px}
/* app mode: welcome, scan dialog, progress */
.btn.primary{background:linear-gradient(135deg,#1fd19a,#1f9bd1);border-color:transparent;color:#04131c;font-weight:700}
.btn.primary:hover{filter:brightness(1.08)}
.btn.primary:disabled{opacity:.5;cursor:default}
.btn.big{font-size:15px;padding:12px 22px;border-radius:12px;width:100%;margin-top:6px}
a.btn{text-decoration:none;display:inline-block}
[hidden]{display:none!important}
.welcome{max-width:620px;margin:30px auto 60px}
.hero{text-align:center;margin-bottom:22px}
.hero h2{font-size:26px;margin:16px 0 6px}
.hero p{color:var(--muted);margin:0 auto;max-width:520px}
.radar{width:92px;height:92px;border-radius:50%;margin:0 auto;position:relative;background:radial-gradient(circle,#38e0a822 0 30%,transparent 31%),repeating-radial-gradient(circle,#38e0a833 0 1px,transparent 2px 15px),#0e1a33;border:1px solid #2a4a6a;overflow:hidden}
.radar::after{content:"";position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,#38e0a8aa,transparent 25%);animation:spin 2.4s linear infinite}
.radar.sm{width:56px;height:56px;flex:none;margin:0}
@keyframes spin{to{transform:rotate(360deg)}}
.scancard{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:16px;padding:18px}
.netgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:14px}
.netgrid div{background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:8px 12px}
.netgrid span{display:block;color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}
.netgrid b{font-size:14px}
.netgrid input{width:100%;background:transparent;border:none;border-bottom:1px dashed var(--line2);color:var(--text);font-size:14px;padding:2px 0;outline:none}
.netgrid input:focus{border-bottom-color:var(--accent)}
.opt{display:flex;gap:10px;align-items:flex-start;padding:10px 4px;cursor:pointer}
.opt input{margin-top:3px;accent-color:#38e0a8;width:16px;height:16px}
.opt small{color:var(--muted)}
.err{background:#3a0f1a;border:1px solid #7a2236;color:#ffb3c1;border-radius:10px;padding:9px 12px;margin:10px 0;font-size:13px}
.ouist{margin-top:12px;font-size:12.5px;color:var(--muted);text-align:center}
.ouist button{background:none;border:none;color:var(--blue);text-decoration:underline;padding:0;font-size:12.5px}
.modal{position:fixed;inset:0;background:#030712cc;backdrop-filter:blur(3px);display:grid;place-items:center;z-index:50;padding:20px}
.mbox{width:min(620px,100%);max-height:92vh;overflow:auto}
.mh{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.mh h3{margin:0;font-size:18px}
.mh .x{background:none;border:none;font-size:24px;color:var(--muted);line-height:1}
.obox{width:min(620px,100%);background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line2);border-radius:18px;padding:22px;box-shadow:0 30px 80px #000a}
.ohead{display:flex;gap:16px;align-items:center}
.ohead h3{margin:0;font-size:19px}
.pbar{height:10px;background:var(--bg2);border:1px solid var(--line);border-radius:999px;margin:18px 0 10px;overflow:hidden}
.pbar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#1fd19a,#2c9cff);border-radius:999px;transition:width .5s}
.ostats{display:flex;gap:22px;color:var(--muted);font-size:13px;flex-wrap:wrap}
.ostats b{color:var(--text);font-size:15px}
.stages{list-style:none;padding:0;margin:16px 0;display:grid;gap:7px}
.stages li{display:flex;gap:10px;align-items:center;font-size:13.5px;color:var(--dim)}
.stages li .s{width:20px;height:20px;border-radius:50%;border:2px solid var(--line2);display:grid;place-items:center;font-size:11px;flex:none}
.stages li.done{color:var(--muted)}
.stages li.done .s{background:#38e0a8;border-color:#38e0a8;color:#04131c;font-weight:800}
.stages li.cur{color:var(--text);font-weight:600}
.stages li.cur .s{border-color:#38e0a8;border-top-color:transparent;animation:spin 1s linear infinite}
.stages li .c{margin-left:auto;font-family:var(--mono);font-size:12px;color:var(--dim)}
.olog{background:#070c18;border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-family:var(--mono);font-size:11.5px;color:#9fb0d6;max-height:120px;overflow:auto;white-space:pre-wrap;margin:0}
.oact{display:flex;justify-content:flex-end;gap:8px;margin-top:14px}
.chip.addsw{color:#bcd0ff;border-style:dashed;border-color:#6f8bff;cursor:pointer;margin-left:auto}
.chip.addsw:hover{background:#18244a}
.node.manual .body{stroke-width:2}
.form2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.form2 label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)}
.form2 input,.form2 select,select.sel{background:var(--bg2);border:1px solid var(--line2);border-radius:8px;padding:7px 10px;color:var(--text);font:inherit;font-size:13px;width:100%}
.checks{max-height:230px;overflow:auto;display:grid;gap:2px;border:1px solid var(--line);border-radius:10px;padding:6px;background:var(--bg2)}
.checks label{display:flex;gap:8px;align-items:center;font-size:13px;padding:4px 6px;border-radius:6px;cursor:pointer}
.checks label:hover{background:#18224199}
.checks label.dis{opacity:.4;cursor:default}
.checks input{accent-color:#38e0a8}
.btn.danger{border-color:#7a2236;color:#ffb3c1}
.kid{padding:6px 8px;border-radius:8px;cursor:pointer;font-size:13px}
.kid:hover{background:#18224199}
.ptabs{display:flex;gap:4px;margin:14px 0 4px;border-bottom:1px solid var(--line)}
.ptabs button{background:none;border:none;color:var(--muted);padding:7px 12px;font-weight:600;font-size:13px;border-bottom:2px solid transparent;margin-bottom:-1px}
.ptabs button.on{color:var(--text);border-bottom-color:var(--accent)}
.pb{background:var(--critical);color:#fff;border-radius:999px;padding:0 6px;font-size:11px;margin-left:3px}
.note{background:#0d1733;border:1px solid var(--line2);border-radius:10px;padding:10px 12px;font-size:13px;color:#c1cbe3;margin-top:12px}
.vis{font-size:12px;color:var(--muted);background:#0b1328;border:1px dashed var(--line2);border-radius:10px;padding:9px 11px;margin-top:14px}
.btn.sm{padding:3px 9px;font-size:12px;border-radius:7px}
.statgrid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.statgrid div{background:var(--bg2);border:1px solid var(--line);border-radius:9px;padding:7px 10px}
.statgrid span{display:block;font-size:11px;color:var(--muted)}
.statgrid b{font-size:14px}
.tsub{font-size:11.5px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px;margin:12px 0 6px}
.prow{display:grid;grid-template-columns:1fr auto auto;gap:10px;align-items:center;font-size:12.5px;padding:4px 0;border-bottom:1px dashed var(--line)}
.prow:last-child{border-bottom:none}
.dnsl{font-size:11.5px;color:#9fb0d6;max-height:150px;overflow:auto;background:#070c18;border:1px solid var(--line);border-radius:8px;padding:8px}
.fitem{border:1px solid var(--line);border-radius:10px;padding:9px 11px;margin-bottom:8px;background:#0d1530}
.fitem .fh{display:flex;gap:6px;align-items:center;font-size:13px}
.fitem .fw{font-size:12px;color:var(--muted);margin:3px 0 6px}
.frow{display:flex;gap:6px;align-items:flex-start}
code.flt{flex:1;font-family:var(--mono);font-size:11.5px;background:#070c18;border:1px solid var(--line);border-radius:7px;padding:5px 8px;color:#9fe8c9;word-break:break-all;white-space:pre-wrap}
.monhead{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:12px}
.monhead .ml{display:flex;gap:14px;align-items:center}
.monhead h3{margin:0;font-size:17px}
.mctl{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.opt.sm{padding:0;font-size:13px;align-items:center}
.opt.sm input{margin:0}
.mongrid{display:grid;grid-template-columns:1fr 400px;gap:12px;align-items:start}
.mside{display:grid;gap:12px}
.cardh{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.cardh h3,.ch{margin:0;font-size:14px}
.ch{margin-bottom:10px}
.cardh .sevfilter{margin:0;flex:1}
.aitem{border:1px solid var(--line);border-left:3px solid;border-radius:10px;padding:10px 12px;margin-bottom:8px;background:#0d1530}
.aitem .ah{display:flex;gap:8px;align-items:center;font-size:13.5px}
.aitem .sv{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.5px}
.aitem .at{margin-left:auto;font-family:var(--mono);font-size:11.5px;color:var(--dim)}
.aitem p{margin:6px 0 0;font-size:13px;color:#c1cbe3}
.aitem .fix{color:#bfeedd}.aitem .fix b{color:var(--accent)}
.adev{margin-top:4px}
.dv{display:inline-flex;gap:6px;align-items:center;background:var(--panel2);border:1px solid var(--line2);border-radius:8px;padding:2px 8px;font-size:12px}
.cnt.hot{background:var(--critical);color:#fff}
.livepill{align-self:center;font-size:11px;font-weight:800;letter-spacing:1px;color:#04131c;background:#38e0a8;border-radius:999px;padding:3px 10px;animation:livep 1.6s ease-in-out infinite}
@keyframes livep{50%{opacity:.55}}
.node.active .body{filter:drop-shadow(0 0 7px #38e0a8)}
.node.alerting .body{stroke:#ff4d6d;stroke-width:3.5;animation:blink 1.1s ease-in-out infinite}
@keyframes blink{50%{stroke-opacity:.25}}
.toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%) translateY(20px);background:#16264d;border:1px solid var(--line2);color:var(--text);padding:8px 16px;border-radius:10px;opacity:0;transition:.25s;z-index:99;pointer-events:none}
.toast.on{opacity:1;transform:translateX(-50%)}
@media (max-width:1100px){.mongrid{grid-template-columns:1fr}}
.pkttools{display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap}
.pkttools input,.pkttools select{background:var(--bg2);border:1px solid var(--line2);border-radius:8px;padding:5px 9px;color:var(--text);font:inherit;font-size:12.5px}
.pkttools input{flex:1;min-width:140px}
.pktlist{max-height:340px;overflow:auto;border:1px solid var(--line);border-radius:10px;background:#070c18}
.pkt{display:grid;grid-template-columns:78px 58px 110px 62px 1fr;gap:8px;padding:4px 8px;font-size:11.5px;border-bottom:1px solid #121b33;align-items:baseline}
#gpL .pkt{grid-template-columns:84px 120px 120px 70px 1fr}
#dpL .pkt{grid-template-columns:62px 44px 1fr 56px;row-gap:1px}
#dpL .pkt .pi{grid-column:1/-1;color:#9fb0d6;padding-left:2px}
#dpL .pkt.ph2 span:last-child{display:none}
.pkt.ph2{position:sticky;top:0;background:#0f1830;color:var(--dim);font-weight:600;text-transform:uppercase;font-size:10.5px;letter-spacing:.5px}
.pkt .pp{color:#9fe8c9;font-weight:600}
.pkt .pi{color:#c1cbe3;word-break:break-word}
.pkt span{overflow:hidden;text-overflow:ellipsis}
.c-blue{color:var(--blue)}
.mmain{display:grid;gap:12px}
.fres{margin-top:8px;border-top:1px dashed var(--line2);padding-top:8px;font-size:12.5px}
.fsum{font-size:13px}
.pktlist.rl{max-height:260px}
.pktlist.rl .pkt{grid-template-columns:70px 108px 108px 58px 1fr}
.mside .pktlist.rl .pkt,.panel .pktlist.rl .pkt{grid-template-columns:62px 1fr 56px;row-gap:1px}
.mside .pktlist.rl .pkt span:nth-child(3),.panel .pktlist.rl .pkt span:nth-child(3){display:none}
.mside .pktlist.rl .pkt .pi,.panel .pktlist.rl .pkt .pi{grid-column:1/-1;color:#9fb0d6}
.btn.sm.primary{color:#04131c}
.setsec{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:10px;background:#0d1530}
.setsec h4{margin:0 0 6px;font-size:14px}
.setsec p{margin:4px 0;color:#c1cbe3;font-size:13px}
footer{color:var(--dim);font-size:12px;padding:10px 0 30px;border-top:1px solid var(--line)}
@media (max-width:1100px){.kpis{grid-template-columns:1fr 1fr}.score{grid-column:1/-1}.mapgrid{grid-template-columns:1fr;height:auto}.mapbox{height:70vh}}
@media print{body{background:#fff;color:#000}.actions,nav.tabs,.zoom{display:none}.tab{display:block!important}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="2.5"/><circle cx="4.5" cy="5" r="1.8"/><circle cx="19.5" cy="5" r="1.8"/><circle cx="4.5" cy="19" r="1.8"/><circle cx="19.5" cy="19" r="1.8"/><path d="M6 6.3l4.2 4M18 6.3l-4.2 4M6 17.7l4.2-4M18 17.7l-4.2-4"/></svg></div>
      <div><h1>HomeNet Scout</h1><div class="sub">Home network security report</div></div>
    </div>
    <div class="meta" id="meta"></div>
    <div class="actions">
      <span class="livepill" id="livePill" hidden title="Live monitoring is running">LIVE</span>
      <button class="btn primary" id="bScan" hidden>&#x21bb; Scan network</button>
      <button class="btn" id="bSettings" hidden title="Manufacturer list, your data, quit">&#x2699;&#xFE0F; Settings</button>
      <button class="btn" id="bQuit" hidden title="Close HomeNet Scout">Quit</button>
      <a class="btn" id="bSave" href="/report.html" hidden title="Download this report as a standalone HTML file">Save report</a>
      <button class="btn" id="bCsv">Export CSV</button>
      <button class="btn" id="bJson">Export JSON</button>
      <button class="btn" id="bKnown" title="Download your nicknames as known_devices.json so future scans use them">Save nicknames</button>
    </div>
  </header>
  <div id="welcome" class="welcome" hidden></div>
  <div id="dash">
  <div class="demo" id="demo" hidden>Demo report: these devices are made up so you can preview what a real scan looks like.</div>
  <section class="kpis" id="kpis"></section>
  <nav class="tabs">
    <button data-tab="map" class="active">Network map</button>
    <button data-tab="devices">Devices <span class="cnt" id="cDev"></span></button>
    <button data-tab="risks">Security findings <span class="cnt" id="cRisk"></span></button>
    <button data-tab="traffic">Traffic &amp; intrusions <span class="cnt hot" id="cMon" hidden></span></button>
  </nav>
  <section class="tab active" id="tab-map">
    <div class="mapgrid">
      <div class="mapbox">
        <div class="chips" id="chips"></div>
        <svg id="map"></svg>
        <div class="zoom"><button id="zIn" title="Zoom in">+</button><button id="zOut" title="Zoom out">&minus;</button><button id="zFit" title="Reset view">&#x2922;</button></div>
        <div class="legend"><span><i style="border-color:var(--ok)"></i>No issues</span><span><i style="border-color:var(--low)"></i>Low</span><span><i style="border-color:var(--medium)"></i>Medium</span><span><i style="border-color:var(--high)"></i>High</span><span><i style="border-color:var(--critical)"></i>Critical</span><span>Drag to move &middot; scroll to zoom</span></div>
      </div>
      <aside class="panel" id="panel"></aside>
    </div>
  </section>
  <section class="tab" id="tab-devices">
    <div class="toolbar">
      <input id="q" placeholder="Search name, IP, MAC, manufacturer, port...">
      <select id="fCat"><option value="">All device types</option></select>
      <select id="fRisk"><option value="">Any risk</option><option value="issues">With issues</option><option value="new">New devices</option></select>
      <span class="muted" id="tCount"></span>
    </div>
    <table><thead id="thead"></thead><tbody id="tbody"></tbody></table>
  </section>
  <section class="tab" id="tab-traffic"></section>
  <section class="tab" id="tab-risks">
    <div class="sevfilter" id="sevf"></div>
    <div id="flist"></div>
  </section>
  <footer id="foot"></footer>
  </div>
</div>
<div class="modal" id="modal" hidden></div>
<div class="modal" id="overlay" hidden>
  <div class="obox">
    <div class="ohead"><div class="radar sm" id="oRadar"></div><div><h3 id="oTitle">Scanning your network...</h3><div class="muted" id="oSub"></div></div></div>
    <div class="pbar"><i id="oBar"></i></div>
    <div class="ostats"><span><b id="oPct">0%</b> complete</span><span><b id="oFound">0</b> devices found</span><span><b id="oTime">0s</b> elapsed</span></div>
    <ol class="stages" id="oStages"></ol>
    <div class="err" id="oErr" hidden></div>
    <pre class="olog" id="oLog"></pre>
    <div class="oact"><button class="btn" id="oCancel">Cancel scan</button><button class="btn" id="oClose" hidden>Close</button></div>
  </div>
</div>
<script type="application/json" id="scan-data">__SCAN_DATA__</script>
<script type="application/json" id="app-cfg">__APP_CONFIG__</script>
<script nonce="__NONCE__">
(function(){
"use strict";
const D = JSON.parse(document.getElementById('scan-data').textContent);
if (!D) return;
const CATS = D.categories, CORDER = Object.keys(CATS);
const SEVS = ['critical','high','medium','low','info'];
const SEVL = {critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info',ok:'No issues'};
const SEVC = {critical:'var(--critical)',high:'var(--high)',medium:'var(--medium)',low:'var(--low)',info:'var(--ok)',ok:'var(--ok)'};
const $ = (s, el) => (el || document).querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ipNum = ip => ip.split('.').reduce((a, b) => a * 256 + (+b), 0);
const cat = d => CATS[d.category] || CATS.unknown;
const fmtDate = s => { if (!s) return '-'; const d = new Date(s); return isNaN(d) ? esc(s) : d.toLocaleString([], {dateStyle:'medium', timeStyle:'short'}); };
let nick = {};
try { nick = JSON.parse(localStorage.getItem('hns-nick') || '{}'); } catch (e) {}
const saveNick = () => { try { localStorage.setItem('hns-nick', JSON.stringify(nick)); } catch (e) {} };
const nameOf = d => (d.mac && nick[d.mac]) || d.name;
const devs = D.devices;
const byId = new Map(devs.map(d => [d.id, d]));
const issues = d => d.findings.filter(f => f.severity !== 'info');
let selected = null;

/* ---------- header & KPIs ---------- */
if (D.demo) $('#demo').hidden = false;
const N = D.network;
$('#meta').innerHTML = [
  ['Network', N.network], ['Gateway', N.gateway || 'not found'], ['This computer', N.ip],
  ['Scanned', fmtDate(D.generated)]
].map(([k, v]) => `<span>${k} <b class="mono">${esc(v)}</b></span>`).join('');

const S = D.summary, C = S.counts;
const gradeColor = {A:'var(--ok)',B:'#9be15d',C:'var(--medium)',D:'var(--high)',F:'var(--critical)'}[S.grade];
const circ = 2 * Math.PI * 38;
const totalIssues = C.critical + C.high + C.medium + C.low;
const riskyDevs = devs.filter(d => issues(d).length).length;
$('#kpis').innerHTML = `
 <div class="card score">
   <svg width="96" height="96" viewBox="0 0 96 96"><circle cx="48" cy="48" r="38" fill="none" stroke="#223055" stroke-width="9"/>
   <circle cx="48" cy="48" r="38" fill="none" stroke="${gradeColor}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${circ * S.score / 100} ${circ}" transform="rotate(-90 48 48)"/>
   <text x="48" y="54" text-anchor="middle" font-size="22" font-weight="700" fill="#e7ecf7">${S.score}</text></svg>
   <div><div class="g" style="color:${gradeColor}">Grade ${S.grade}</div><div class="v">${esc(S.verdict)}</div>
   <div class="s">Network security score out of 100</div></div>
 </div>
 <div class="card kpi"><div class="n">${devs.length}</div><div class="l">Devices found</div><div class="sub">${Object.keys(S.by_category).length} device types</div></div>
 <div class="card kpi"><div class="n" style="color:${totalIssues ? 'var(--high)' : 'var(--ok)'}">${totalIssues}</div><div class="l">Security issues</div>
   <div class="sevbar">${['critical','high','medium','low'].map(s => C[s] ? `<span class="sevpill c-${s}">${C[s]} ${SEVL[s]}</span>` : '').join('') || '<span class="sevpill c-ok">All clear</span>'}</div></div>
 <div class="card kpi"><div class="n">${riskyDevs}</div><div class="l">Devices at risk</div><div class="sub">${devs.length - riskyDevs} without issues</div></div>
 <div class="card kpi"><div class="n" style="color:${S.new ? 'var(--accent)' : 'inherit'}">${S.first_scan ? '-' : S.new}</div><div class="l">New since last scan</div><div class="sub">${S.first_scan ? 'First scan: baseline saved' : (D.missing.length + ' seen before but offline now')}</div></div>`;
$('#cDev').textContent = devs.length;
$('#cRisk').textContent = totalIssues;
$('#foot').innerHTML = `Generated by HomeNet Scout ${esc(D.version)} on ${esc(N.hostname || '')} &middot; scan took ${esc(D.duration)}s &middot; manufacturer data: ${esc(D.oui_source)}<br>
 HomeNet Scout only performs non-intrusive checks (ping, ARP, mDNS, SSDP/UPnP, NetBIOS and TCP connection tests on common ports). It never tries passwords or exploits. A device can still have problems this scan can't see, so keep firmware up to date.`;

/* ---------- tabs ---------- */
function showTab(t) {
  document.querySelectorAll('nav.tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === t));
  document.querySelectorAll('.tab').forEach(s => s.classList.toggle('active', s.id === 'tab-' + t));
}
document.querySelectorAll('nav.tabs button').forEach(b => b.onclick = () => showTab(b.dataset.tab));

/* ---------- topology map (tree: router -> switches / mesh -> devices) ---------- */
let CFG = {mode: 'static'};
try { CFG = JSON.parse(document.getElementById('app-cfg').textContent) || CFG; } catch (e) {}
const APPMODE = CFG.mode === 'app';
const lost = () => { if (window.hnsLost) window.hnsLost(); };
const chk = r => { if (r.status === 401 || r.status === 403) { lost(); throw new Error('locked'); } return r.json(); };
const api = (path, body) => fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-HNS-Token': CFG.token}, body: JSON.stringify(body)}).then(chk, e => { lost(); throw e; });
const getJ = path => fetch(path).then(chk, e => { lost(); throw e; });
const NS = 'http://www.w3.org/2000/svg';
const svg = $('#map');
function el(tag, attrs, parent) { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
const vp = el('g', {}, svg);
const gEdges = el('g', {}, vp), gNodes = el('g', {}, vp);
const KINDS = {switch: {label: 'Network switch', icon: '🔀'}, ap: {label: 'Wi-Fi access point / mesh', icon: '📶'},
               powerline: {label: 'Powerline adapter', icon: '🔌'}, other: {label: 'Other network box', icon: '🧩'}};
const LAYOUT = (() => { const l = (D.layout && typeof D.layout === 'object') ? D.layout : {};
  return {nodes: Array.isArray(l.nodes) ? l.nodes : [], links: (l.links && typeof l.links === 'object') ? l.links : {}}; })();
const router = devs.find(d => d.is_gateway);
const devKey = d => d.mac || ('ip:' + d.ip);
const keyOf = d => d === router ? 'router' : devKey(d);
const keyOfId = id => { const d = byId.get(id); return d ? keyOf(d) : null; };
let G = null;                       // graph: key -> {key, dev?, man?, parent, kids[]}
let pos = new Map(), nodeEl = new Map(), edgeEl = new Map();
const netEdge = el('line', {class: 'edge', stroke: '#5aa8ff', 'stroke-width': 3, 'stroke-dasharray': '6 6'}, gEdges);

function buildGraph() {
  G = new Map();
  G.set('router', {key: 'router', dev: router || null, parent: null, kids: []});
  LAYOUT.nodes.forEach(m => G.set('m:' + m.id, {key: 'm:' + m.id, man: m, kids: []}));
  devs.forEach(d => { if (d !== router) G.set(devKey(d), {key: devKey(d), dev: d, kids: []}); });
  G.forEach(n => {
    if (n.key === 'router') return;
    let p = n.man ? (n.man.parent || 'router') : (LAYOUT.links[n.key] || 'router');
    if (!G.has(p) || p === n.key) p = 'router';
    n.parent = p;
  });
  // break any loops
  G.forEach(n => { let k = n.parent, steps = 0; while (k && k !== 'router' && steps < 40) { if (k === n.key) { n.parent = 'router'; break; } k = G.get(k).parent; steps++; } });
  const rank = n => n.man ? CORDER.indexOf('network') - 0.5 : CORDER.indexOf(n.dev.category);
  G.forEach(n => { if (n.parent) G.get(n.parent).kids.push(n); });
  G.forEach(n => n.kids.sort((a, b) => rank(a) - rank(b) || (a.dev && b.dev ? ipNum(a.dev.ip) - ipNum(b.dev.ip) : 0)));
}
function descendants(key) { const out = new Set(), st = [key]; while (st.length) { const k = st.pop(); (G.get(k) || {kids: []}).kids.forEach(c => { out.add(c.key); st.push(c.key); }); } return out; }

const EX = 1.55;
const perim = b => 2 * Math.PI * b * Math.sqrt((EX * EX + 1) / 2);
const GAP = 0.6, arcCache = new Map();
function ellPoint(b, frac) {
  let t = arcCache.get(b);
  if (!t) {
    const M = 720, pts = [], cum = [0], span = 2 * Math.PI - GAP;
    for (let k = 0; k <= M; k++) { const a = -Math.PI / 2 + GAP / 2 + span * k / M; pts.push([Math.cos(a) * b * EX, Math.sin(a) * b]); if (k) cum.push(cum[k - 1] + Math.hypot(pts[k][0] - pts[k - 1][0], pts[k][1] - pts[k - 1][1])); }
    t = {pts, cum, M}; arcCache.set(b, t);
  }
  const target = t.cum[t.M] * frac; let k = 1;
  while (k < t.M && t.cum[k] < target) k++;
  return {x: t.pts[k][0], y: t.pts[k][1]};
}
function layoutTree() {
  pos = new Map();
  const leaves = k => { const n = G.get(k); return n.kids.length ? n.kids.reduce((s, c) => s + leaves(c.key), 0) : 1; };
  let maxDepth = 0;
  const depthOf = new Map();
  (function walk(k, d) { depthOf.set(k, d); maxDepth = Math.max(maxDepth, d); G.get(k).kids.forEach(c => walk(c.key, d + 1)); })('router', 0);
  const total = Math.max(1, leaves('router') - (G.get('router').kids.length ? 0 : 1));
  const STEP = 165;
  const b1 = Math.max(240, total * 118 / perim(1) - (maxDepth - 1) * STEP);
  const radius = d => b1 + (d - 1) * STEP;
  pos.set('router', {x: 0, y: 0});
  pos.set('net', {x: 0, y: -150});
  (function assign(k, start, end) {
    const n = G.get(k);
    if (k !== 'router') pos.set(k, ellPoint(radius(depthOf.get(k)), (start + end) / 2));
    let s = start; const tot = n.kids.reduce((a, c) => a + leaves(c.key), 0) || 1;
    n.kids.forEach(c => { const w = (end - start) * leaves(c.key) / tot; assign(c.key, s, s + w); s += w; });
  })('router', 0, 1);
  let x0 = -200, x1 = 200, y0 = -220, y1 = 200;
  pos.forEach(p => { x0 = Math.min(x0, p.x); x1 = Math.max(x1, p.x); y0 = Math.min(y0, p.y); y1 = Math.max(y1, p.y); });
  svg.setAttribute('viewBox', `${x0 - 120} ${y0 - 60} ${x1 - x0 + 240} ${y1 - y0 + 215}`);
  svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
}
function riskColor(d) { return SEVC[d.risk] || SEVC.ok; }
function wrap2(s, n) {
  n = n || 24; s = String(s || '');
  if (s.length <= n) return [s, ''];
  let cut = s.lastIndexOf(' ', n);
  if (cut < n * 0.45) cut = n;
  return [s.slice(0, cut).trim(), trunc(s.slice(cut).trim(), n + 2)];
}
function trunc(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
function txt(parent, attrs, text) { const t = el('text', attrs, parent); t.textContent = text; return t; }

function drawEdge(n) {
  if (!n.parent) return;
  const isMan = !!n.man, d = n.dev;
  const color = isMan ? '#6f8bff' : riskColor(d);
  const wired = isMan || (G.get(n.parent) && G.get(n.parent).man && G.get(n.parent).man.kind !== 'ap');
  const ln = el('line', {class: 'edge', stroke: color, 'stroke-width': isMan ? 2.4 : 1.4,
    'stroke-opacity': isMan ? .8 : (d.risk === 'ok' || d.risk === 'info' ? .35 : .85), 'stroke-dasharray': wired ? '' : ''}, gEdges);
  edgeEl.set(n.key, ln);
}
function drawDevice(n) {
  const d = n.dev, c = cat(d), big = n.key === 'router', R = big ? 38 : 27;
  const g = el('g', {class: 'node', 'data-key': n.key}, gNodes);
  if (d.risk === 'critical' || d.risk === 'high') el('circle', {r: 42, fill: 'none', stroke: riskColor(d), 'stroke-width': 2, class: 'pulse'}, g);
  el('circle', {r: R + 6, fill: 'none', stroke: riskColor(d), 'stroke-width': 3, opacity: d.risk === 'ok' || d.risk === 'info' ? .45 : 1}, g);
  el('circle', {r: R, fill: c.color, 'fill-opacity': .16, stroke: c.color, 'stroke-width': 2, class: 'body'}, g);
  el('circle', {r: R - 1, fill: '#0b1226', 'fill-opacity': .55}, g);
  txt(g, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': big ? 30 : 22}, c.icon);
  const ln = wrap2(nameOf(d));
  txt(g, {y: R + 20, 'text-anchor': 'middle', class: 'lbl'}, ln[0]);
  txt(g, {y: R + 34, 'text-anchor': 'middle', class: 'lbl lbl2'}, ln[1]);
  txt(g, {y: R + (ln[1] ? 48 : 34), 'text-anchor': 'middle', class: 'ip'}, d.ip);
  const ni = issues(d).length;
  if (ni) { const b = el('g', {transform: `translate(${R * .72},${-R * .72})`}, g); el('circle', {r: 10, fill: riskColor(d), stroke: '#0a0f1c', 'stroke-width': 2}, b); txt(b, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': 11, 'font-weight': 700, fill: '#0a0f1c'}, ni); }
  if (d.new) { const b = el('g', {transform: `translate(${-R * .9},${-R * .8})`}, g); el('rect', {x: -18, y: -9, width: 36, height: 18, rx: 9, fill: '#38e0a8', stroke: '#0a0f1c', 'stroke-width': 2}, b); txt(b, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': 10, 'font-weight': 800, fill: '#06281c'}, 'NEW'); }
  if (d.is_self) txt(g, {y: -R - 12, 'text-anchor': 'middle', style: 'font-size:10.5px;fill:#38e0a8;font-weight:700;paint-order:stroke;stroke:#0a0f1c;stroke-width:4px'}, 'YOU');
  el('title', {}, g).textContent = `${nameOf(d)}\n${d.label}${d.model ? ' · ' + d.model : ''}\n${d.ip}  ${d.mac || ''}\n${d.vendor || ''}`;
  nodeEl.set(n.key, g);
}
function drawManual(n) {
  const m = n.man, k = KINDS[m.kind] || KINDS.other;
  const g = el('g', {class: 'node manual', 'data-key': n.key}, gNodes);
  el('rect', {x: -36, y: -22, width: 72, height: 44, rx: 10, fill: '#6f8bff', 'fill-opacity': .14, stroke: '#6f8bff', 'stroke-width': 2, 'stroke-dasharray': '5 4', class: 'body'}, g);
  txt(g, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': 20}, k.icon);
  txt(g, {y: 40, 'text-anchor': 'middle', class: 'lbl'}, trunc(m.name, 26));
  txt(g, {y: 54, 'text-anchor': 'middle', class: 'ip'}, (m.ports ? m.ports + '-port ' : '') + k.label.split(' /')[0].toLowerCase() + ' · added by you');
  el('title', {}, g).textContent = `${m.name}\n${k.label}${m.ports ? ', ' + m.ports + ' ports' : ''}\nAdded by you (no IP address, so it can't be scanned)`;
  nodeEl.set(n.key, g);
}
function drawHubPlaceholder() {
  const g = el('g', {class: 'fixed'}, gNodes);
  el('circle', {r: 34, fill: '#13234a', stroke: '#5aa8ff', 'stroke-width': 2, 'stroke-dasharray': '4 4'}, g);
  txt(g, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': 26}, CATS.router.icon);
  txt(g, {y: 52, 'text-anchor': 'middle', style: 'font-size:12px;fill:#8d9abb'}, 'Gateway not detected');
  nodeEl.set('router', g);
}
function drawInternet() {
  const g = el('g', {class: 'fixed', transform: 'translate(0,-150)'}, gNodes);
  el('circle', {r: 30, fill: '#11204a', stroke: '#5aa8ff', 'stroke-width': 2}, g);
  txt(g, {'text-anchor': 'middle', 'dominant-baseline': 'central', 'font-size': 26}, '☁️');
  txt(g, {y: -42, 'text-anchor': 'middle', style: 'font-size:12px;fill:#e7ecf7;font-weight:600;paint-order:stroke;stroke:#0a0f1c;stroke-width:4px'}, 'Internet');
}
function placeNode(key) {
  const p = pos.get(key), g = nodeEl.get(key);
  if (g && p) g.setAttribute('transform', `translate(${p.x},${p.y})`);
  const n = G.get(key);
  if (!n) return;
  placeEdge(key);
  n.kids.forEach(c => placeEdge(c.key));
  if (key === 'router') { const a = pos.get('net'), b = pos.get('router'); netEdge.setAttribute('x1', a.x); netEdge.setAttribute('y1', a.y); netEdge.setAttribute('x2', b.x); netEdge.setAttribute('y2', b.y); }
}
function placeEdge(key) {
  const ln = edgeEl.get(key), n = G.get(key); if (!ln || !n || !n.parent) return;
  const a = pos.get(n.parent), b = pos.get(key); if (!a || !b) return;
  ln.setAttribute('x1', a.x); ln.setAttribute('y1', a.y); ln.setAttribute('x2', b.x); ln.setAttribute('y2', b.y);
}
function buildMap() {
  gEdges.querySelectorAll('.edge:not(:first-child)').forEach(e => e.remove());
  gNodes.innerHTML = ''; nodeEl = new Map(); edgeEl = new Map();
  buildGraph(); layoutTree();
  G.forEach(n => drawEdge(n));
  drawInternet();
  if (router) drawDevice(G.get('router')); else drawHubPlaceholder();
  G.forEach(n => { if (n.key === 'router') return; n.man ? drawManual(n) : drawDevice(n); });
  G.forEach((n, k) => placeNode(k));
  applyFilter();
  if (selected && !G.has(selected)) selected = null;
  markSelected();
}

// pan / zoom / drag
let view = {x: 0, y: 0, k: 1}, drag = null;
function applyView() { vp.setAttribute('transform', `translate(${view.x},${view.y}) scale(${view.k})`); }
function svgPt(e) { const p = svg.createSVGPoint(); p.x = e.clientX; p.y = e.clientY; return p.matrixTransform(svg.getScreenCTM().inverse()); }
function zoomAt(p, f) { const k2 = Math.min(4, Math.max(.25, view.k * f)); view.x = p.x - (p.x - view.x) * (k2 / view.k); view.y = p.y - (p.y - view.y) * (k2 / view.k); view.k = k2; applyView(); }
function fit() { view = {x: 0, y: 0, k: 1}; applyView(); }
function vbCenter() { const vb = svg.viewBox.baseVal; return {x: vb.x + vb.width / 2, y: vb.y + vb.height / 2}; }
svg.addEventListener('wheel', e => { e.preventDefault(); zoomAt(svgPt(e), Math.exp(-e.deltaY * .0015)); }, {passive: false});
svg.addEventListener('pointerdown', e => {
  const n = e.target.closest('.node'), p = svgPt(e);
  if (n) { const key = n.dataset.key; drag = {type: 'node', key, s: p, o: Object.assign({}, pos.get(key)), moved: false}; }
  else { drag = {type: 'pan', s: p, o: Object.assign({}, view), moved: false}; svg.classList.add('panning'); }
  svg.setPointerCapture(e.pointerId);
});
svg.addEventListener('pointermove', e => {
  if (!drag) return;
  const p = svgPt(e), dx = p.x - drag.s.x, dy = p.y - drag.s.y;
  if (Math.hypot(dx, dy) > 4) drag.moved = true;
  if (!drag.moved) return;
  if (drag.type === 'pan') { view.x = drag.o.x + dx; view.y = drag.o.y + dy; applyView(); }
  else { pos.set(drag.key, {x: drag.o.x + dx / view.k, y: drag.o.y + dy / view.k}); placeNode(drag.key); }
});
svg.addEventListener('pointerup', () => { if (drag && !drag.moved) select(drag.type === 'node' ? drag.key : null); drag = null; svg.classList.remove('panning'); });
$('#zIn').onclick = () => zoomAt(vbCenter(), 1.25);
$('#zOut').onclick = () => zoomAt(vbCenter(), 0.8);
$('#zFit').onclick = fit;
function centerOn(key) {
  const p = pos.get(key); if (!p) return;
  const c = vbCenter(); view.k = Math.max(view.k, 1.4); view.x = c.x - p.x * view.k; view.y = c.y - p.y * view.k; applyView();
}

// category filter chips
const active = new Set();
function renderChips() {
  const present = CORDER.filter(k => S.by_category[k]);
  $('#chips').innerHTML = present.map(k => `<button class="chip ${active.has(k) ? 'on' : ''}" data-k="${k}"><span class="dot" style="background:${CATS[k].color}"></span>${CATS[k].icon} ${esc(CATS[k].label)} <b>${S.by_category[k]}</b></button>`).join('')
    + (riskyDevs ? `<button class="chip ${active.has('_risk') ? 'on' : ''}" data-k="_risk"><span class="dot" style="background:var(--high)"></span>At risk <b>${riskyDevs}</b></button>` : '');
  document.querySelectorAll('#chips .chip[data-k]').forEach(b => b.onclick = () => { const k = b.dataset.k; active.has(k) ? active.delete(k) : active.add(k); renderChips(); applyFilter(); });
}
function visible(d) {
  if (!active.size) return true;
  const cats = [...active].filter(k => k !== '_risk');
  if (active.has('_risk') && !issues(d).length) return false;
  return !cats.length || cats.includes(d.category);
}
function applyFilter() {
  G.forEach((n, k) => {
    const v = k === 'router' || (n.man ? !active.size : visible(n.dev));
    const g = nodeEl.get(k); if (g) g.classList.toggle('dim', !v);
    const ln = edgeEl.get(k); if (ln) ln.classList.toggle('dim', !v);
  });
}

/* ---------- details panel ---------- */
function kv(k, v, mono) { return v ? `<dt>${k}</dt><dd class="${mono ? 'mono' : ''}">${v}</dd>` : ''; }
const BADPORTS = new Set([21, 23, 2323, 5555, 5900, 34567, 37777, 1883, 554, 3389, 6379, 27017]);
function findingHtml(f) {
  return `<div class="find" style="border-left-color:${SEVC[f.severity]}"><div class="ft"><span class="c-${f.severity}">${SEVL[f.severity]}</span> &middot; ${esc(f.title)}</div><p>${esc(f.detail)}</p><p class="fix"><b>Fix:</b> ${esc(f.fix)}</p></div>`;
}
function markSelected() {
  nodeEl.forEach((g, k) => g.classList && g.classList.toggle('sel', k === selected));
  edgeEl.forEach((ln, k) => ln.classList.toggle('sel', k === selected));
}
function select(key) { selected = key == null ? null : key; markSelected(); renderPanel(); }
function parentName(key) {
  const n = G.get(key); if (!n || !n.parent) return '';
  const p = G.get(n.parent); return p.man ? p.man.name : p.dev ? nameOf(p.dev) : 'Router';
}
function renderPanel() {
  const P = $('#panel');
  const n = selected == null ? null : G.get(selected);
  if (n && n.man) return renderManualPanel(P, n);
  const d = n ? n.dev : null;
  if (!d) {
    const cats = CORDER.filter(k => S.by_category[k]);
    P.innerHTML = `<div class="ph"><div class="ic" style="background:#16264d">🏠</div><div><h2>Your network</h2><div class="t">${devs.length} devices on ${esc(N.network)}</div></div></div>
      <p class="muted" style="margin:14px 0">Click any device on the map to see what it is, what it's running and how to fix any problems.</p>
      <div class="sec"><h3>Device types</h3><div class="catlist">${cats.map(k => `<span>${CATS[k].icon} ${esc(CATS[k].label)}</span><span>${S.by_category[k]}</span>`).join('')}</div></div>
      ${totalIssues ? `<div class="sec"><h3>Top issues</h3>${devs.flatMap(x => issues(x).map(f => ({f, x}))).sort((a, b) => SEVS.indexOf(a.f.severity) - SEVS.indexOf(b.f.severity)).slice(0, 4).map(({f, x}) => `<div class="find" style="border-left-color:${SEVC[f.severity]};cursor:pointer" data-go="${x.id}"><div class="ft"><span class="c-${f.severity}">${SEVL[f.severity]}</span> &middot; ${esc(f.title)}</div><p>${esc(nameOf(x))} &middot; <span class="mono">${esc(x.ip)}</span></p></div>`).join('')}</div>` : ''}
      ${D.missing.length ? `<div class="sec"><h3>Seen before, not online now</h3>${D.missing.slice(0, 8).map(m => `<div class="miss"><b>${esc(m.name || m.label || 'Device')}</b> <span class="mono muted">${esc(m.ip || '')} ${esc(m.mac || '')}</span><br><span class="muted">last seen ${fmtDate(m.last_seen)}</span></div>`).join('')}</div>` : ''}`;
    P.querySelectorAll('[data-go]').forEach(e => e.onclick = () => openOnMap(+e.dataset.go, true));
    return;
  }
  const c = cat(d), key = keyOf(d);
  const up = d.upnp || {}, pr = d.probe || {};
  const webs = (d.http || []).map(h => `<div><a href="${h.tls ? 'https' : 'http'}://${esc(d.ip)}:${h.port}/" target="_blank" rel="noopener">${h.tls ? 'https' : 'http'}://${esc(d.ip)}:${h.port}</a> ${h.title ? '&middot; ' + esc(h.title) : ''}${h.server ? ` <span class="muted">(${esc(h.server)})</span>` : ''}</div>`).join('');
  const banners = Object.entries(d.banners || {}).map(([p, b]) => `<div class="mono"><span class="muted">${p}:</span> ${esc(b)}</div>`).join('');
  const head = `
   <div class="ph"><div class="ic" style="background:${c.color}22;border:1px solid ${c.color}66">${c.icon}</div>
     <div><h2>${esc(nameOf(d))}${d.new ? '<span class="tag new">NEW</span>' : ''}</h2><div class="t">${esc(d.label)}${d.model && d.label.indexOf(d.model) < 0 && nameOf(d).indexOf(d.model) < 0 ? ' &middot; ' + esc(d.model) : ''}</div>
     <div class="riskdot" style="color:${SEVC[d.risk]};margin-top:4px"><i></i>${d.risk === 'ok' || d.risk === 'info' ? 'No security issues found' : SEVL[d.risk] + ' risk &middot; device score ' + d.score}</div></div></div>`;
  const overview = `
   <dl class="kv">
     ${kv('IP address', esc(d.ip), 1)}
     ${kv('MAC address', d.mac ? esc(d.mac) + (d.random_mac ? '<span class="tag" title="This device uses a private, randomized Wi-Fi address (common on phones and laptops), so its manufacturer can\'t be looked up.">private</span>' : '') : '<span class="muted">unknown</span>', 1)}
     ${kv('Manufacturer', esc(d.vendor || (d.random_mac ? 'Hidden (private address)' : 'Unknown')))}
     ${kv('Model', esc(d.model))}
     ${kv('Device name', pr.name ? esc(pr.name) : '')}
     ${kv('Hostname', esc(d.hostname))}
     ${kv('NetBIOS name', d.netbios && d.netbios !== d.hostname ? esc(d.netbios) : '')}
     ${kv('OS hint', esc(d.os_hint))}
     ${kv('Identified by', esc(d.basis))}
     ${kv('First seen', fmtDate(d.first_seen))}
     ${kv('Last seen', fmtDate(d.last_seen))}
   </dl>
   ${d.mac ? `<div class="nick"><input id="nickIn" placeholder="Give it a nickname..." value="${esc(nick[d.mac] || (d.name_src === 'nickname' ? d.name : ''))}" maxlength="60"><button class="btn" id="nickSave">Save</button></div>` : ''}
   <div class="sec"><h3>Security</h3>${d.findings.length ? d.findings.map(findingHtml).join('') : '<div class="muted">Nothing risky found on this device.</div>'}</div>
   <div class="sec"><h3>Open ports (${d.port_info.length})</h3>${d.port_info.length ? `<div class="ports">${d.port_info.map(p => `<span class="port ${BADPORTS.has(p.port) ? 'bad' : ''}"><b>${p.port}</b> ${esc(p.service)}</span>`).join('')}</div>` : '<div class="muted">No common ports open.</div>'}</div>
   ${d.services.length ? `<div class="sec"><h3>Announced services</h3><div class="ports">${d.services.map(s => `<span class="port">${esc(s)}</span>`).join('')}</div></div>` : ''}
   ${webs ? `<div class="sec"><h3>Web interfaces</h3>${webs}</div>` : ''}
   ${banners ? `<div class="sec"><h3>Service banners</h3>${banners}</div>` : ''}
   ${up.friendlyName || up.deviceType ? `<div class="sec"><h3>UPnP</h3><dl class="kv" style="margin:0">${kv('Name', esc(up.friendlyName))}${kv('Type', esc((up.deviceType || '').replace(/^urn:[^:]+:device:/, '')))}${kv('Description', esc(up.modelDescription))}</dl></div>` : ''}`;
  FREG.length = 0;
  P.innerHTML = head + panelTabsHtml(d) + '<div id="pbody">' + (panelTab === 'traffic' ? trafficHtml(d) : panelTab === 'filters' ? filtersHtml(d) : overview) + '</div>';
  bindPanelTabs(P);
  const ni = $('#nickIn', P);
  if (ni) {
    const save = () => {
      const v = ni.value.trim();
      if (v) nick[d.mac] = v; else delete nick[d.mac];
      saveNick();
      if (APPMODE) api('/api/nickname', {mac: d.mac, name: v}).then(r => { if (r.ok && r.name) { d.name = r.name; d.name_src = r.name_src; } refreshNames(); }).catch(() => {});
      refreshNames();
    };
    $('#nickSave', P).onclick = save; ni.onkeydown = e => { if (e.key === 'Enter') save(); };
  }
}
function renderManualPanel(P, n) {
  const m = n.man, k = KINDS[m.kind] || KINDS.other;
  const kids = n.kids;
  P.innerHTML = `<div class="ph"><div class="ic" style="background:#6f8bff22;border:1px dashed #6f8bff">${k.icon}</div>
     <div><h2>${esc(m.name)}</h2><div class="t">${esc(k.label)}${m.ports ? ' &middot; ' + m.ports + ' ports' : ''}</div><div class="muted" style="font-size:12px;margin-top:4px">Added by you &middot; no IP address, so it can't be scanned</div></div></div>
   <dl class="kv">${kv('Connected to', esc(parentName(n.key)))}${kv('Ports in use', m.ports ? `${kids.length} of ${m.ports}` : String(kids.length))}</dl>
   <div class="sec"><h3>Plugged in (${kids.length})</h3>${kids.length ? kids.map(c => c.man ? `<div class="kid" data-k="${esc(c.key)}">${(KINDS[c.man.kind] || KINDS.other).icon} ${esc(c.man.name)}</div>` : `<div class="kid" data-k="${esc(c.key)}">${cat(c.dev).icon} ${esc(nameOf(c.dev))} <span class="mono muted">${esc(c.dev.ip)}</span></div>`).join('') : '<div class="muted">Nothing assigned yet.</div>'}</div>
`;
  P.querySelectorAll('.kid').forEach(e => e.onclick = () => { select(e.dataset.k); centerOn(e.dataset.k); });
}
function refreshNames() {
  G.forEach((n, k) => {
    if (!n.dev) return; const g = nodeEl.get(k); if (!g) return;
    const ls = g.querySelectorAll('.lbl'), ln = wrap2(nameOf(n.dev)), ip = g.querySelector('.ip');
    if (ls[0]) ls[0].textContent = ln[0];
    if (ls[1]) ls[1].textContent = ln[1];
    if (ip) ip.setAttribute('y', (+ls[0].getAttribute('y')) + (ln[1] ? 28 : 14));
  });
  renderPanel(); renderTable(); renderFindings();
}
renderChips();
buildMap();

/* ---------- live traffic & intrusion monitor ---------- */
let panelTab = 'overview';
const MON = {snap: null, alerts: [], lastId: 0, timer: null, sev: new Set(['critical', 'high', 'medium', 'low']), shell: false};
/* Demo report: an invented sample capture, analysed by the same engine as the app, is embedded in the page */
const DM = (!APPMODE && D.demo_monitor) || null;
if (DM) {          // shift the sample so it ends "now"
  const off = Date.now() / 1000 - DM.snap.now, sh = o => { if (o && typeof o.t === 'number') o.t += off; };
  DM.snap.now += off; DM.snap.started += off;
  DM.snap.alerts.forEach(sh); DM.packets.forEach(sh);
  Object.values(DM.devpk).forEach(l => l.forEach(sh));
  Object.values(DM.snap.devices).forEach(x => { if (x.last) x.last += off; if (x.pkt_last) x.pkt_last += off; });
  DM.snap.conns.forEach(c => { c.since += off; });
  Object.values(DM.analyses).forEach(r => (r.matches || []).forEach(sh));
}
const LIVE = APPMODE || !!DM;
function demoPcap(ip) {
  const raw = atob(DM.pcap), all = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) all[i] = raw.charCodeAt(i);
  const ipb = ip ? ip.split('.').map(Number) : null, keep = [all.slice(0, 24)];
  const same = (a, o) => a[o] === ipb[0] && a[o + 1] === ipb[1] && a[o + 2] === ipb[2] && a[o + 3] === ipb[3];
  let off = 24;
  while (off + 16 <= all.length) {
    const len = all[off + 8] | (all[off + 9] << 8) | (all[off + 10] << 16) | (all[off + 11] << 24);
    const rec = all.slice(off, off + 16 + len), pkt = rec.subarray(16), et = (pkt[12] << 8) | pkt[13];
    if (!ipb || (et === 0x0800 && (same(pkt, 26) || same(pkt, 30))) || (et === 0x0806 && (same(pkt, 28) || same(pkt, 38)))) keep.push(rec);
    off += 16 + len;
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(keep, {type: 'application/vnd.tcpdump.pcap'}));
  a.download = 'homenet-demo-capture' + (ip ? '-' + ip.replace(/\./g, '_') : '') + '.pcap';
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  toast('Sample capture downloaded');
}
const devByIp = new Map(devs.map(d => [d.ip, d]));
const devByMac = new Map(devs.filter(d => d.mac).map(d => [d.mac, d]));
const gwDev = devs.find(d => d.is_gateway);
const FREG = [];
function fmtBytes(n) { n = n || 0; return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB'; }
function ago(t) { if (!t) return 'never'; const s = Math.max(0, Math.round(Date.now() / 1000 - t)); return s < 5 ? 'just now' : s < 60 ? s + 's ago' : s < 3600 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago'; }
function clock(t) { return new Date(t * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false}); }
function peerLabel(ip) {
  const d = devByIp.get(ip); if (d) return esc(nameOf(d));
  if (/^(224|239)\./.test(ip)) return 'multicast';
  if (ip === '255.255.255.255' || /\.255$/.test(ip)) return 'broadcast';
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return 'local';
  return 'internet';
}
function toast(msg) {
  let t = $('#toast'); if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; document.body.appendChild(t); }
  t.textContent = msg; t.classList.add('on'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('on'), 1800);
}
function copyText(text) {
  const fallback = () => { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (e) {} ta.remove(); };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).catch(fallback); else fallback();
  toast('Copied to clipboard');
}
function fItem(f, d) {
  const i = FREG.push({f: f.filter, aid: f.id, ip: d ? d.ip : null, mac: d ? d.mac : null}) - 1;
  return `<div class="fitem"><div class="fh"><b>${esc(f.title)}</b>${f.capture ? '<span class="tag">capture filter</span>' : ''}</div>
    ${f.why ? `<div class="fw">${esc(f.why)}</div>` : ''}
    <div class="frow"><code class="flt">${esc(f.filter)}</code><button class="btn sm" data-copy="${i}">Copy</button>${LIVE && f.id ? `<button class="btn sm primary" data-run="${i}" title="Run this check on the packets HomeNet Scout has captured">Run</button>` : ''}</div>
    <div class="fres" id="fres${i}" hidden></div></div>`;
}
function fmtSpan(s) { return s < 90 ? s + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : (s / 3600).toFixed(1) + ' h'; }
function runAnalysis(i, btn) {
  const r = FREG[i], box = $('#fres' + i); if (!r || !box) return;
  box.hidden = false; box.innerHTML = '<div class="muted">Analysing captured packets...</div>'; btn.disabled = true;
  (DM ? Promise.resolve(DM.analyses[r.aid + '|' + (r.ip || '')] || {ok: false, error: 'No sample result for this check.'})
      : api('/api/analyze', {id: r.aid, ip: r.ip, mac: r.mac})).then(x => {
    if (!x.ok) { box.innerHTML = `<div class="err">${esc(x.error || 'Could not run this check')}</div>`; return; }
    const head = x.count ? `<b class="c-high">${x.count.toLocaleString()}</b> matching packet${x.count === 1 ? '' : 's'}` : '<b class="c-ok">&#x2713; Nothing found</b>';
    const top = x.top.length ? `<div class="ports" style="margin:6px 0">${x.top.map(([s, n]) => { const dd = devByIp.get(s) || devByMac.get(s); return `<span class="port">${dd ? esc(nameOf(dd)) + ' ' : ''}<b class="mono">${esc(s)}</b> &times;${n}</span>`; }).join('')}</div>` : '';
    const rows = x.matches.slice(0, 60).map(m => `<div class="pkt"><span class="mono">${clock(m.t)}</span><span class="mono">${esc(m.s || '')}</span><span class="mono">${esc(m.d || '')}</span><span class="pp">${esc(m.p)}</span><span class="pi">${esc(m.i)}</span></div>`).join('');
    box.innerHTML = `<div class="fsum">${head} in ${x.total.toLocaleString()} captured packets${x.span ? ' (last ' + fmtSpan(x.span) + ')' : ''}.</div>`
      + (x.note ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(x.note)}</div>` : '')
      + (x.count ? `<div class="tsub">Top sources</div>${top}<div class="pktlist rl"><div class="pkt ph2"><span>Time</span><span>Source</span><span>Destination</span><span>Protocol</span><span>Info</span></div>${rows}</div>${x.count > 60 ? `<div class="muted" style="font-size:12px;margin-top:4px">Showing the newest 60. Download the .pcap from the Traffic tab for everything.</div>` : ''}` : '');
  }).catch(() => { box.innerHTML = '<div class="err">HomeNet Scout is not running.</div>'; }).finally(() => { btn.disabled = false; btn.textContent = 'Run again'; });
}
function bindFilterButtons(root) {
  root.querySelectorAll('[data-copy]').forEach(b => b.onclick = () => copyText(FREG[+b.dataset.copy].f));
  root.querySelectorAll('[data-run]').forEach(b => b.onclick = () => runAnalysis(+b.dataset.run, b));
  root.querySelectorAll('[data-pcap]').forEach(b => b.onclick = () => demoPcap(b.dataset.pcap));
  root.querySelectorAll('[data-act=monstart]').forEach(b => b.onclick = () => monStart());
  root.querySelectorAll('[data-act=elevate]').forEach(b => b.onclick = () => elevate());
  root.querySelectorAll('[data-go-ip]').forEach(b => b.onclick = () => { const d = devByIp.get(b.dataset.goIp); if (d) openOnMap(d.id); });
}
function filtersFor(d) {
  const ip = d.ip, mac = d.mac, net = N.network;
  const L = [
    {title: 'Capture only this device', why: 'For a packet analyser\'s capture box, so it records only this device.', filter: mac ? `ether host ${mac}` : `host ${ip}`, capture: true},
    {id: 'd_all', title: 'Everything from or to this device', why: 'Start here. Shows all packets this device sends or receives.', filter: mac ? `eth.addr == ${mac} || ip.addr == ${ip}` : `ip.addr == ${ip}`},
    {id: 'd_new', title: 'New connections it starts', why: 'Every TCP connection attempt made by this device (who it reaches out to).', filter: `ip.src == ${ip} && tcp.flags.syn == 1 && tcp.flags.ack == 0`},
    {id: 'd_in', title: 'Who is connecting to it', why: 'Connection attempts arriving at this device. Unexpected sources can mean someone is probing it.', filter: `ip.dst == ${ip} && tcp.flags.syn == 1 && tcp.flags.ack == 0`},
    {id: 'd_remote', title: 'Remote-control / login ports', why: 'SSH, Telnet, Remote Desktop, VNC, ADB and router admin logins to or from this device.', filter: `ip.addr == ${ip} && tcp.port in {22 23 2323 3389 5900 5555 8291}`},
    {id: 'd_cleartext', title: 'Passwords sent without encryption', why: 'Logins anyone on the network could read (FTP, Telnet, basic HTTP auth, POP/IMAP).', filter: `ip.addr == ${ip} && (ftp.request.command == "PASS" || telnet || http.authorization || pop.request.command == "PASS" || imap.request contains "LOGIN")`},
    {id: 'd_sites', title: 'Websites and services it contacts', why: 'DNS lookups and encrypted (TLS) server names: a readable list of where it talks to.', filter: `ip.src == ${ip} && (dns.flags.response == 0 || tls.handshake.type == 1)`},
    {id: 'd_leaving', title: 'Traffic leaving your network', why: 'Everything this device sends to the internet (not to local devices).', filter: `ip.src == ${ip} && !(ip.dst == ${net}) && !(ip.dst == 224.0.0.0/4)`},
    {id: 'd_arp', title: 'Its address announcements (ARP)', why: 'Check it is not pretending to be another device, such as your router.', filter: mac ? `arp.src.hw_mac == ${mac}` : `arp.src.proto_ipv4 == ${ip}`},
    {id: 'd_unusual', title: 'Unusual ports (possible malware / tunnels)', why: 'Connections from this device to ports other than common web, DNS and time.', filter: `ip.src == ${ip} && !(tcp.dstport in {53 80 443 853 8883} || udp.dstport in {53 67 123 443 1900 5353})`},
  ];
  if (['camera', 'iot', 'smarthome', 'tv', 'speaker'].includes(d.category)) L.push({id: 'd_media', title: 'Video / control streams', why: 'Camera and media streams (RTSP, RTP) and smart-home messaging (MQTT).', filter: `ip.addr == ${ip} && (rtsp || rtp || mqtt || tcp.port in {554 1883 34567 37777})`});
  if (d.is_gateway) L.push({id: 'd_admin', title: 'Router admin logins', why: 'Who is opening your router\'s admin page.', filter: `ip.dst == ${ip} && tcp.dstport in {80 443 8080 22 23} && tcp.flags.syn == 1 && tcp.flags.ack == 0`});
  return L;
}
function netFilters() {
  const gw = N.gateway || '192.168.1.1', gwm = gwDev && gwDev.mac;
  return [
    {id: 'arp_dup', title: 'ARP spoofing (man-in-the-middle)', why: 'Two devices claiming the same IP address.', filter: 'arp.duplicate-address-detected || arp.duplicate-address-frame'},
    gwm ? {id: 'arp_fake_gw', title: 'Fake router announcements', why: 'Anything other than your real router claiming to be the router.', filter: `arp.opcode == 2 && arp.src.proto_ipv4 == ${gw} && arp.src.hw_mac != ${gwm}`} : null,
    {id: 'syn_scan', title: 'Port scans (SYN scans)', why: 'Classic scanner traffic: many short connection attempts.', filter: 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size <= 1024'},
    {id: 'stealth', title: 'Stealth scans (NULL / FIN / Xmas)', why: 'Odd TCP flag combinations that normal software never sends.', filter: 'tcp.flags == 0x000 || tcp.flags == 0x001 || tcp.flags == 0x029'},
    {id: 'closed_port', title: 'Closed-port replies', why: 'Lots of these means someone is probing many ports.', filter: 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq == 1'},
    {id: 'rogue_dhcp', title: 'Rogue DHCP server', why: 'Address offers from anything other than your router.', filter: `dhcp.option.dhcp == 2 && ip.src != ${gw}`},
    {id: 'dhcp_join', title: 'Devices joining the network', why: 'DHCP requests, including the device\'s own name.', filter: 'dhcp.option.dhcp == 1 || dhcp.option.dhcp == 3'},
    {id: 'remote_login', title: 'Remote login attempts', why: 'SSH, Telnet, RDP, VNC and ADB connection attempts (brute force shows as many repeats).', filter: 'tcp.dstport in {22 23 2323 3389 5900 5555} && tcp.flags.syn == 1 && tcp.flags.ack == 0'},
    {id: 'cleartext_pw', title: 'Passwords in clear text', why: 'Credentials anyone on the network could read.', filter: 'ftp.request.command == "PASS" || telnet || http.authbasic || pop.request.command == "PASS"'},
    {id: 'ping_sweep', title: 'Ping sweeps', why: 'Someone checking which addresses are alive.', filter: 'icmp.type == 8'},
    {id: 'dns_susp', title: 'Suspicious DNS (tunnelling / malware)', why: 'Very long DNS names are a common sign of data being smuggled out.', filter: 'dns.qry.name.len > 50 || dns.qry.type == 16'},
    {id: 'smb1', title: 'Old, vulnerable file sharing (SMBv1)', why: 'SMBv1 was used by WannaCry; nothing should use it today.', filter: 'smb'},
    {id: 'http_post', title: 'Unencrypted web logins', why: 'Login forms posted without HTTPS.', filter: 'http.request.method == "POST"'},
  ].filter(Boolean);
}
function devStats(d) { const s = MON.snap; if (!s) return null; return (d.mac && s.devices[d.mac]) || s.devices['ip:' + d.ip] || Object.values(s.devices).find(x => x.ip === d.ip) || null; }
function devAlerts(d) { return MON.alerts.filter(a => (d.mac && a.mac === d.mac) || (a.ip && a.ip === d.ip && a.kind !== 'monitor')); }
function alertHtml(a, withDev) {
  const d = (a.mac && devByMac.get(a.mac)) || (a.ip && devByIp.get(a.ip));
  return `<div class="aitem" style="border-left-color:${SEVC[a.severity]}">
    <div class="ah"><span class="sv c-${a.severity}">${SEVL[a.severity]}</span><b>${esc(a.title)}</b><span class="at">${clock(a.t)}</span></div>
    ${withDev && (d || a.ip || a.mac) ? `<div class="adev">${d ? `<button class="dv" data-go-ip="${esc(d.ip)}">${cat(d).icon} ${esc(nameOf(d))} &middot; <span class="mono">${esc(d.ip)}</span></button>` : `<span class="mono muted">${esc(a.ip || '')} ${esc(a.mac || '')}</span>`}</div>` : ''}
    <p>${esc(a.detail)}</p>${a.fix ? `<p class="fix"><b>What to do:</b> ${esc(a.fix)}</p>` : ''}</div>`;
}
function trafficLive(d) {
  const s = MON.snap, st = devStats(d), running = s && s.running;
  let h = '';
  if (!running) h += `<div class="note">Monitoring is off. <button class="btn primary sm" data-act="monstart">Start monitoring</button><div class="muted" style="margin-top:6px;font-size:12px">Watches for intruders, spoofing and scans, and shows this device's activity and packets here.</div></div>`;
  else if (!s.capture.running && s.can_elevate) h += `<div class="note">Only the built-in watch is running. <button class="btn primary sm" data-act="elevate">Enable packet capture</button><div class="muted" style="margin-top:6px;font-size:12px">Windows needs administrator rights to read packets. You'll see a Windows permission prompt.</div></div>`;
  const al = devAlerts(d).filter(a => a.severity !== 'info').slice(-6).reverse();
  if (al.length) h += `<div class="sec"><h3>Alerts for this device</h3>${al.map(a => alertHtml(a, false)).join('')}</div>`;
  if (st) {
    const proto = st.protos.map(([p, n]) => `<span class="port">${esc(p)} <b>${n}</b></span>`).join('');
    const peers = st.peers.map(([ip, n]) => `<div class="prow"><span class="mono">${esc(ip)}</span><span class="muted">${peerLabel(ip)}</span><b>${n}</b></div>`).join('');
    const ports = st.ports.map(([p, n]) => `<span class="port"><b>${esc(p)}</b> ${n}</span>`).join('');
    h += `<div class="sec"><h3>Activity seen</h3><div class="statgrid">
        <div><span>Last activity</span><b>${ago(st.last)}</b></div>
        <div><span>Packets sent / received</span><b>${st.po} / ${st.pi}</b></div>
        <div><span>Data sent</span><b>${fmtBytes(st.bo)}</b></div>
        <div><span>Data received</span><b>${fmtBytes(st.bi)}</b></div></div>
      ${st.dhcp || st.os ? `<dl class="kv">${kv('Name it gave the router', esc(st.dhcp))}${kv('System it reports', esc(st.os))}</dl>` : ''}
      ${proto ? `<div class="tsub">Protocols</div><div class="ports">${proto}</div>` : ''}
      ${peers ? `<div class="tsub">Talking to</div>${peers}` : ''}
      ${ports ? `<div class="tsub">Destination ports</div><div class="ports">${ports}</div>` : ''}
      ${st.sites.length ? `<div class="tsub">Secure sites contacted</div><div class="dnsl mono">${st.sites.map(esc).join('<br>')}</div>` : ''}
      ${st.dns.length ? `<div class="tsub">Name lookups seen</div><div class="dnsl mono">${st.dns.map(esc).join('<br>')}</div>` : ''}</div>`;
  } else if (running) {
    h += `<div class="note">${s.capture.running ? 'No packets from this device yet. Quiet devices may only announce themselves every few minutes.' : 'Presence watch is running. Enable packet capture to see this device\'s packets.'}</div>`;
  }
  const conns = running ? s.conns.filter(c => c.ip === d.ip) : [];
  if (conns.length) h += `<div class="sec"><h3>Connected to this computer</h3>${conns.map(c => `<div class="prow"><span>${esc(c.service)}</span><span class="mono muted">port ${c.port}</span><b>${ago(c.since)}</b></div>`).join('')}</div>`;
  return h;
}
function pktTools(id, pcapUrl, ip) {
  return `<div class="pkttools"><input id="${id}Q" placeholder="Filter: IP, protocol, port, name..." spellcheck="false">
    <select id="${id}P"><option value="">All protocols</option>${['DNS', 'mDNS', 'DHCP', 'ARP', 'TLS', 'QUIC', 'HTTP', 'TCP', 'UDP', 'ICMP', 'SSDP', 'NetBIOS', 'LLMNR', 'SMB', 'RDP', 'SSH'].map(p => `<option>${p}</option>`).join('')}</select>
    ${DM ? `<button class="btn sm" data-pcap="${esc(ip || '')}" title="Save the sample packets as a .pcap file (opens in any packet analyser)">Download .pcap</button>`
         : `<a class="btn sm" href="${pcapUrl}" title="Save the captured packets as a .pcap file (opens in any packet analyser)">Download .pcap</a>`}</div><div class="pktlist" id="${id}L"><div class="muted">Waiting for packets...</div></div>`;
}
function renderPkts(id, rows, selfIp) {
  const L = $('#' + id + 'L'); if (!L) return;
  const q = ($('#' + id + 'Q') || {}).value || '', pf = ($('#' + id + 'P') || {}).value || '';
  const ql = q.trim().toLowerCase();
  const list = rows.filter(r => (!pf || r.p === pf) && (!ql || (r.s + ' ' + r.d + ' ' + r.p + ' ' + r.i + ' ' + peerLabel(selfIp && r.s === selfIp ? r.d : r.s)).toLowerCase().includes(ql))).slice(-150).reverse();
  if (!rows.length) { L.innerHTML = `<div class="muted">${MON.snap && MON.snap.capture.running ? 'No packets yet.' : 'Packet capture is off.'}</div>`; return; }
  L.innerHTML = `<div class="pkt ph2"><span>Time</span><span>${selfIp ? '' : 'Source'}</span><span>${selfIp ? 'Other side' : 'Destination'}</span><span>Protocol</span><span>Info</span></div>` +
    (list.length ? list.map(r => {
      const out = selfIp && r.s === selfIp, other = selfIp ? (out ? r.d : r.s) : r.d;
      return `<div class="pkt"><span class="mono">${clock(r.t)}</span><span class="${selfIp ? (out ? 'c-blue' : 'c-ok') : 'mono'}">${selfIp ? (out ? '\u2197 out' : '\u2199 in') : esc(r.s || '')}</span><span class="mono" title="${esc(peerLabel(other || ''))}">${esc(other || '')}</span><span class="pp">${esc(r.p)}</span><span class="pi">${esc(r.i)}</span></div>`;
    }).join('') : '<div class="muted" style="padding:8px">No packets match this filter.</div>');
}
function trafficHtml(d) {
  if (!LIVE) return `<div class="note">Live traffic monitoring runs inside the HomeNet Scout app (start it with <span class="mono">python homenet_scout.py</span>). The <b>Filters</b> tab has ready-made filters for this device.</div>`;
  const pc = `/api/pcap?ip=${encodeURIComponent(d.ip)}${d.mac ? '&mac=' + encodeURIComponent(d.mac) : ''}`;
  return `<div id="tlive">${trafficLive(d)}</div>
    <div class="sec"><h3>${DM ? 'Sample packets' : 'Live packets'}</h3>${pktTools('dp', pc, d.ip)}</div>
    <div class="vis">${d.is_self ? '\uD83D\uDC41\uFE0F This is the computer running HomeNet Scout, so all of its traffic is visible.'
    : '\uD83D\uDC41\uFE0F <b>What can be seen:</b> this device\'s broadcasts (joining, announcements, discovery) and anything it sends to or receives from this computer. Wi-Fi and switches deliver its other traffic only to its destination, so it isn\'t visible to any computer on the network.'}</div>`;
}
function filtersHtml(d) {
  const f = filtersFor(d);
  return `<div class="note" style="margin-bottom:10px">Expert checks for <b>${esc(nameOf(d))}</b>.${APPMODE ? ' Press <b>Run</b> to check the packets HomeNet Scout has captured for this device.' : ''}
<br><small>The filter text uses the standard display-filter syntax of common packet analysers, in case you want to use it on a downloaded <b>.pcap</b>. Nothing else is needed: Run works inside HomeNet Scout.</small></div>
    ${f.map(x => fItem(x, d)).join('')}`;
}
function panelTabsHtml(d) {
  const n = devAlerts(d).filter(a => ['critical', 'high', 'medium'].includes(a.severity)).length;
  return `<div class="ptabs">${[['overview', 'Overview'], ['traffic', 'Traffic' + (n ? ` <span class="pb">${n}</span>` : '')], ['filters', 'Filters']].map(([k, l]) => `<button data-pt="${k}" class="${panelTab === k ? 'on' : ''}">${l}</button>`).join('')}</div>`;
}
function bindPanelTabs(P) { P.querySelectorAll('[data-pt]').forEach(b => b.onclick = () => { panelTab = b.dataset.pt; renderPanel(); }); bindFilterButtons(P); }
let pktBusy = false;
function refreshPanelLive() {
  if (panelTab !== 'traffic' || selected == null) return;
  const n = G.get(selected), live = $('#tlive');
  if (!n || !n.dev || !live) return;
  live.innerHTML = trafficLive(n.dev); bindFilterButtons(live);
  const d = n.dev, sd = (MON.snap && MON.snap.devices) || {};
  const key = (d.mac && sd[d.mac] ? d.mac : null) || (sd['ip:' + d.ip] ? 'ip:' + d.ip : null) || Object.keys(sd).find(k => sd[k].ip === d.ip) || d.mac || 'ip:' + d.ip;
  if (DM) { MON.dpRows = DM.devpk[key] || []; MON.dpIp = d.ip; renderPkts('dp', MON.dpRows, d.ip); return; }
  if (pktBusy) return; pktBusy = true;
  getJ('/api/packets?key=' + encodeURIComponent(key)).then(x => { MON.dpRows = x.packets; MON.dpIp = d.ip; renderPkts('dp', x.packets, d.ip); }).catch(() => {}).finally(() => { pktBusy = false; });
}
document.addEventListener('input', e => {
  if (e.target.id === 'dpQ' || e.target.id === 'dpP') renderPkts('dp', MON.dpRows || [], MON.dpIp);
  if (e.target.id === 'gpQ' || e.target.id === 'gpP') renderPkts('gp', MON.gpRows || [], null);
});
function elevate() {
  window.hnsBusy = true;
  api('/api/elevate', {}).then(r => {
    if (!r.ok) { window.hnsBusy = false; toast(r.error || 'Could not restart as administrator'); return; }
    if (r.already) { monStart(); return; }
    const o = $('#overlay'); o.hidden = false;
    $('#oTitle').textContent = 'Restarting as administrator...';
    $('#oSub').textContent = 'Approve the Windows prompt. This page will reconnect by itself.';
    ['oStages', 'oLog'].forEach(id => $('#' + id).innerHTML = '');
    $('#oCancel').hidden = true; $('#oClose').hidden = true; $('#oErr').hidden = true;
    $('#oBar').style.width = '100%'; $('#oPct').textContent = ''; $('#oFound').textContent = ''; $('#oTime').textContent = '';
    let tries = 0;
    const wait = () => setTimeout(() => {
      getJ('/api/monitor').then(s => { if (s.admin) location.reload(); else if (++tries < 90) wait(); })
        .catch(() => { if (++tries < 90) wait(); });
      if (tries === 30) $('#oSub').textContent = 'Still waiting... If you declined the prompt, close this and start HomeNet Scout again.';
    }, 1000);
    wait();
  }).catch(() => toast('HomeNet Scout is not running'));
}
/* monitor tab */
function monShell() {
  const T = $('#tab-traffic');
  if (!LIVE) {
    T.innerHTML = `<div class="card monhead"><div class="ml"><div class="radar sm" style="opacity:.35"></div><div><h3>Traffic &amp; intrusion monitor</h3><div class="muted">Live monitoring runs inside the HomeNet Scout app. Start it with <span class="mono">python homenet_scout.py</span> and open this tab.</div></div></div></div>
      <div class="card"><h3 class="ch">Expert filters</h3>${netFilters().map(f => fItem(f)).join('')}</div>`;
    bindFilterButtons(T); return;
  }
  T.innerHTML = `
   <div class="card monhead"><div class="ml"><div class="radar sm" id="mRadar"></div><div><h3>Traffic &amp; intrusion monitor</h3><div class="muted" id="mStatus">Off</div></div></div>
     <div class="mctl">
       <button class="btn" id="mElev" hidden title="Windows needs administrator rights to read packets">Enable packet capture</button>
       <button class="btn primary" id="mBtn">Start monitoring</button></div></div>
   <div class="mongrid">
     <div class="mmain"><div class="card"><div class="cardh"><h3>Alerts</h3><div class="sevfilter" id="mSev"></div><button class="btn sm" id="mExport">Export CSV</button></div><div id="mAlerts"></div></div>
       <div class="card"><div class="cardh"><h3>Live packets (all devices)</h3></div>${pktTools('gp', '/api/pcap')}</div></div>
     <div class="mside">
       <div class="card"><h3 class="ch">Status</h3><div id="mInfo"></div></div>
       <div class="card"><h3 class="ch">Connected to this computer</h3><div id="mConns"></div></div>
       <div class="card"><h3 class="ch">This computer accepts connections on</h3><div id="mListen"></div></div>
       <div class="card"><h3 class="ch">Expert filters</h3><div class="muted" style="font-size:12px;margin:-4px 0 10px">Press <b>Run</b> to check everything captured so far. The filter text is standard packet-analyser syntax you can copy.</div><div id="mNetF"></div></div>
       <div class="card"><h3 class="ch">What this computer can see</h3><div class="muted" style="font-size:12.5px">On Wi-Fi or a switch, a computer sees its own traffic plus everyone's broadcasts. That's where intruders show up: spoofing, scans, rogue DHCP servers and unknown devices joining. Wi-Fi and switches deliver each device's other traffic only to its destination, so no single computer on the network can see it.</div></div>
     </div></div>`;
  $('#mBtn').onclick = () => (MON.snap && MON.snap.running) ? monStop() : monStart();
  $('#mElev').onclick = elevate;
  $('#mExport').onclick = () => {
    const q = v => { let x = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x; return '"' + x.replace(/"/g, '""') + '"'; };
    const rows = MON.alerts.map(a => [new Date(a.t * 1000).toISOString(), a.severity, a.title, a.ip, a.mac, a.detail, a.fix]);
    download(`homenet-alerts-${stamp}.csv`, '\uFEFF' + [['Time', 'Severity', 'Alert', 'IP', 'MAC', 'Details', 'What to do']].concat(rows).map(r => r.map(q).join(',')).join('\r\n'), 'text/csv');
  };
  FREG.length = 0;
  $('#mNetF').innerHTML = netFilters().map(f => fItem(f)).join(''); bindFilterButtons($('#mNetF'));
  if (DM) {
    $('#mBtn').hidden = true; $('#mElev').hidden = true; $('#mExport').hidden = false;
    T.insertAdjacentHTML('afterbegin', '<div class="demo" style="margin-bottom:12px">Sample capture: 12 minutes of invented traffic, analysed by the same engine as the app. It includes an intruder that joins the network, scans it and then pretends to be the router. Try <b>Run</b> on the expert filters, open a device\'s <b>Traffic</b> tab, or download the .pcap.</div>');
    bindFilterButtons(T);
  }
  MON.shell = true;
}
function renderMonitor() {
  if (!LIVE || !MON.shell) return;
  const s = MON.snap; if (!s) return;
  const on = s.running, c = s.capture;
  $('#mBtn').textContent = on ? 'Stop monitoring' : 'Start monitoring';
  $('#mBtn').className = on ? 'btn' : 'btn primary';
  $('#mRadar').style.visibility = on ? 'visible' : 'hidden';
  $('#mElev').hidden = !s.can_elevate;
  const activeNow = Object.values(s.devices).filter(x => x.last && s.now - x.last < 120).length;
  $('#mStatus').innerHTML = DM ? `Sample capture &middot; ${s.capture.packets.toLocaleString()} packets over 12 minutes &middot; ${activeNow} devices active` : on ? `Running for ${ago(s.started).replace(' ago', '')} &middot; ${activeNow} devices active in the last 2 min` : 'Off. Start it to watch for intruders in real time.';
  $('#mInfo').innerHTML = `<div class="prow"><span>Presence &amp; ARP spoofing watch</span><b class="${on ? 'c-ok' : 'muted'}">${on ? 'running' : 'off'}</b></div>
    <div class="prow"><span>Remote access watch (this PC)</span><b class="${on ? 'c-ok' : 'muted'}">${on ? 'running' : 'off'}</b></div>
    <div class="prow"><span>Packet capture (built in)</span><b class="${c.running ? 'c-ok' : c.error && on ? 'c-high' : 'muted'}">${c.running ? 'running' : on && c.enabled ? 'starting...' : on ? 'needs administrator' : 'off'}</b></div>
    ${c.running ? `<div class="prow"><span>Packets analysed</span><b>${c.packets.toLocaleString()} &middot; ${c.rate}/s</b></div><div class="prow"><span>Method</span><b class="muted">${esc(c.method || '')}</b></div>` : ''}
    ${c.error && on ? `<div class="note" style="margin-top:8px">${esc(c.error)}${s.can_elevate ? '<div style="margin-top:8px"><button class="btn primary sm" data-act="elevate">Enable packet capture</button></div>' : ''}</div>` : ''}
    ${!on && s.can_elevate ? `<div class="muted" style="font-size:12px;margin-top:8px">Tip: press <b>Enable packet capture</b> to restart as administrator. That adds packet-level checks for port scans, rogue DHCP servers and devices joining, plus a live packet viewer.</div>` : ''}`;
  $('#mConns').innerHTML = on ? (s.conns.length ? s.conns.map(x => { const d = devByIp.get(x.ip); return `<div class="prow"><span>${d ? `<button class="dv" data-go-ip="${esc(x.ip)}">${cat(d).icon} ${esc(nameOf(d))}</button>` : `<span class="mono">${esc(x.ip)}</span>`}</span><span class="muted">${esc(x.service)}</span><b>${ago(x.since)}</b></div>`; }).join('') : '<div class="muted">No other device is connected to this computer.</div>') : '<div class="muted">Start monitoring to see this.</div>';
  $('#mListen').innerHTML = on ? (s.listening.length ? `<div class="ports">${s.listening.map(p => `<span class="port ${[22, 23, 3389, 5900, 5985].includes(p.port) ? 'bad' : ''}"><b>${p.port}</b> ${esc(p.service)}</span>`).join('')}</div><div class="muted" style="font-size:12px;margin-top:6px">Ports open to your network. Fewer is safer; highlighted ones give remote control.</div>` : '<div class="muted">None.</div>') : '<div class="muted">Start monitoring to see this.</div>';
  const cnt = s => MON.alerts.filter(a => a.severity === s).length;
  $('#mSev').innerHTML = SEVS.map(x => `<button class="c-${x} ${MON.sev.has(x) ? 'on' : ''}" data-s="${x}">${SEVL[x]} (${cnt(x)})</button>`).join('');
  $('#mSev').querySelectorAll('button').forEach(b => b.onclick = () => { const x = b.dataset.s; MON.sev.has(x) ? MON.sev.delete(x) : MON.sev.add(x); renderMonitor(); });
  const list = MON.alerts.filter(a => MON.sev.has(a.severity)).slice(-200).reverse();
  $('#mAlerts').innerHTML = list.length ? list.map(a => alertHtml(a, true)).join('') : `<div class="empty">${on ? '\u2705 No alerts. Your network looks quiet.' : 'Start monitoring to watch for intruders.'}</div>`;
  bindFilterButtons($('#mAlerts')); bindFilterButtons($('#mConns'));
  bindFilterButtons($('#mInfo'));
  if (DM) { MON.gpRows = DM.packets; renderPkts('gp', DM.packets, null); }
  else if ($('#tab-traffic').classList.contains('active') && !MON.gpBusy) {
    MON.gpBusy = true;
    getJ('/api/packets').then(x => { MON.gpRows = x.packets; renderPkts('gp', x.packets, null); }).catch(() => {}).finally(() => { MON.gpBusy = false; });
  }
}
function monStart() {
  api('/api/monitor/start', {capture: true}).then(r => {
    if (!r.ok) toast(r.error || 'Could not start'); else toast('Monitoring started');
    monPoll(true);
  }).catch(() => toast('HomeNet Scout is not running'));
}
function monStop() { api('/api/monitor/stop', {}).then(() => monPoll(true)); }
function applySnap(s) {
    MON.snap = s;
    if (s.alerts.length) { MON.alerts = MON.alerts.concat(s.alerts).slice(-1500); MON.lastId = s.last_id; }
    const bad = MON.alerts.filter(a => ['critical', 'high', 'medium'].includes(a.severity)).length;
    $('#cMon').textContent = bad || ''; $('#cMon').hidden = !bad;
    $('#livePill').hidden = !s.running;
    const now = s.now;
    G.forEach((n, k) => {
      if (!n.dev) return; const g = nodeEl.get(k); if (!g) return;
      const st = (n.dev.mac && s.devices[n.dev.mac]) || s.devices['ip:' + n.dev.ip];
      g.classList.toggle('active', !!(s.running && st && st.pkt_last && now - st.pkt_last < 90));
      g.classList.toggle('alerting', MON.alerts.some(a => ['critical', 'high', 'medium'].includes(a.severity) && now - a.t < 1800 && ((n.dev.mac && a.mac === n.dev.mac) || (a.ip && a.ip === n.dev.ip && a.kind !== 'monitor'))));
    });
    renderMonitor(); refreshPanelLive();
}
function monPoll() {
  if (!APPMODE) {
    if (DM) { applySnap(DM.snap); $('#livePill').textContent = 'SAMPLE'; $('#livePill').title = 'Sample capture (demo data)'; }
    return;
  }
  clearTimeout(MON.timer);
  getJ('/api/monitor?since=' + MON.lastId).then(applySnap).catch(() => {})
    .finally(() => { MON.timer = setTimeout(monPoll, MON.snap && MON.snap.running ? 2000 : 6000); });
}

/* ---------- device table ---------- */
const COLS = [
  ['risk', 'Risk', d => SEVS.indexOf(d.risk) < 0 ? 9 : SEVS.indexOf(d.risk)],
  ['name', 'Device', d => nameOf(d).toLowerCase()],
  ['ip', 'IP address', d => ipNum(d.ip)],
  ['mac', 'MAC address', d => d.mac || 'zz'],
  ['vendor', 'Manufacturer', d => (d.vendor || 'zz').toLowerCase()],
  ['ports', 'Open ports', d => d.ports.length],
  ['first_seen', 'First seen', d => d.first_seen || ''],
];
let sortKey = 'ip', sortDir = 1;
$('#fCat').innerHTML += CORDER.filter(k => S.by_category[k]).map(k => `<option value="${k}">${CATS[k].icon} ${esc(CATS[k].label)}</option>`).join('');
function renderTable() {
  $('#thead').innerHTML = '<tr>' + COLS.map(([k, l]) => `<th data-k="${k}">${l} <span class="ar">${sortKey === k ? (sortDir > 0 ? '▲' : '▼') : ''}</span></th>`).join('') + '</tr>';
  document.querySelectorAll('#thead th').forEach(th => th.onclick = () => { const k = th.dataset.k; sortDir = sortKey === k ? -sortDir : 1; sortKey = k; renderTable(); });
  const q = $('#q').value.trim().toLowerCase(), fc = $('#fCat').value, fr = $('#fRisk').value;
  const kf = COLS.find(c => c[0] === sortKey)[2];
  const rows = devs.filter(d => {
    if (fc && d.category !== fc) return false;
    if (fr === 'issues' && !issues(d).length) return false;
    if (fr === 'new' && !d.new) return false;
    if (!q) return true;
    return [nameOf(d), d.label, d.model, d.ip, d.mac, d.vendor, d.hostname, d.ports.join(' '), d.services.join(' ')].join(' ').toLowerCase().includes(q);
  }).sort((a, b) => { const x = kf(a), y = kf(b); return (x < y ? -1 : x > y ? 1 : ipNum(a.ip) - ipNum(b.ip)) * sortDir; });
  $('#tCount').textContent = `${rows.length} of ${devs.length} devices`;
  $('#tbody').innerHTML = rows.map(d => { const c = cat(d); return `<tr data-id="${d.id}">
    <td><span class="riskdot" style="color:${SEVC[d.risk]}"><i></i>${d.risk === 'info' ? 'OK' : SEVL[d.risk]}</span></td>
    <td><div class="dev"><div class="ic" style="background:${c.color}22">${c.icon}</div><div><div class="nm">${esc(nameOf(d))}${d.new ? '<span class="tag new">NEW</span>' : ''}${d.is_self ? '<span class="tag">you</span>' : ''}</div><div class="lb">${esc(d.label)}${d.model && d.label.indexOf(d.model) < 0 && nameOf(d).indexOf(d.model) < 0 ? ' &middot; ' + esc(d.model) : ''}</div></div></div></td>
    <td class="mono">${esc(d.ip)}</td>
    <td class="mono">${esc(d.mac || '-')}${d.random_mac ? '<span class="tag">private</span>' : ''}</td>
    <td>${esc(d.vendor || '-')}</td>
    <td class="plist">${d.ports.length ? esc(d.ports.join(', ')) : '-'}</td>
    <td class="muted" style="white-space:nowrap">${fmtDate(d.first_seen)}</td></tr>`; }).join('') || `<tr><td colspan="7" class="muted" style="text-align:center;padding:30px">No devices match.</td></tr>`;
  document.querySelectorAll('#tbody tr[data-id]').forEach(tr => tr.onclick = () => openOnMap(+tr.dataset.id));
}
['q', 'fCat', 'fRisk'].forEach(id => $('#' + id).addEventListener('input', renderTable));
function openOnMap(id, keepTab) { if (!keepTab) showTab('map'); const k = keyOfId(id); select(k); centerOn(k); }

/* ---------- findings ---------- */
const sevOn = new Set(SEVS.filter(s => s !== 'info'));
function renderFindings() {
  const all = devs.flatMap(d => d.findings.map(f => ({f, d}))).sort((a, b) => SEVS.indexOf(a.f.severity) - SEVS.indexOf(b.f.severity) || ipNum(a.d.ip) - ipNum(b.d.ip));
  const cnt = s => all.filter(x => x.f.severity === s).length;
  $('#sevf').innerHTML = SEVS.map(s => `<button class="c-${s} ${sevOn.has(s) ? 'on' : ''}" data-s="${s}">${SEVL[s]} (${cnt(s)})</button>`).join('');
  document.querySelectorAll('#sevf button').forEach(b => b.onclick = () => { const s = b.dataset.s; sevOn.has(s) ? sevOn.delete(s) : sevOn.add(s); renderFindings(); });
  const list = all.filter(x => sevOn.has(x.f.severity));
  $('#flist').innerHTML = list.length ? list.map(({f, d}) => { const c = cat(d); return `<div class="fcard" style="border-left:3px solid ${SEVC[f.severity]}">
     <div class="sv c-${f.severity}">${SEVL[f.severity]}</div>
     <div><h4>${esc(f.title)}</h4><button class="dv" data-id="${d.id}">${c.icon} ${esc(nameOf(d))} &middot; <span class="mono">${esc(d.ip)}</span></button>
     <p>${esc(f.detail)}</p><p class="fix"><b>How to fix:</b> ${esc(f.fix)}</p></div></div>`; }).join('')
    : `<div class="empty">${all.length ? 'No findings at the selected severity levels.' : '✅ No security issues were found on your network.'}</div>`;
  document.querySelectorAll('#flist .dv').forEach(b => b.onclick = () => openOnMap(+b.dataset.id));
}

/* ---------- exports ---------- */
function download(name, text, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], {type})); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); }
const stamp = (D.generated || '').slice(0, 10);
$('#bJson').onclick = () => download(`homenet-scan-${stamp}.json`, JSON.stringify(Object.assign({}, D, {nicknames: nick}), null, 1), 'application/json');
$('#bCsv').onclick = () => {
  const q = v => { let x = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x; return '"' + x.replace(/"/g, '""') + '"'; };
  const head = ['Name', 'Type', 'Category', 'IP', 'MAC', 'Private MAC', 'Manufacturer', 'Hostname', 'Open ports', 'Services', 'Risk', 'Findings', 'First seen', 'New'];
  const rows = devs.map(d => [nameOf(d), d.label, cat(d).label, d.ip, d.mac, d.random_mac ? 'yes' : 'no', d.vendor, d.hostname, d.ports.join(' '), d.services.join('; '), d.risk, d.findings.map(f => f.severity + ': ' + f.title).join('; '), d.first_seen, d.new ? 'yes' : 'no']);
  download(`homenet-devices-${stamp}.csv`, '﻿' + [head].concat(rows).map(r => r.map(q).join(',')).join('\r\n'), 'text/csv');
};
$('#bKnown').onclick = () => {
  const out = {};
  Object.entries(D.known || {}).forEach(([m, n]) => { if (n) out[m] = {name: n}; });
  Object.entries(nick).forEach(([m, n]) => { out[m] = {name: n}; });
  if (!Object.keys(out).length) { alert('Give some devices a nickname first (click a device on the map).'); return; }
  download('known_devices.json', JSON.stringify(out, null, 2), 'application/json');
};

renderPanel(); renderTable(); renderFindings(); applyView();
monShell(); monPoll();
if (APPMODE) $('#bKnown').hidden = true;
})();
</script>
<script nonce="__NONCE__">
/* ---------- app mode: scan button, settings, live progress ---------- */
(function(){
"use strict";
let CFG = {mode: 'static'};
try { CFG = JSON.parse(document.getElementById('app-cfg').textContent) || CFG; } catch (e) {}
const D = JSON.parse(document.getElementById('scan-data').textContent);
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
if (CFG.mode !== 'app') {
  if (!D) { $('#dash').hidden = true; $('#welcome').hidden = false; $('#welcome').innerHTML = '<div class="empty">This report has no scan data.</div>'; }
  return;
}
let lostShown = false;
function showClosed(msg) {
  const o = $('#overlay'); o.hidden = false;
  $('#oTitle').textContent = msg.title; $('#oSub').textContent = '';
  ['oStages', 'oLog'].forEach(id => $('#' + id).innerHTML = '');
  $('#oBar').style.width = '0'; $('#oPct').textContent = ''; $('#oFound').textContent = ''; $('#oTime').textContent = '';
  $('#oRadar').style.visibility = 'hidden';
  $('#oErr').textContent = msg.text; $('#oErr').hidden = false;
  $('#oCancel').hidden = true; $('#oClose').hidden = true;
}
window.hnsLost = function () {
  if (lostShown || window.hnsBusy) return;
  lostShown = true;
  fetch('/api/ping').then(r => r.ok ? r.json() : Promise.reject()).then(() => showClosed({title: 'This page needs to reconnect',
    text: 'HomeNet Scout was restarted, so this page is locked. Switch to the HomeNet Scout window and press Enter to open it again.'}))
    .catch(() => showClosed({title: 'HomeNet Scout was closed',
    text: 'Its window was closed (or Quit was used), so the app stopped. Start it again with: python homenet_scout.py'}));
};
const api = (path, body) => fetch(path, {
  method: body === undefined ? 'GET' : 'POST',
  headers: {'Content-Type': 'application/json', 'X-HNS-Token': CFG.token},
  body: body === undefined ? undefined : JSON.stringify(body)
}).then(r => { if (r.status === 401 || r.status === 403) { window.hnsLost(); throw new Error('locked'); } return r.json(); },
        e => { window.hnsLost(); throw e; });
$('#bSettings').hidden = false; $('#bQuit').hidden = false;
$('#bQuit').onclick = () => {
  window.hnsBusy = true;
  api('/api/quit', {}).catch(() => {}).finally(() => showClosed({title: 'HomeNet Scout has been closed',
    text: 'You can close this tab. To use it again, run: python homenet_scout.py'}));
};
$('#bSettings').onclick = openSettings;
function openSettings() {
  const m = $('#modal'), o = CFG.oui || {};
  m.innerHTML = `<div class="mbox"><div class="mh"><h3>Settings</h3><button class="x" id="mClose" title="Close">&times;</button></div>
   <div class="scancard">
    <div class="setsec"><h4>Manufacturer list</h4>
      <p>${o.status === 'ready' ? '&#x2705; ' + esc(o.source) : 'Not imported yet, so device makers can\'t be named.'}</p>
      <p class="muted" style="font-size:12px">HomeNet Scout never connects to the internet. To name device makers, download the free IEEE public list in your browser (<span class="mono">standards-oui.ieee.org/oui/oui.csv</span>), then import it here once.</p>
      <div style="display:flex;gap:8px;align-items:center;margin-top:8px"><input type="file" id="ouiFile" accept=".csv,.txt" style="font-size:12px;flex:1"><button class="btn sm primary" id="ouiImp">Import</button></div>
      <div id="ouiMsg" class="muted" style="font-size:12px;margin-top:6px"></div></div>
    <div class="setsec"><h4>Your data</h4>
      <p>Everything stays on this computer as plain files in <span class="mono">${esc(CFG.data_dir || '')}</span>: the last scan, device history, nicknames and the alert log. Nothing is sent anywhere and no database is used. Captured packets are kept in memory only.</p>
      <label class="opt sm" style="margin:8px 0"><input type="checkbox" id="delOui"><span>Also delete the manufacturer list</span></label>
      <button class="btn danger" id="delBtn">Delete saved data</button></div>
    <div class="setsec"><h4>Quit</h4><p>Stops scanning and monitoring and closes HomeNet Scout. Closing its window does the same.</p>
      <button class="btn" id="quitBtn">Quit HomeNet Scout</button></div>
   </div></div>`;
  m.hidden = false;
  $('#mClose').onclick = () => m.hidden = true;
  m.onclick = e => { if (e.target === m) m.hidden = true; };
  $('#quitBtn').onclick = () => { m.hidden = true; $('#bQuit').click(); };
  let armed = false;
  $('#delBtn').onclick = () => {
    if (!armed) { armed = true; $('#delBtn').textContent = 'Click again to permanently delete'; return; }
    api('/api/data/delete', {include_oui: $('#delOui').checked}).then(() => location.reload()).catch(() => {});
  };
  $('#ouiImp').onclick = () => {
    const f = $('#ouiFile').files[0], msg = $('#ouiMsg');
    if (!f) { msg.textContent = 'Choose the oui.csv file first.'; return; }
    if (f.size > 12000000) { msg.textContent = 'That file is too large.'; return; }
    msg.textContent = 'Importing...';
    f.text().then(txt => fetch('/api/oui/import', {method: 'POST', headers: {'Content-Type': 'text/csv', 'X-HNS-Token': CFG.token}, body: txt}))
      .then(r => r.json()).then(x => {
        if (x.ok) { CFG.oui = x.oui; msg.innerHTML = '&#x2705; Imported. Run a new scan to see device makers.'; renderOui(CFG.oui); }
        else msg.textContent = x.error || 'Import failed.';
      }).catch(() => { msg.textContent = 'Import failed.'; });
  };
}

$('#bScan').hidden = false;
$('#bScan').onclick = openDialog;
if (D) { $('#bSave').hidden = false; }
else {
  $('#dash').hidden = true;
  ['bCsv', 'bJson', 'bKnown'].forEach(id => $('#' + id).hidden = true);
  $('#bScan').hidden = true;
  renderWelcome();
}

function cardHtml() {
  const n = CFG.network || {};
  return `<div class="scancard">
    ${n.error ? `<div class="err">${esc(n.error)}</div>` : `<div class="netgrid">
      <div><span>This computer</span><b class="mono">${esc(n.ip)}</b></div>
      <div><span>Connection</span><b>${esc(n.iface || '?')}</b></div>
      <div><span>Router</span><b class="mono">${esc(n.gateway || 'not found')}</b></div>
      <div><span>Network to scan</span><input id="sNet" class="mono" value="${esc(n.network || '')}" spellcheck="false" title="You can change this, e.g. 192.168.0.0/23"></div>
    </div>`}
    <label class="opt"><input type="checkbox" id="sPorts" checked><span><b>Check devices for security risks</b><br><small>Tests 45 common service ports on each device (recommended).</small></span></label>
    <label class="opt"><input type="checkbox" id="sFast"><span><b>Quick scan</b><br><small>Shorter waits. Faster, but may miss slow or sleeping devices.</small></span></label>
    <div class="err" id="sErr" hidden></div>
    <button class="btn primary big" id="sGo">Scan network</button>
    <div class="ouist" id="ouiSt"></div>
  </div>`;
}
function bindCard(root) {
  root.querySelector('#sGo').onclick = start;
  const inp = root.querySelector('#sNet');
  if (inp) inp.onkeydown = e => { if (e.key === 'Enter') start(); };
  renderOui(CFG.oui);
}
function renderWelcome() {
  const w = $('#welcome');
  w.hidden = false;
  w.innerHTML = `<div class="hero"><div class="radar"></div><h2>Scan your home network</h2>
    <p>HomeNet Scout finds every device connected to your network, works out what each one is, and checks it for common security risks. A scan takes about a minute.</p></div>` + cardHtml()
    + `<p class="muted" style="text-align:center;font-size:12px;margin-top:14px">Only scan networks you own or have permission to test. HomeNet Scout never tries passwords or changes anything on your devices.</p>`;
  bindCard(w);
}
function openDialog() {
  const m = $('#modal');
  m.innerHTML = `<div class="mbox"><div class="mh"><h3>New scan</h3><button class="x" id="mClose" title="Close">&times;</button></div>${cardHtml()}</div>`;
  m.hidden = false;
  bindCard(m);
  $('#mClose').onclick = () => m.hidden = true;
  m.onclick = e => { if (e.target === m) m.hidden = true; };
}
function renderOui(o) {
  const el = $('#ouiSt');
  if (!el || !o) return;
  if (o.status === 'ready') el.innerHTML = '&#x2705; Manufacturer list ready';
  else {
    el.innerHTML = `Device makers aren't named until you import the manufacturer list. <button id="ouiOpen">How?</button>`;
    $('#ouiOpen').onclick = () => { $('#modal').hidden = true; openSettings(); };
  }
}
async function start() {
  const btn = $('#sGo'), err = $('#sErr');
  err.hidden = true; btn.disabled = true; btn.textContent = 'Starting...';
  const body = {subnet: ($('#sNet') || {}).value || '', ports: $('#sPorts').checked, fast: $('#sFast').checked};
  let r;
  try { r = await api('/api/scan', body); }
  catch (e) { r = {ok: false, error: "HomeNet Scout was closed (its window was closed). Start it again with: python homenet_scout.py"}; }
  if (!r.ok) {
    err.textContent = r.error || 'Could not start the scan.'; err.hidden = false;
    btn.disabled = false; btn.textContent = 'Scan network';
    if (/already running/.test(r.error || '')) showProgress();
    return;
  }
  $('#modal').hidden = true;
  showProgress();
}
function showProgress() {
  $('#overlay').hidden = false;
  $('#oErr').hidden = true; $('#oClose').hidden = true; $('#oCancel').hidden = false;
  $('#oCancel').disabled = false; $('#oCancel').textContent = 'Cancel scan';
  $('#oRadar').style.visibility = 'visible';
  $('#oTitle').textContent = 'Scanning your network...';
  poll();
}
$('#oCancel').onclick = () => { $('#oCancel').disabled = true; $('#oCancel').textContent = 'Stopping...'; api('/api/cancel', {}).catch(() => {}); };
$('#oClose').onclick = () => { $('#overlay').hidden = true; };
async function poll() {
  let s;
  try { s = await api('/api/status'); }
  catch (e) {
    $('#oErr').textContent = "Lost contact with HomeNet Scout. Is its window still open? Start it again with: python homenet_scout.py";
    $('#oErr').hidden = false; $('#oCancel').hidden = true; $('#oClose').hidden = false; $('#oRadar').style.visibility = 'hidden';
    return;
  }
  renderProgress(s);
  if (s.state === 'running') setTimeout(poll, 600);
  else if (s.state === 'done') { $('#oTitle').textContent = 'Scan complete - loading results...'; setTimeout(() => location.reload(), 700); }
  else if (s.state === 'cancelled') { $('#overlay').hidden = true; if (!D) renderWelcome(); }
  else if (s.state === 'error') {
    $('#oTitle').textContent = 'The scan stopped';
    $('#oErr').textContent = s.error || 'Something went wrong.'; $('#oErr').hidden = false;
    $('#oCancel').hidden = true; $('#oClose').hidden = false; $('#oRadar').style.visibility = 'hidden';
  }
}
function renderProgress(s) {
  $('#oBar').style.width = s.percent + '%';
  $('#oPct').textContent = s.percent + '%';
  $('#oFound').textContent = s.found;
  $('#oTime').textContent = Math.round(s.elapsed) + 's';
  $('#oSub').textContent = (CFG.network && CFG.network.network) ? 'Network ' + CFG.network.network : '';
  $('#oStages').innerHTML = s.stages.map((name, i) => {
    const n = i + 1, st = s.state === 'done' || n < s.stage ? 'done' : n === s.stage ? 'cur' : '';
    const cnt = n === s.stage && s.total ? `${s.done} / ${s.total}` : '';
    return `<li class="${st}"><span class="s">${st === 'done' ? '&#x2713;' : ''}</span>${esc(name)}<span class="c">${cnt}</span></li>`;
  }).join('');
  const log = $('#oLog');
  log.textContent = (s.log || []).join('\n');
  log.scrollTop = log.scrollHeight;
}
if (CFG.state === 'running') showProgress();
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
