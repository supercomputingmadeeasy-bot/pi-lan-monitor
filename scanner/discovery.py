"""
Multi-Method LAN Discovery
━━━━━━━━━━━━━━━━━━━━━━━━━
Combines five independent discovery techniques to build the most complete
picture of every device on your local network.

Phase 1 — Sweep
  • ARP ping sweep      (Layer-2, finds every host that has an IP)
  • ICMP ping sweep     (catches hosts that ignore ARP, e.g. some IoT)

Phase 2 — Enrich (passive listeners + targeted probes)
  • mDNS / Bonjour      (Apple, Chromecast, Linux avahi — port 5353)
  • SSDP / UPnP         (smart TVs, routers, printers — port 1900)
  • NetBIOS (NBNS)      (Windows machine names — port 137)
  • Reverse DNS / PTR   (FQDN from DNS server)

Phase 3 — Classify
  • Vendor OUI lookup   (already in lan_scanner)
  • Service fingerprint (port + protocol clues)
  • Keyword matching    (vendor/hostname/mDNS/UPnP strings → device type)

Authorized use only.  Requires root for ARP + ICMP.
"""

import ipaddress
import logging
import os
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

logger = logging.getLogger(__name__)
console = Console()

# ─────────────────────────────────────────────────────────────────────────────
#  Device-type classification table
#  (keyword in any of: vendor / hostname / mdns_name / upnp_name / netbios_name)
# ─────────────────────────────────────────────────────────────────────────────

_FINGERPRINTS: List[Tuple[str, str, str]] = [
    # keyword            device_type   icon
    ("gateway",          "router",     "🔀"),
    ("router",           "router",     "🔀"),
    ("tp-link",          "router",     "🔀"),
    ("cisco",            "router",     "🔀"),
    ("netgear",          "router",     "🔀"),
    ("asus",             "router",     "🔀"),
    ("fritz",            "router",     "🔀"),
    ("openwrt",          "router",     "🔀"),
    ("ubiquiti",         "router",     "🔀"),
    ("mikrotik",         "router",     "🔀"),
    ("raspberry pi",     "pi",         "🍓"),
    ("raspberrypi",      "pi",         "🍓"),
    ("google",           "iot",        "📺"),
    ("chromecast",       "iot",        "📺"),
    ("amazon",           "iot",        "🔊"),
    ("echo",             "iot",        "🔊"),
    ("ring",             "iot",        "🔊"),
    ("philips hue",      "iot",        "💡"),
    ("lifx",             "iot",        "💡"),
    ("tplink smart",     "iot",        "💡"),
    ("apple",            "phone",      "🍎"),
    ("iphone",           "phone",      "📱"),
    ("ipad",             "tablet",     "📱"),
    ("android",          "phone",      "📱"),
    ("samsung",          "phone",      "📱"),
    ("oneplus",          "phone",      "📱"),
    ("xiaomi",           "phone",      "📱"),
    ("huawei",           "phone",      "📱"),
    ("intel",            "pc",         "💻"),
    ("vmware",           "vm",         "🖥️"),
    ("virtualbox",       "vm",         "🖥️"),
    ("realtek",          "pc",         "💻"),
    ("dell",             "pc",         "💻"),
    ("lenovo",           "pc",         "💻"),
    ("hp",               "printer",    "🖨️"),
    ("canon",            "printer",    "🖨️"),
    ("epson",            "printer",    "🖨️"),
    ("brother",          "printer",    "🖨️"),
    ("hikvision",        "camera",     "📷"),
    ("dahua",            "camera",     "📷"),
    ("reolink",          "camera",     "📷"),
    ("axis",             "camera",     "📷"),
    ("xbox",             "gaming",     "🎮"),
    ("playstation",      "gaming",     "🎮"),
    ("nintendo",         "gaming",     "🎮"),
    ("synology",         "storage",    "💾"),
    ("qnap",             "storage",    "💾"),
    ("nas",              "storage",    "💾"),
    ("windows",          "pc",         "💻"),
    ("ubuntu",           "pc",         "💻"),
    ("debian",           "pc",         "💻"),
    ("fedora",           "pc",         "💻"),
    ("linux",            "pc",         "💻"),
    ("macbook",          "pc",         "💻"),
    ("imac",             "pc",         "💻"),
    ("printer",          "printer",    "🖨️"),
    ("camera",           "camera",     "📷"),
    ("upnp",             "iot",        "📺"),
    ("mediarenderer",    "iot",        "📺"),
    ("mediaserver",      "iot",        "📺"),
    ("switch",           "router",     "🔀"),
    ("access point",     "router",     "🔀"),
    ("wap",              "router",     "🔀"),
]

_RISK_MAP = {
    "router":  "GATEWAY",
    "pi":      "TRUSTED",
    "pc":      "OK",
    "vm":      "OK",
    "phone":   "OK",
    "tablet":  "OK",
    "printer": "OK",
    "storage": "CHECK",
    "iot":     "RISK",
    "camera":  "RISK",
    "gaming":  "OK",
    "unknown": "REVIEW",
}


def classify_device(host: Dict) -> Tuple[str, str]:
    """Return (device_type, icon) by scanning all name/vendor fields."""
    text = " ".join(filter(None, [
        host.get("vendor"),
        host.get("hostname"),
        host.get("mdns_name"),
        host.get("upnp_name"),
        host.get("upnp_type"),
        host.get("netbios_name"),
    ])).lower()

    for keyword, dtype, icon in _FINGERPRINTS:
        if keyword in text:
            return dtype, icon
    return "unknown", "❓"


def _ip_sort_key(ip: str) -> tuple:
    try:
        return tuple(int(p) for p in ip.split("."))
    except Exception:
        return (999, 999, 999, 999)


# ─────────────────────────────────────────────────────────────────────────────
#  Phase 2a: mDNS / Bonjour listener
# ─────────────────────────────────────────────────────────────────────────────

def _mdns_discover(timeout: float = 6.0) -> Dict[str, str]:
    """
    Passively listen for mDNS (RFC 6762) announcements on 224.0.0.251:5353
    and send a DNS-SD service discovery query to trigger responses.

    Returns {ip_str: mdns_name}.
    """
    MCAST_GRP = "224.0.0.251"
    MCAST_PORT = 5353
    results: Dict[str, str] = {}

    # Minimal DNS query: PTR _services._dns-sd._udp.local (type 12)
    _DNS_SD_QUERY = (
        b'\x00\x00'  # Transaction ID
        b'\x00\x00'  # Flags: standard query
        b'\x00\x01'  # QDCOUNT = 1
        b'\x00\x00\x00\x00\x00\x00'
        b'\x09_services\x07_dns-sd\x04_udp\x05local\x00'
        b'\x00\x0c'  # QTYPE  = PTR
        b'\x00\x01'  # QCLASS = IN
    )

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        sock.bind(("", MCAST_PORT))
        mreq = struct.pack("4sL", socket.inet_aton(MCAST_GRP), socket.INADDR_ANY)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.sendto(_DNS_SD_QUERY, (MCAST_GRP, MCAST_PORT))

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if ip not in results:
                    name = _extract_dns_name(data)
                    if name:
                        results[ip] = name
                        logger.debug("mDNS  %s → %s", ip, name)
            except socket.timeout:
                pass
        sock.close()
    except OSError as e:
        logger.debug("mDNS socket error: %s", e)

    return results


def _extract_dns_name(data: bytes) -> Optional[str]:
    """
    Walk the question/answer labels in a raw DNS packet and return the first
    human-readable hostname (skips underscore service labels).
    """
    if len(data) < 12:
        return None
    offset = 12
    labels: List[str] = []
    try:
        while offset < len(data):
            length = data[offset]
            if length == 0:
                break
            if length & 0xC0 == 0xC0:          # compression pointer
                break
            offset += 1
            if offset + length > len(data):
                break
            label = data[offset: offset + length].decode("ascii", errors="ignore")
            if label and not label.startswith("_"):
                labels.append(label)
            offset += length
    except Exception:
        pass
    return ".".join(labels) if labels else None


# ─────────────────────────────────────────────────────────────────────────────
#  Phase 2b: SSDP / UPnP
# ─────────────────────────────────────────────────────────────────────────────

def _ssdp_discover(timeout: float = 6.0) -> Dict[str, Dict]:
    """
    Broadcast an SSDP M-SEARCH and collect HTTP/1.1 200 OK responses.
    Returns {ip_str: {upnp_name, upnp_type, upnp_location}}.
    """
    SSDP_ADDR = "239.255.255.250"
    SSDP_PORT = 1900
    MSEARCH = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 3\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()

    results: Dict[str, Dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)
        sock.settimeout(0.5)
        sock.sendto(MSEARCH, (SSDP_ADDR, SSDP_PORT))

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if ip not in results:
                    text = data.decode("utf-8", errors="ignore")
                    info: Dict = {"upnp_name": "", "upnp_type": "", "upnp_location": ""}
                    for line in text.splitlines():
                        low = line.lower()
                        if low.startswith("server:"):
                            info["upnp_name"] = line.split(":", 1)[1].strip()
                        elif low.startswith("st:") or low.startswith("nt:"):
                            info["upnp_type"] = line.split(":", 1)[1].strip()
                        elif low.startswith("location:"):
                            info["upnp_location"] = line.split(":", 1)[1].strip()
                    results[ip] = info
                    logger.debug("SSDP  %s → %s", ip, info.get("upnp_name"))
            except socket.timeout:
                pass
        sock.close()
    except OSError as e:
        logger.debug("SSDP socket error: %s", e)

    return results


# ─────────────────────────────────────────────────────────────────────────────
#  Phase 2c: NetBIOS Name Service (NBNS)
# ─────────────────────────────────────────────────────────────────────────────

def _nbns_query(ip: str, timeout: float = 1.5) -> Optional[str]:
    """
    Send a NetBIOS Name Status Request (NBSTAT) to port 137.
    Returns the machine's registered NetBIOS name or None.
    """
    # RFC 1002 name status request — query for wildcard "*"
    packet = (
        b'\xab\xcd'   # Transaction ID (arbitrary)
        b'\x00\x00'   # Flags: query
        b'\x00\x01'   # QDCOUNT = 1
        b'\x00\x00\x00\x00\x00\x00'
        b'\x20'                                     # Name length = 32
        b'CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'          # Encoded wildcard "*"
        b'\x00'                                     # Root label
        b'\x00\x21'   # QTYPE  = NBSTAT
        b'\x00\x01'   # QCLASS = IN
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(1024)
        sock.close()
        # Response layout: 12-byte DNS header + RR section
        # Answer data offset = variable; byte 56 = number of names
        if len(data) > 57:
            num_names = data[56]
            for i in range(min(num_names, 10)):
                offset = 57 + i * 18
                if offset + 18 > len(data):
                    break
                raw = data[offset: offset + 15]
                flags = struct.unpack(">H", data[offset + 16: offset + 18])[0]
                name = raw.decode("ascii", errors="ignore").strip()
                if name and not (flags & 0x8000):    # skip group names (workgroups)
                    return name
    except Exception:
        pass
    return None


# ─────────────────────────────────────────────────────────────────────────────
#  Phase 2d: ICMP ping (fallback for hosts that ignore ARP)
# ─────────────────────────────────────────────────────────────────────────────

def _ping_sweep(network: str, known_ips: set, timeout: float = 1.0) -> List[str]:
    """
    Ping every host in *network* that is not already in *known_ips*.
    Returns list of IP strings that replied.  Runs up to 32 pings in parallel.
    """
    try:
        net = ipaddress.IPv4Network(network, strict=False)
    except ValueError:
        return []

    candidates = [
        str(ip) for ip in net.hosts()
        if str(ip) not in known_ips
    ]

    live: List[str] = []
    lock = threading.Lock()

    def _ping(ip: str) -> None:
        try:
            r = subprocess.run(
                ["ping", "-c", "1", "-W", str(max(1, int(timeout))), ip],
                capture_output=True,
                timeout=timeout + 1,
            )
            if r.returncode == 0:
                with lock:
                    live.append(ip)
        except Exception:
            pass

    # Throttle to 32 concurrent threads (enough for /24 in ~8 s)
    sem = threading.Semaphore(32)
    threads = []
    for ip in candidates:
        sem.acquire()
        def _run(i=ip):
            try:
                _ping(i)
            finally:
                sem.release()
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=timeout + 2)

    return live


# ─────────────────────────────────────────────────────────────────────────────
#  Main discovery engine
# ─────────────────────────────────────────────────────────────────────────────

class MultiDiscovery:
    """
    Five-phase LAN discovery engine.

    Usage::

        disco = MultiDiscovery(interface="eth0", network="192.168.1.0/24",
                               gateway_ip="192.168.1.1", config=cfg)
        hosts = disco.discover()
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        network: Optional[str] = None,
        gateway_ip: Optional[str] = None,
        config: Optional[Dict] = None,
    ):
        from scanner.lan_scanner import LANScanner
        self._base = LANScanner(interface=interface, network=network)
        self.interface   = self._base.interface
        self.network     = self._base.network
        self.gateway_ip  = gateway_ip or (config or {}).get("gateway_ip", "")
        self.config      = config or {}

    # ── Public entry point ────────────────────────────────────────────────

    def discover(self, enrich_timeout: float = 6.0) -> List[Dict]:
        """
        Run all discovery phases and return a merged, classified host list.

        Each host dict contains:
          ip, mac, vendor, hostname, device_type, device_icon, risk,
          mdns_name, upnp_name, upnp_type, upnp_location, netbios_name,
          is_gateway, first_seen, last_seen, open_ports
        """
        hosts_by_ip: Dict[str, Dict] = {}

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as prog:

            # ── Phase 1: ARP sweep ─────────────────────────────────────
            t = prog.add_task("Phase 1/3  ARP sweep …", total=5)
            arp_hosts = self._base.scan()
            for h in arp_hosts:
                hosts_by_ip[h["ip"]] = h
            prog.update(t, advance=1, description="Phase 1/3  ARP ✓  — ICMP fallback …")

            # ── Phase 1b: ICMP ping for any missed hosts ───────────────
            known = set(hosts_by_ip.keys())
            new_ips = _ping_sweep(self.network, known, timeout=1.0)
            now = datetime.now().isoformat()
            for ip in new_ips:
                hosts_by_ip[ip] = {
                    "ip": ip, "mac": "", "vendor": "Unknown",
                    "hostname": "", "open_ports": [],
                    "first_seen": now, "last_seen": now,
                    "is_google_device": False,
                    "_ping_only": True,
                }
                logger.debug("ICMP-only host: %s", ip)
            prog.update(t, advance=1,
                        description=f"Phase 1/3  ICMP ✓  (+{len(new_ips)} new) — mDNS …")

            # ── Phase 2a: mDNS ────────────────────────────────────────
            mdns = _mdns_discover(timeout=enrich_timeout)
            for ip, name in mdns.items():
                if ip in hosts_by_ip:
                    hosts_by_ip[ip]["mdns_name"] = name
                    if not hosts_by_ip[ip].get("hostname"):
                        hosts_by_ip[ip]["hostname"] = name
                else:
                    hosts_by_ip[ip] = {
                        "ip": ip, "mac": "", "vendor": "Unknown",
                        "hostname": name, "mdns_name": name,
                        "open_ports": [], "first_seen": now, "last_seen": now,
                        "is_google_device": False,
                    }
            prog.update(t, advance=1,
                        description=f"Phase 2/3  mDNS ✓  ({len(mdns)} names) — SSDP …")

            # ── Phase 2b: SSDP / UPnP ────────────────────────────────
            ssdp = _ssdp_discover(timeout=enrich_timeout)
            for ip, info in ssdp.items():
                if ip in hosts_by_ip:
                    hosts_by_ip[ip].update(info)
                else:
                    hosts_by_ip[ip] = {
                        "ip": ip, "mac": "",
                        "vendor": info.get("upnp_name", "Unknown"),
                        "hostname": "", "open_ports": [],
                        "first_seen": now, "last_seen": now,
                        "is_google_device": False,
                        **info,
                    }
            prog.update(t, advance=1,
                        description=f"Phase 2/3  SSDP ✓  ({len(ssdp)} UPnP) — NetBIOS …")

            # ── Phase 2c: NetBIOS ─────────────────────────────────────
            nb_found = 0
            for ip in list(hosts_by_ip.keys()):
                nbname = _nbns_query(ip)
                if nbname:
                    hosts_by_ip[ip]["netbios_name"] = nbname
                    if not hosts_by_ip[ip].get("hostname"):
                        hosts_by_ip[ip]["hostname"] = nbname
                    nb_found += 1
            prog.update(t, advance=1,
                        description=f"Phase 3/3  NetBIOS ✓  ({nb_found} names) — classifying …")

        # ── Phase 3: Classify all hosts ───────────────────────────────
        hosts: List[Dict] = []
        for ip, host in hosts_by_ip.items():
            dtype, icon = classify_device(host)
            host["device_type"] = dtype
            host["device_icon"] = icon
            # Override gateway
            if self.gateway_ip and ip == self.gateway_ip:
                host["device_type"] = "router"
                host["device_icon"] = "🔀"
                host["is_gateway"]  = True
            else:
                host.setdefault("is_gateway", False)
            host["risk"] = _RISK_MAP.get(host["device_type"], "REVIEW")
            hosts.append(host)

        hosts.sort(key=lambda h: (
            0 if h.get("is_gateway") else 1,
            _ip_sort_key(h["ip"]),
        ))

        total = len(hosts)
        mdns_c = sum(1 for h in hosts if h.get("mdns_name"))
        ssdp_c = sum(1 for h in hosts if h.get("upnp_name"))
        nb_c   = sum(1 for h in hosts if h.get("netbios_name"))

        console.print(
            f"[bold green]Discovery complete — {total} device(s) found[/bold green]  "
            f"[dim](ARP:{len(arp_hosts)}  ICMP+:{len(new_ips)}  "
            f"mDNS:{mdns_c}  SSDP:{ssdp_c}  NetBIOS:{nb_c})[/dim]"
        )
        return hosts
