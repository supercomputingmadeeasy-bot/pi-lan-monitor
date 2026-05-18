#!/usr/bin/env python3
"""
StaySafe — Raspberry Pi LAN Security Monitor

AUTHORIZED USE ONLY.  Run this tool only on networks you own or have
explicit written permission to test.

Usage:
  sudo python main.py scan     --network 192.168.1.0/24
  sudo python main.py monitor  --interface eth0
  sudo python main.py audit    --network 192.168.1.0/24
  sudo python main.py block    --chromecast
  sudo python main.py harden
  sudo python main.py report   --ai
"""

import argparse
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml
from rich.console import Console
from rich.panel import Panel

console = Console()


# ── Config ──────────────────────────────────────────────────────────────────

def load_config(config_path: str) -> dict:
    if not os.path.exists(config_path):
        console.print(
            f"[red]Config file not found: {config_path}[/red]\n"
            "[yellow]Copy config.yaml.example → config.yaml and fill in your network details.[/yellow]"
        )
        sys.exit(1)
    with open(config_path) as f:
        return yaml.safe_load(f) or {}


def setup_logging(log_dir: str) -> None:
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_file = Path(log_dir) / f"staysafe_{datetime.now().strftime('%Y%m%d')}.log"
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler(sys.stdout),
        ],
    )


# ── CLI definition ───────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="StaySafe — LAN Security Monitor for Raspberry Pi",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands
────────
  discover  Full auto-discovery: ARP + ICMP + mDNS + SSDP + NetBIOS → topology map
  scan      Discover all live hosts on the LAN (ARP sweep)
  monitor   Continuously sniff for ARP spoofing / MITM attacks
  audit     Deep port + service + vulnerability scan of all hosts
  block     Isolate a suspicious device (auto-detect Chromecast with --chromecast)
  harden    Add static ARP entries + kernel hardening to prevent spoofing
  report    Full assessment: scan + audit + ARP check + optional AI analysis

Examples
────────
  sudo python main.py discover --ai
  sudo python main.py scan    --network 192.168.1.0/24 --interface eth0
  sudo python main.py monitor --interface eth0
  sudo python main.py audit   --network 192.168.1.0/24
  sudo python main.py block   --chromecast
  sudo python main.py block   --ip 192.168.1.50 --mac dc:a6:32:xx:xx:xx
  sudo python main.py harden
  sudo python main.py report  --ai
        """,
    )
    p.add_argument("command",
        choices=["discover", "scan", "monitor", "audit", "block", "harden", "report"],
        help="Action to perform")
    p.add_argument("--network",    "-n", help="Target CIDR  (e.g. 192.168.1.0/24)")
    p.add_argument("--interface",  "-i", help="Network interface  (e.g. eth0, wlan0)")
    p.add_argument("--mac",        "-m", help="MAC address to block/harden")
    p.add_argument("--ip",                help="IP address to block/harden")
    p.add_argument("--config",     "-c", default="config.yaml", help="Config file (default: config.yaml)")
    p.add_argument("--output",     "-o", default="reports",     help="Report output directory")
    p.add_argument("--ai",    action="store_true", help="Include GitHub AI analysis in report")
    p.add_argument("--chromecast", action="store_true", help="Auto-detect and block all Chromecast devices")
    p.add_argument("--verbose",    action="store_true", help="Verbose logging")
    return p


# ── Command handlers ─────────────────────────────────────────────────────────


def cmd_discover(args, config: dict) -> None:
    """
    Five-phase automated network discovery → human-readable topology map.

    Phases
    ──────
    1. ARP sweep          (Layer-2, fastest, root required)
    2. ICMP ping fallback (catches hosts that ignore ARP)
    3. mDNS / Bonjour     (Apple, Chromecast, avahi devices)
    4. SSDP / UPnP        (smart TVs, routers, printers)
    5. NetBIOS (NBNS)     (Windows machine names)

    Then classifies every device by type and renders a Rich topology tree.
    With --ai it also asks GitHub Models to identify unknown devices and
    produce a concise threat summary.
    """
    from scanner.discovery import MultiDiscovery
    from reporter.topology_drawer import TopologyDrawer

    iface   = args.interface or config.get("interface")
    network = args.network   or config.get("network")
    gw_ip   = config.get("gateway_ip", "")

    console.print(
        Panel(
            "[bold cyan]StaySafe — Automated Network Discovery[/bold cyan]\n"
            "[dim]Running all discovery methods in sequence …[/dim]",
            box=__import__('rich.box', fromlist=['ROUNDED']).ROUNDED,
            style="cyan",
        )
    )

    disco  = MultiDiscovery(
        interface=iface,
        network=network,
        gateway_ip=gw_ip,
        config=config,
    )
    hosts  = disco.discover(enrich_timeout=6.0)

    # Optional AI device classification + threat summary
    ai_summary: Optional[str] = None
    if args.ai:
        token = config.get("github_token") or os.environ.get("GITHUB_TOKEN", "")
        if not token:
            console.print(
                "[red]GitHub token required for AI analysis.[/red]\n"
                "[yellow]Set GITHUB_TOKEN env var or add github_token to config.yaml[/yellow]"
            )
        else:
            from reporter.ai_analyzer import AIAnalyzer
            model    = config.get("ai_model", "gpt-4o-mini")
            analyzer = AIAnalyzer(token=token, model=model)
            console.print("[cyan]Asking AI to classify unknown devices …[/cyan]")
            ai_raw = analyzer.classify_discovery(hosts)

            # Apply AI device-type suggestions back onto hosts
            import json, re
            json_match = re.search(r'```json\s*(\[.*?\])\s*```', ai_raw, re.DOTALL)
            if json_match:
                try:
                    suggestions = json.loads(json_match.group(1))
                    for s in suggestions:
                        ip  = s.get("ip", "")
                        sug = s.get("suggested_type", "")
                        if not sug:
                            continue
                        for h in hosts:
                            if h["ip"] == ip and h.get("device_type") == "unknown":
                                h["device_type"]  = sug
                                h["device_icon"]  = _TYPE_ICON.get(sug, "❓")
                                h["ai_suggested"] = True
                                console.print(
                                    f"  [dim]AI classified {ip} as[/dim] "
                                    f"[bold]{sug}[/bold]  "
                                    f"({s.get('confidence','?')} — {s.get('reason','')})"
                                )
                except json.JSONDecodeError:
                    pass

            # Extract just the threat-summary paragraph for the map footer
            summary_match = re.search(
                r'\*\*Threat Summary\*\*(.*?)(?:\Z|```)',
                ai_raw, re.DOTALL
            )
            if summary_match:
                ai_summary = "**Threat Summary**" + summary_match.group(1).strip()
            else:
                ai_summary = ai_raw.strip()

    drawer = TopologyDrawer(output_dir=args.output)
    drawer.draw(
        hosts=hosts,
        network=disco.network,
        gateway_ip=gw_ip,
        ai_summary=ai_summary,
        save=True,
    )


# Icon lookup for AI suggestions (mirrors scanner/discovery.py)
_TYPE_ICON = {
    "router":  "🔀", "pi":      "🍓", "pc":      "💻", "vm":   "🖥️",
    "phone":   "📱", "tablet":  "📱", "printer": "🖨️", "iot":  "📺",
    "camera":  "📷", "storage": "💾", "gaming":  "🎮", "unknown": "❓",
}

def cmd_scan(args, config: dict) -> None:
    from scanner.lan_scanner import LANScanner
    scanner = LANScanner(
        interface=args.interface or config.get("interface"),
        network=args.network or config.get("network"),
    )
    hosts = scanner.scan()
    scanner.display_results(hosts)
    scanner.save_results(hosts, args.output)

    # Auto-build ARP baseline if first run
    from scanner.arp_monitor import ARPMonitor
    monitor = ARPMonitor(interface=args.interface or config.get("interface"), config=config)
    if not monitor.baseline:
        console.print("[yellow]No ARP baseline found — building one from this scan.[/yellow]")
        monitor.build_baseline_from_hosts(hosts)


def cmd_monitor(args, config: dict) -> None:
    from scanner.arp_monitor import ARPMonitor
    monitor = ARPMonitor(
        interface=args.interface or config.get("interface"),
        config=config,
    )
    if not monitor.baseline:
        console.print(
            "[yellow]No ARP baseline found.  Run  sudo python main.py scan  first "
            "to build the trusted IP→MAC table.[/yellow]"
        )
    console.print(
        "[bold green]ARP monitor started — watching for MITM attacks.[/bold green]\n"
        "[dim]Press Ctrl+C to stop.[/dim]"
    )
    monitor.start()


def cmd_audit(args, config: dict) -> None:
    from scanner.lan_scanner import LANScanner
    from scanner.service_scanner import ServiceScanner
    iface = args.interface or config.get("interface")
    net   = args.network   or config.get("network")
    scanner = LANScanner(interface=iface, network=net)
    hosts   = scanner.scan()
    auditor = ServiceScanner(config=config)
    results = auditor.audit_hosts(hosts)
    auditor.display_results(results)
    auditor.save_results(results, args.output)


def cmd_block(args, config: dict) -> None:
    from defender.device_blocker import DeviceBlocker
    iface   = args.interface or config.get("interface")
    blocker = DeviceBlocker(interface=iface, config=config)

    if args.chromecast:
        from scanner.lan_scanner import LANScanner
        net     = args.network or config.get("network")
        scanner = LANScanner(interface=iface, network=net)
        hosts   = scanner.scan()
        ccs     = blocker.find_chromecasts(hosts)
        if ccs:
            for cc in ccs:
                console.print(
                    f"[bold yellow]Found Google/Chromecast device: "
                    f"{cc['ip']}  {cc['mac']}  ({cc.get('chromecast_reason','')})[/bold yellow]"
                )
                blocker.isolate_device(
                    ip=cc["ip"], mac=cc["mac"],
                    label=cc.get("hostname") or "chromecast",
                )
        else:
            console.print("[green]No Chromecast / Google devices detected on LAN.[/green]")

    elif args.mac:
        if not args.ip:
            console.print("[yellow]Tip: also pass --ip for a more complete block.[/yellow]")
        blocker.isolate_device(ip=args.ip, mac=args.mac, label="manual-block")

    else:
        console.print("[red]Specify --chromecast or --mac (and optionally --ip)[/red]")
        sys.exit(1)


def cmd_harden(args, config: dict) -> None:
    from defender.arp_hardening import ARPHardening
    iface    = args.interface or config.get("interface")
    hardener = ARPHardening(interface=iface, config=config)

    if args.ip and args.mac:
        hardener.add_static_arp(args.ip, args.mac)
    else:
        from scanner.lan_scanner import LANScanner
        net     = args.network or config.get("network")
        scanner = LANScanner(interface=iface, network=net)
        hosts   = scanner.scan()
        trusted = config.get("trusted_hosts", [])
        hardener.harden_network(hosts, trusted)


def cmd_report(args, config: dict) -> None:
    from scanner.lan_scanner import LANScanner
    from scanner.service_scanner import ServiceScanner
    from scanner.arp_monitor import ARPMonitor
    from reporter.report_generator import ReportGenerator

    iface = args.interface or config.get("interface")
    net   = args.network   or config.get("network")

    console.print("[bold cyan]Running full security assessment …[/bold cyan]")

    # 1. Discover hosts
    scanner = LANScanner(interface=iface, network=net)
    hosts   = scanner.scan()

    # 2. Deep audit
    console.print("[cyan]Starting service + vulnerability audit (this may take a few minutes) …[/cyan]")
    auditor = ServiceScanner(config=config)
    audit   = auditor.audit_hosts(hosts)

    # 3. ARP table check
    monitor    = ARPMonitor(interface=iface, config=config)
    arp_status = monitor.check_arp_table()

    report_data = {
        "hosts": hosts,
        "audit": audit,
        "arp_status": arp_status,
        "timestamp": datetime.now().isoformat(),
        "network": net,
    }

    # 4. Optional AI analysis
    if args.ai:
        token = config.get("github_token") or os.environ.get("GITHUB_TOKEN", "")
        if not token:
            console.print(
                "[red]GitHub token required for AI analysis.[/red]\n"
                "[yellow]Set GITHUB_TOKEN env var or add github_token to config.yaml[/yellow]"
            )
        else:
            from reporter.ai_analyzer import AIAnalyzer
            model    = config.get("ai_model", "gpt-4o-mini")
            analyzer = AIAnalyzer(token=token, model=model)
            report_data["ai_analysis"] = analyzer.analyze(report_data)

    # 5. Generate report
    generator   = ReportGenerator(output_dir=args.output)
    report_path = generator.generate(report_data)
    console.print(f"\n[bold green]Report ready: {report_path}[/bold green]")


# ── Entry point ──────────────────────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    # Root check — most operations require raw socket / iptables access
    if os.geteuid() != 0:
        console.print(
            "[bold red]StaySafe requires root privileges.[/bold red]\n"
            "[yellow]Re-run with:  sudo python main.py ...[/yellow]"
        )
        sys.exit(1)

    config = load_config(args.config)
    setup_logging(config.get("log_dir", "logs"))

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    console.print(
        Panel.fit(
            "[bold cyan]StaySafe — LAN Security Monitor[/bold cyan]\n"
            "[dim]Authorized use only — your own networks only[/dim]",
            border_style="cyan",
        )
    )

    dispatch = {
        "discover": cmd_discover,
        "scan":    cmd_scan,
        "monitor": cmd_monitor,
        "audit":   cmd_audit,
        "block":   cmd_block,
        "harden":  cmd_harden,
        "report":  cmd_report,
    }
    dispatch[args.command](args, config)


if __name__ == "__main__":
    main()
