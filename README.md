# StaySafe — Raspberry Pi LAN Security Monitor

> **Authorized use only.** Run this tool only on networks you own or have explicit written permission to test.

---

## 🧓 Start here — no tech knowledge needed

**Imagine your home Wi-Fi is like a street.**
Every device — your phone, laptop, smart TV, Chromecast — is a house on that street.
Your router is the post office that delivers messages between houses and to the outside world.

**The problem:** Anyone on your street can pretend to *be* the post office and read everyone's letters. A dodgy device can also sneak onto your street without you knowing. Smart devices like Chromecasts quietly send reports about *everything* back to their company — using your internet.

**What StaySafe does:**
- 🔍 **Looks for strangers** — lists every device on your network so you know who's there
- 🚨 **Watches for impostors** — alerts you if any device pretends to be your router
- 🔒 **Locks the gates** — makes the impostor trick nearly impossible to pull off
- 🚫 **Evicts eavesdroppers** — cuts a Chromecast (or any device) off from the network
- 📋 **Writes you a report** — with AI-powered plain-English advice on what to fix

You run it on a cheap **Raspberry Pi** (about £35) that sits next to your router and watches 24/7, like a security guard for your home network.

> **Legal note:** Only use this on your own network or one you have written permission to test.

---

## 📖 Before you begin — what does this actually do?

> **Non-technical summary:** Every device in your home shares one network — your router connects them all. StaySafe sits on that network (on a Raspberry Pi) and watches for anything suspicious: unknown gadgets joining, devices impersonating your router, or smart-home devices silently phoning home. Think of it as a smoke detector, but for your Wi-Fi.

If you want a deeper background before diving in, these plain-English articles are a good starting point:

| Topic | Plain-English resource |
|-------|----------------------|
| How home networks work | [How-To Geek: Home networking explained](https://www.howtogeek.com/180)  |
| What a router does | [Cloudflare: What is a router?](https://www.cloudflare.com/learning/network-layer/what-is-a-router/) |
| IP addresses explained | [Cloudflare: What is an IP address?](https://www.cloudflare.com/learning/dns/glossary/what-is-my-ip-address/) |
| MAC addresses explained | [How-To Geek: What is a MAC address?](https://www.howtogeek.com/764985/what-is-a-mac-address-and-how-does-it-work/) |
| What is a firewall? | [Cloudflare: What is a firewall?](https://www.cloudflare.com/learning/security/what-is-a-firewall/) |
| Man-in-the-middle attacks | [Cloudflare: MITM attack explained](https://www.cloudflare.com/learning/security/threats/man-in-the-middle-attack/) |
| IoT security risks | [NCSC: Smart devices in the home](https://www.ncsc.gov.uk/guidance/smart-devices-in-the-home) |

---

## What this does

StaySafe turns a Raspberry Pi into a **network security monitor** that:

| Capability | Module | Command |
|-----------|--------|---------|
| Discover all devices (5 methods) | `scanner/discovery.py` | `sudo python main.py discover` |
| Discover all devices via ARP only | `scanner/lan_scanner.py` | `sudo python main.py scan` |
| Real-time ARP spoofing / MITM detection | `scanner/arp_monitor.py` | `sudo python main.py monitor` |
| Port + service + vulnerability audit | `scanner/service_scanner.py` | `sudo python main.py audit` |
| Block / isolate suspicious devices (Chromecast) | `defender/device_blocker.py` | `sudo python main.py block --chromecast` |
| Static ARP hardening + kernel hardening | `defender/arp_hardening.py` | `sudo python main.py harden` |
| Generate full Markdown security report | `reporter/report_generator.py` | `sudo python main.py report` |
| AI-powered analysis via GitHub Models | `reporter/ai_analyzer.py` | `sudo python main.py report --ai` |
| Interactive terminal UI | `ui.py` | `sudo python ui.py` |

---

## Quick Start (Raspberry Pi)

> **Not sure what a terminal is?** The "terminal" (also called command line or shell) is a text window where you type commands. On the Pi, open it from the taskbar or press `Ctrl+Alt+T`. Each line starting with `#` is a comment — don't type those. [More info →](https://www.raspberrypi.com/documentation/computers/using_linux.html)

### Option A — Interactive UI (recommended for beginners)

```bash
# 1. Clone and set up
git clone <your-repo> ~/stay_safe
cd ~/stay_safe
sudo bash setup.sh

# 2. Edit config (see the Config section below for what each field means)
nano config.yaml

# 3. Launch the interactive menu — guides you through every action
sudo python ui.py
```

The UI shows the equivalent CLI command next to every action, so you can learn at your own pace and switch to automation when ready.

### Option B — Command line (power users)

```bash
# 1. Clone and set up
git clone <your-repo> ~/stay_safe
cd ~/stay_safe
sudo bash setup.sh

# 2. Edit config
nano config.yaml          # set network CIDR, interface, trusted hosts

# 3. Full auto-discovery with topology map (recommended first run)
sudo python main.py discover --ai

# 4. Harden ARP table (makes spoofing nearly impossible)
sudo python main.py harden

# 5. Continuously monitor for MITM attacks
sudo python main.py monitor     # runs until Ctrl-C

# 6. Block your Chromecast from eavesdropping
sudo python main.py block --chromecast

# 7. Full report with GitHub AI analysis
export GITHUB_TOKEN=ghp_yourtoken
sudo python main.py report --ai
```

---

## Configuration guide — `config.yaml`

Copy `config.yaml.example` to `config.yaml` and fill in these fields:

```yaml
network:     "192.168.1.0/24"   # Your LAN address range (see below)
interface:   "eth0"             # The Pi's network port (eth0 = wired, wlan0 = Wi-Fi)
gateway_ip:  "192.168.1.1"      # Your router's IP address
gateway_mac: ""                 # Fill in after first scan (shown in scan output)
```

### How to find your network CIDR

> **What is a CIDR?** A CIDR (e.g. `192.168.1.0/24`) describes the range of IP addresses on your network. The `/24` means the first 24 bits are fixed — in practice this covers addresses `.1` through `.254`. [Wikipedia: CIDR notation →](https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing)

```bash
# On the Pi:
ip route show          # look for a line like: 192.168.1.0/24 dev eth0
# or
ip addr show eth0      # look for "inet 192.168.1.x/24"

# On Windows: open a command prompt and type:
ipconfig               # look for "Subnet Mask" and "IPv4 Address"

# On macOS:
ifconfig en0           # look for "inet 192.168.x.x netmask 0xffffff00"
```

### How to find your interface name

```bash
ip link show           # lists all interfaces;  eth0=wired  wlan0=Wi-Fi
```

### How to find your router's MAC address

```bash
# After running a scan:
sudo python main.py scan
# The router's entry will say "gateway" in the vendor/hostname column.
# Its MAC is shown in the second column — copy that into gateway_mac in config.yaml.
```

---

## Understanding the Threats

### 1 — ARP Spoofing / Man-in-the-Middle (MITM)

> **Plain-English analogy:** Imagine your street uses house numbers (IP addresses) and everyone knows which letterbox belongs to which number. Now imagine a neighbour prints fake address labels, sticks them on *their* letterbox for every house number, and intercepts everyone's post before redelivering it. That's exactly what ARP spoofing does on your network.

**What is ARP?**
ARP (Address Resolution Protocol) translates IP addresses (e.g. `192.168.1.1`) into MAC addresses (e.g. `aa:bb:cc:dd:ee:ff`) — the hardware ID burned into every network card. When your phone wants to talk to the router, it asks "who has 192.168.1.1?" and the router replies with its MAC address. Your phone caches this and sends packets directly.

The problem: **ARP has no authentication**. Any device can lie. An attacker can shout "I have 192.168.1.1!" and every device on the network will believe it and update their cache. The attacker now sits between you and the router, reading everything.

📚 **Learn more:**
- [Cloudflare: ARP explained](https://www.cloudflare.com/learning/network-layer/what-is-arp/)
- [Wikipedia: ARP spoofing](https://en.wikipedia.org/wiki/ARP_spoofing)
- [OWASP: Man-in-the-middle attack](https://owasp.org/www-community/attacks/Man-in-the-middle_attack)

**How StaySafe defends:**

1. **Static ARP entries** (`sudo python main.py harden`)
   Permanent entries in the kernel's neighbour table are **never overwritten** by unsolicited ARP replies. The attacker's fake packet is silently ignored. [What is the ARP table? →](https://en.wikipedia.org/wiki/ARP_cache)

2. **Live ARP monitoring** (`sudo python main.py monitor`)
   Sniffs all ARP replies. Alerts you the instant any IP's MAC changes vs. the saved baseline. [What is packet sniffing? →](https://www.cloudflare.com/learning/network-layer/what-is-a-packet/)

3. **Kernel sysctl hardening** (applied automatically with `harden`)
   ```
   net.ipv4.conf.all.arp_ignore = 1      # don't respond to ARP for foreign IPs
   net.ipv4.conf.all.arp_announce = 2    # only announce own IPs
   net.ipv4.conf.all.rp_filter = 1       # drop packets from unexpected sources
   net.ipv4.conf.all.accept_redirects = 0 # ignore ICMP redirects (another spoof vector)
   ```
   [Linux sysctl network hardening reference →](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)

---

### 2 — Chromecast as a "Trojan Horse"

> **Plain-English:** A Chromecast sits quietly on your home network and is deliberately designed to receive commands from *any other device on the same network*. It also sends a constant stream of data back to Google. If your network is flat (everything on one Wi-Fi), your Chromecast can hear everything your laptop, phone, and smart speaker are saying to the router.

On a flat (un-segmented) IPv4 LAN, a Chromecast:

- Receives all broadcast/multicast traffic (including mDNS, SSDP, NetBIOS)
- Allows **any device on the same subnet** to cast content to it
- Sends continuous telemetry to Google (usage patterns, device info, nearby Wi-Fi SSIDs)
- Can be used as a pivot point if compromised

📚 **Learn more:**
- [Google: What data does Chromecast collect?](https://support.google.com/chromecast/answer/2998456)
- [Wirecutter: Why put IoT devices on a guest network](https://www.nytimes.com/wirecutter/guides/secure-your-wireless-router/)
- [Wikipedia: Network segmentation](https://en.wikipedia.org/wiki/Network_segmentation)
- [NCSC: Guidance on IoT device security](https://www.ncsc.gov.uk/collection/developers-collection/principles/protect-software-integrity)

**How StaySafe blocks it:**

| Method | What it does | Technical detail |
|--------|-------------|-----------------|
| **iptables** (Layer 3) | Drops all IP packets from the device | [iptables guide →](https://netfilter.org/documentation/HOWTO/packet-filtering-HOWTO.html) |
| **ebtables** (Layer 2) | Drops at Ethernet frame level — catches ARP too | [ebtables man page →](https://linux.die.net/man/8/ebtables) |
| **ARP blackhole** | Maps Chromecast IP → dead MAC so traffic goes nowhere | [ARP poisoning explained →](https://en.wikipedia.org/wiki/ARP_spoofing) |
| **DNS sinkhole** | Routes Google telemetry domains to `0.0.0.0` | [What is a DNS sinkhole? →](https://en.wikipedia.org/wiki/DNS_sinkhole) |
| **Port block** | Blocks Cast ports 8008/8009 | [Google Cast protocol →](https://developers.google.com/cast/docs/overview) |

> **For the strongest defence:** put the Chromecast on a separate Wi-Fi SSID / VLAN using your router's guest network feature and enable "client isolation". The Pi rules above are an additional layer.
>
> [How to set up a guest network →](https://www.howtogeek.com/179089/lock-down-your-wi-fi-network-with-your-routers-wireless-isolation-option/)

---

### 3 — Port scanning and open services

> **Plain-English:** Every program on a computer that wants to accept connections opens a numbered "port" — like a door. Port 80 is typically a web server. Port 22 is SSH (remote access). An audit checks which doors are open on every device on your network and whether any are dangerous.

`sudo python main.py audit` runs [nmap](https://nmap.org/) — the industry-standard port scanner — on every discovered host and flags common vulnerabilities:

| Open service | Why it's risky | Learn more |
|---|---|---|
| Telnet (port 23) | Sends passwords as plain text | [Wikipedia: Telnet](https://en.wikipedia.org/wiki/Telnet) |
| FTP (port 21) | Sends files as plain text | [Wikipedia: FTP](https://en.wikipedia.org/wiki/File_Transfer_Protocol) |
| Redis (port 6379) | No authentication by default | [Redis security docs](https://redis.io/docs/manual/security/) |
| SMB/NetBIOS (445) | Target of ransomware (WannaCry used this) | [CISA: SMB security](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware) |
| RDP (port 3389) | Remote desktop — brute-forced constantly | [CISA: RDP guidance](https://www.cisa.gov/news-events/alerts/2018/10/19/alert-aa18-284a) |
| UPnP (port 1900) | Can be abused to open holes in your router | [Wikipedia: UPnP security](https://en.wikipedia.org/wiki/Universal_Plug_and_Play#Security_issues) |

📚 **Learn more:**
- [nmap official documentation](https://nmap.org/book/man.html)
- [Wikipedia: Port (computer networking)](https://en.wikipedia.org/wiki/Port_(computer_networking))
- [Shodan: What's exposed on the internet](https://www.shodan.io/) *(search engine for open ports — shows what attackers see)*

---

## GitHub AI Integration

StaySafe uses the [GitHub Models API](https://docs.github.com/en/github-models) — the same models powering GitHub Copilot — to analyse scan results.

> **Plain-English:** After scanning your network, StaySafe sends a summary (no passwords, no personal data — just IP addresses, device types, and open ports) to an AI model which then writes a plain-English security report explaining what it found and what you should do about it.

### Setup

1. Go to [https://github.com/settings/tokens](https://github.com/settings/tokens) → **Generate new token (classic)**
   — **no scopes required** for the Models API (leave all checkboxes unchecked)
2. Copy the token (starts with `ghp_`) and keep it private — treat it like a password
3. Export the token:
   ```bash
   export GITHUB_TOKEN=ghp_yourtoken
   # or add to config.yaml:  github_token: "ghp_yourtoken"
   ```
4. Run:
   ```bash
   sudo python main.py report --ai
   # or via the UI:
   sudo python ui.py   # choose option 7
   ```

The AI receives your scan JSON and returns:
- Overall threat level (Low / Medium / High / Critical)
- Top-3 most urgent remediation steps
- ARP/MITM risk assessment
- Per-host analysis for any risky devices
- Long-term hardening recommendations
- One thing you're probably *not* thinking about

📚 **Learn more:**
- [GitHub Models documentation](https://docs.github.com/en/github-models)
- [GitHub token scopes explained](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
- [OpenAI API reference](https://platform.openai.com/docs/api-reference) *(GitHub Models uses the same format)*

---

## Discovery methods explained

`sudo python main.py discover` runs five independent methods and merges the results:

| Method | What it finds | How it works |
|--------|--------------|-------------|
| **ARP sweep** | Every device with an IP address | Sends a broadcast asking "who has this IP?" — every device must reply. [Learn more →](https://en.wikipedia.org/wiki/ARP_cache) |
| **ICMP ping** | Devices that ignore ARP | Sends an ICMP Echo ("ping") and waits for a reply. [Learn more →](https://en.wikipedia.org/wiki/Ping_(networking_utility)) |
| **mDNS / Bonjour** | Apple devices, Chromecasts, Linux (avahi) | Listens for multicast DNS announcements on `224.0.0.251:5353`. [Learn more →](https://en.wikipedia.org/wiki/Multicast_DNS) |
| **SSDP / UPnP** | Smart TVs, routers, printers, IoT | Broadcasts an SSDP M-SEARCH on `239.255.255.250:1900`. [Learn more →](https://en.wikipedia.org/wiki/Simple_Service_Discovery_Protocol) |
| **NetBIOS (NBNS)** | Windows machine names | Queries port 137 for a name status response. [Learn more →](https://en.wikipedia.org/wiki/NetBIOS_over_TCP/IP) |

The result is a topology map printed to the terminal and saved to `reports/topology_<timestamp>.txt`.

---

## All commands reference

> Every command requires root (`sudo`) because they use raw sockets or modify kernel state.

```
sudo python main.py <command> [options]
sudo python ui.py                          ← interactive menu (same commands)
```

| Command | Options | What it does |
|---------|---------|-------------|
| `discover` | `--network`, `--interface`, `--ai` | Full 5-method discovery + topology map |
| `scan` | `--network`, `--interface` | ARP sweep only — fast host list |
| `monitor` | `--interface` | Live ARP watch — runs until Ctrl-C |
| `audit` | `--network`, `--interface` | Deep nmap scan of all hosts |
| `block` | `--chromecast` or `--ip + --mac` | Isolate a device |
| `harden` | *(uses config)* | Static ARP + sysctl hardening |
| `report` | `--network`, `--interface`, `--ai` | Full assessment → Markdown report |

### Common options

| Option | Example | Meaning |
|--------|---------|---------|
| `--network` | `192.168.1.0/24` | The subnet to scan |
| `--interface` | `eth0` | Which network card to use |
| `--ai` | *(flag)* | Include GitHub AI analysis |
| `--config` | `config.yaml` | Path to config file |
| `--output` | `reports/` | Where to save reports |
| `--verbose` | *(flag)* | Show debug log messages |

---

## File structure

```
stay_safe/
├── main.py                    ← CLI entry point  (sudo python main.py <cmd>)
├── ui.py                      ← Interactive terminal UI  (sudo python ui.py)
├── config.yaml.example        ← Copy to config.yaml and fill in your values
├── requirements.txt           ← Python package dependencies
├── setup.sh                   ← One-shot Pi setup script
│
├── scanner/
│   ├── discovery.py           ← 5-method discovery engine (ARP+ICMP+mDNS+SSDP+NetBIOS)
│   ├── lan_scanner.py         ← ARP-based host discovery + OUI vendor lookup
│   ├── arp_monitor.py         ← Live MITM / ARP-spoof detection
│   └── service_scanner.py     ← nmap port/service/vulnerability audit
│
├── defender/
│   ├── arp_hardening.py       ← Static ARP entries + kernel sysctl hardening
│   └── device_blocker.py      ← iptables/ebtables/ARP/DNS device isolation
│
├── reporter/
│   ├── report_generator.py    ← Markdown + JSON report builder
│   ├── topology_drawer.py     ← ASCII network topology map
│   └── ai_analyzer.py         ← GitHub Models API integration
│
├── hardening/
│   └── static_arp.sh          ← Auto-generated reboot restore script
│
├── data/
│   ├── arp_baseline.json      ← Trusted IP→MAC table (auto-built on first scan)
│   └── blocked_devices.json   ← Log of isolated devices
│
├── reports/                   ← Generated reports (topology_*, report_*, audit_*)
└── logs/                      ← Daily log files
```

---

## Hardening checklist

> **What is hardening?** Hardening means changing default settings to make a system harder to attack. Most devices ship with convenience prioritised over security. [NIST guide to hardening →](https://www.nist.gov/cyberframework)

- [ ] `sudo python main.py harden` — static ARP + sysctl applied
- [ ] `sudo python main.py block --chromecast` — Google devices isolated
- [ ] Router admin password changed from factory default *(check your router manual)*
- [ ] Router firmware updated *(usually in router admin panel → Maintenance)*
- [ ] Wi-Fi using **WPA2-AES** or **WPA3** — not TKIP or WEP ([why TKIP/WEP is broken →](https://en.wikipedia.org/wiki/Wired_Equivalent_Privacy#Weakness))
- [ ] **UPnP disabled** on router ([why UPnP is dangerous →](https://en.wikipedia.org/wiki/Universal_Plug_and_Play#Security_issues))
- [ ] Router remote management disabled
- [ ] Chromecast on guest/IoT SSID with **client isolation** enabled
- [ ] SSH key-based auth on Pi — `PasswordAuthentication no` in `/etc/ssh/sshd_config` ([guide →](https://www.raspberrypi.com/documentation/computers/remote-access.html#passwordless-ssh-access))
- [ ] UFW firewall enabled on Pi: `sudo ufw enable` ([ufw guide →](https://help.ubuntu.com/community/UFW))
- [ ] `sudo python main.py monitor` running as a systemd service (see below)
- [ ] Weekly `sudo python main.py report --ai` scheduled via cron (see below)

---

## Run monitor as a systemd service (always-on)

> **What is systemd?** Systemd manages programs that run in the background on Linux. By registering StaySafe as a service, it will start automatically at boot and restart if it crashes. [systemd explained →](https://www.freedesktop.org/wiki/Software/systemd/)

```bash
sudo tee /etc/systemd/system/staysafe-monitor.service <<'EOF'
[Unit]
Description=StaySafe ARP Monitor
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/pi/stay_safe/main.py monitor
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now staysafe-monitor
sudo journalctl -fu staysafe-monitor   # watch live logs
```

---

## Cron: weekly automated report

> **What is cron?** Cron is the Linux task scheduler. It runs commands on a schedule you define. `sudo crontab -e` opens the schedule file for the root user. [Cron explained →](https://en.wikipedia.org/wiki/Cron)

```bash
# Add to root's crontab:  sudo crontab -e
# This runs every Monday at 08:00
0 8 * * 1 GITHUB_TOKEN=ghp_... /usr/bin/python3 /home/pi/stay_safe/main.py report --ai \
    >> /home/pi/stay_safe/logs/cron.log 2>&1
```

The `0 8 * * 1` means: minute=0, hour=8, any day, any month, weekday=1 (Monday).
[Cron syntax visualiser →](https://crontab.guru/)

---

## Troubleshooting

### "Permission denied" or "Operation not permitted"

Raw sockets and iptables require root. Always prefix commands with `sudo`.

```bash
sudo python main.py discover
sudo python ui.py
```

### "No module named scapy" (or other packages)

Re-run the setup script, or install manually:

```bash
sudo pip3 install -r requirements.txt
```

[What is pip? →](https://pip.pypa.io/en/stable/getting-started/)

### "No ARP baseline found"

Run a scan first to build the trusted IP→MAC table:

```bash
sudo python main.py scan
# then retry monitor
sudo python main.py monitor
```

### "nmap not found"

```bash
sudo apt install nmap
```

### The UI doesn't display colours or box-drawing characters

Your terminal may not support Unicode. Try:

```bash
export TERM=xterm-256color
sudo python ui.py
```

Or switch to a modern terminal emulator: [Windows Terminal](https://aka.ms/terminal), [iTerm2](https://iterm2.com/), or the default Raspberry Pi OS terminal.

### "GitHub token required for AI analysis"

```bash
export GITHUB_TOKEN=ghp_yourtoken   # get one at github.com/settings/tokens
sudo python main.py report --ai
```

---

## Limitations & Notes

- **iptables/ebtables rules do not survive reboot** unless you run `sudo systemctl enable staysafe-arp` (created by the `harden` command).
- **ARP hardening only protects the Pi itself.** Other devices on your LAN remain vulnerable to ARP spoofing unless you configure static ARP entries on each of them, or use a managed switch with [Dynamic ARP Inspection (DAI)](https://en.wikipedia.org/wiki/Dynamic_ARP_inspection).
- **Chromecast blocking at Layer 3 only works** when traffic is routed through the Pi. If the Pi is only a monitor (not a gateway), use ebtables + ARP blackhole rules.
- **This tool does not encrypt your network traffic.** Use HTTPS everywhere, a VPN, or TLS for sensitive communications. [What is HTTPS? →](https://www.cloudflare.com/learning/ssl/what-is-https/)

---

## Glossary

| Term | Plain-English meaning | Learn more |
|------|-----------------------|------------|
| **ARP** | A protocol devices use to ask "what is the MAC address for this IP?" | [Cloudflare →](https://www.cloudflare.com/learning/network-layer/what-is-arp/) |
| **CIDR** | A way to write a range of IP addresses, e.g. `192.168.1.0/24` | [Wikipedia →](https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing) |
| **DNS** | Translates human names (google.com) into IP addresses | [Cloudflare →](https://www.cloudflare.com/learning/dns/what-is-dns/) |
| **ebtables** | Linux tool to filter traffic at the Ethernet frame level (Layer 2) | [man page →](https://linux.die.net/man/8/ebtables) |
| **Gateway** | The device that connects your home network to the internet — usually your router | [Wikipedia →](https://en.wikipedia.org/wiki/Default_gateway) |
| **IP address** | A unique number identifying a device on a network, e.g. `192.168.1.10` | [Cloudflare →](https://www.cloudflare.com/learning/dns/glossary/what-is-my-ip-address/) |
| **iptables** | Linux tool to filter and route IP traffic (Layer 3) | [tutorial →](https://netfilter.org/documentation/HOWTO/packet-filtering-HOWTO.html) |
| **LAN** | Local Area Network — all the devices in your home on the same network | [Wikipedia →](https://en.wikipedia.org/wiki/Local_area_network) |
| **MAC address** | A hardware ID burned into every network card, e.g. `aa:bb:cc:dd:ee:ff` | [How-To Geek →](https://www.howtogeek.com/764985/what-is-a-mac-address-and-how-does-it-work/) |
| **mDNS** | Multicast DNS — how Apple/Bonjour/Chromecast devices announce themselves | [Wikipedia →](https://en.wikipedia.org/wiki/Multicast_DNS) |
| **MITM** | Man-in-the-Middle attack — attacker secretly reads/modifies your traffic | [Cloudflare →](https://www.cloudflare.com/learning/security/threats/man-in-the-middle-attack/) |
| **nmap** | Network mapper — industry-standard tool for port scanning | [nmap.org →](https://nmap.org/book/man.html) |
| **OUI** | The first 3 bytes of a MAC address, identifying the manufacturer | [Wireshark OUI lookup →](https://www.wireshark.org/tools/oui-lookup.html) |
| **Port** | A numbered channel on a computer; programs listen on specific ports | [Wikipedia →](https://en.wikipedia.org/wiki/Port_(computer_networking)) |
| **Scapy** | Python library for crafting and sending raw network packets | [Scapy docs →](https://scapy.readthedocs.io/) |
| **SSDP/UPnP** | How smart devices announce themselves and open firewall ports | [Wikipedia →](https://en.wikipedia.org/wiki/Simple_Service_Discovery_Protocol) |
| **SSID** | The name of a Wi-Fi network (what you see when you scan for Wi-Fi) | [Wikipedia →](https://en.wikipedia.org/wiki/Service_set_(802.11_network)#SSID) |
| **sysctl** | Linux interface for reading/writing kernel parameters at runtime | [kernel docs →](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html) |
| **VLAN** | Virtual LAN — logical network separation on the same physical hardware | [Wikipedia →](https://en.wikipedia.org/wiki/VLAN) |

---

*Report generated by StaySafe — authorized use only.*
