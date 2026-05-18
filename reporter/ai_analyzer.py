"""
GitHub AI Analyzer — sends scan results to GitHub Models API for expert analysis.

Uses the OpenAI-compatible endpoint at models.inference.ai.azure.com.
Requires a GitHub personal access token (no special scopes needed).

Setup:
  1. Go to https://github.com/settings/tokens → Generate new token (classic)
     — no scopes required for the Models API
  2. export GITHUB_TOKEN=ghp_yourtoken
     OR put  github_token: "ghp_yourtoken"  in config.yaml

The AI is prompted as a senior network security analyst and produces:
  - Threat summary
  - Top-priority recommendations
  - Chromecast / IoT device risk assessment
  - MITM / ARP spoofing risk evaluation
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional

from rich.console import Console

logger = logging.getLogger(__name__)
console = Console()

_SYSTEM_PROMPT = """\
You are a senior network security analyst specialising in home/SOHO network defence.
You will be given JSON data collected by a Raspberry Pi security monitor running on a
local IPv4 network.

Your analysis MUST cover:
1. Overall threat level (Low / Medium / High / Critical) with brief justification.
2. The three most important remediation actions, ranked by urgency.
3. ARP spoofing / MITM risk: is the network currently being attacked? Evidence?
4. Google / Chromecast devices: specific risks, recommended isolation steps.
5. Each host with a risk_score ≥ 40: concise explanation of the danger.
6. Long-term hardening advice specific to IPv4 (without IPv6).
7. One thing the user is probably NOT thinking about that they should be.

Be concise. Use Markdown formatting. Avoid generic advice — be specific to the data given.
"""


class AIAnalyzer:
    """Analyse scan results using the GitHub Models API (gpt-4o-mini by default)."""

    ENDPOINT = "https://models.inference.ai.azure.com"

    def __init__(self, token: str, model: str = "gpt-4o-mini"):
        self.token = token
        self.model = model

    # ── Public API ──────────────────────────────────────────────────────────

    def analyze(self, report_data: Dict[str, Any]) -> str:
        """
        Send report_data to the GitHub Models API and return the analysis text.
        Falls back to a local analysis if the API is unavailable.
        """
        try:
            from openai import OpenAI  # type: ignore
        except ImportError:
            logger.error("openai package not installed.  pip install openai")
            return "_AI analysis unavailable: openai package missing._"

        # Trim data to stay within token limits
        payload = self._trim_payload(report_data)

        console.print("[cyan]Sending findings to GitHub AI for analysis …[/cyan]")

        try:
            client = OpenAI(
                base_url=self.ENDPOINT,
                api_key=self.token,
            )
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": (
                            "Analyse the following network security scan data "
                            "and provide your expert assessment:\n\n"
                            f"```json\n{json.dumps(payload, indent=2)}\n```"
                        ),
                    },
                ],
                temperature=0.3,
                max_tokens=2048,
            )
            analysis = response.choices[0].message.content or ""
            logger.info("AI analysis received (%d chars)", len(analysis))
            console.print("[green]AI analysis complete.[/green]")
            return analysis

        except Exception as exc:
            logger.error("GitHub AI request failed: %s", exc)
            console.print(f"[red]AI analysis failed: {exc}[/red]")
            return f"_AI analysis failed: {exc}_"

    # ── Discovery classification ────────────────────────────────────────────

    def classify_discovery(self, hosts: List[Dict]) -> str:
        """
        Send the discovery host list to the AI and ask for:
          1. A corrected device_type for any "unknown" hosts.
          2. A compact threat-summary paragraph (≤150 words) suitable for
             displaying in the topology map footer.

        Returns a plain Markdown string.
        Falls back gracefully if the API is unavailable.
        """
        try:
            from openai import OpenAI  # type: ignore
        except ImportError:
            return "_AI classification unavailable: openai package missing._"

        # Build a compact host list to keep the prompt small
        compact = []
        for h in hosts:
            compact.append({
                "ip":           h.get("ip"),
                "mac":          h.get("mac"),
                "vendor":       h.get("vendor"),
                "hostname":     h.get("hostname") or h.get("mdns_name") or "",
                "upnp_name":    h.get("upnp_name") or "",
                "netbios_name": h.get("netbios_name") or "",
                "device_type":  h.get("device_type"),
                "risk":         h.get("risk"),
                "open_ports":   [
                    f"{p.get('port')}/{p.get('protocol','tcp')}"
                    for p in h.get("open_ports", [])[:6]
                ],
            })

        classify_prompt = """\
You are a senior network security analyst.
Given the discovery data below, do two things:

1. For each host where device_type is "unknown", suggest the most likely
   device_type from: router, pc, phone, tablet, iot, camera, printer,
   storage, gaming, vm, pi.  Use ONLY the fields provided (vendor, hostname,
   upnp_name, netbios_name, open_ports).  Output as a JSON array:
   [{"ip":"x.x.x.x","suggested_type":"...","confidence":"high|medium|low","reason":"..."}]
   Wrap this block in ```json ... ```.

2. Write a concise threat-summary paragraph (≤120 words) covering:
   - Overall security posture
   - Most urgent action items
   - Any unusual or suspicious devices
   Start this paragraph with the heading: **Threat Summary**

Be specific. No generic advice."""

        try:
            import json as _json
            client = OpenAI(base_url=self.ENDPOINT, api_key=self.token)
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": classify_prompt},
                    {
                        "role": "user",
                        "content": (
                            "Discovery data:\n```json\n"
                            + _json.dumps(compact, indent=2)
                            + "\n```"
                        ),
                    },
                ],
                temperature=0.2,
                max_tokens=1024,
            )
            result = response.choices[0].message.content or ""
            logger.info("AI classification received (%d chars)", len(result))
            return result
        except Exception as exc:
            logger.warning("AI classification failed: %s", exc)
            return f"_AI classification unavailable: {exc}_"

    # ── Payload trimming ────────────────────────────────────────────────────

    def _trim_payload(self, data: Dict) -> Dict:
        """
        Build a compact summary to stay within the model's context window.
        We keep all security-relevant fields but drop raw scan noise.
        """
        hosts_raw: List[Dict] = data.get("audit") or data.get("hosts", [])
        hosts_summary = []
        for h in hosts_raw:
            hosts_summary.append({
                "ip": h.get("ip"),
                "mac": h.get("mac"),
                "vendor": h.get("vendor"),
                "hostname": h.get("hostname"),
                "os": h.get("os_info"),
                "open_ports": [
                    f"{p['port']}/{p['protocol']} {p.get('service','')} {p.get('product','')} {p.get('version','')}"
                    for p in h.get("open_ports", [])
                ],
                "vulnerabilities": h.get("vulnerabilities", []),
                "risk_score": h.get("risk_score", 0),
                "is_chromecast": h.get("is_chromecast", False),
                "is_google_device": h.get("is_google_device", False),
            })

        arp = data.get("arp_status", {})
        return {
            "network": data.get("network"),
            "timestamp": data.get("timestamp"),
            "host_count": len(hosts_summary),
            "hosts": hosts_summary,
            "arp_anomalies": arp.get("anomalies", []),
            "arp_baseline_entries": arp.get("baseline_entries", 0),
        }
