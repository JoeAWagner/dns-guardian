#!/usr/bin/env python3
"""
dns_guardian.py — Network Integrity & MITM Detection Tool
Checks for DNS poisoning, ARP spoofing, hosts file tampering,
SSL interception, and traceroute anomalies.

Usage:
    python dns_guardian.py [--domains domain1,domain2] [--no-color] [--json]
"""

import argparse
import hashlib
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import urllib.request
from collections import defaultdict
from datetime import datetime
from typing import Optional

# ---------------------------------------------------------------------------
# Optional: dnspython (pip install dnspython) — enables DNSSEC checks
# ---------------------------------------------------------------------------
try:
    import dns.resolver
    import dns.dnssec
    import dns.query
    import dns.message
    import dns.rdatatype
    import dns.flags
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
TRUSTED_RESOLVERS = {
    "Google Primary":      "8.8.8.8",
    "Google Secondary":    "8.8.4.4",
    "Cloudflare Primary":  "1.1.1.1",
    "Cloudflare Secondary":"1.0.0.1",
    "Quad9":               "9.9.9.9",
    "OpenDNS":             "208.67.222.222",
}

# Domains to check for poisoning.  Mix of high-value targets attackers poison.
DEFAULT_CHECK_DOMAINS = [
    "google.com",
    "cloudflare.com",
    "microsoft.com",
    "github.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "paypal.com",
    "bankofamerica.com",
    "chase.com",
]

# Sites used for TLS cert fingerprint checks (we verify issuer / public key hash)
TLS_CHECK_SITES = [
    ("google.com",     443),
    ("cloudflare.com", 443),
    ("github.com",     443),
    ("microsoft.com",  443),
    ("paypal.com",     443),
]

# Known legitimate root CAs that should sign public-internet certs.
# A cert chain anchored to an org/enterprise CA is a strong SSL-inspection signal.
LEGITIMATE_PUBLIC_ROOT_KEYWORDS = [
    "DigiCert", "Let's Encrypt", "Sectigo", "GlobalSign", "Comodo",
    "Entrust", "GeoTrust", "Thawte", "VeriSign", "Amazon",
    "Baltimore", "Starfield", "Google Trust", "ISRG", "USERTrust",
    "GoDaddy", "Network Solutions", "SwissSign", "QuoVadis",
    "Certum", "D-TRUST", "T-Systems", "Buypass", "HiTrust",
    "Microsoft", "Apple",
]

# RFC 1918 private ranges as (lo, hi) integer tuples — used by ARP and proxy checks
RFC1918_RANGES = [
    (struct.unpack("!I", socket.inet_aton("10.0.0.0"))[0],
     struct.unpack("!I", socket.inet_aton("10.255.255.255"))[0]),
    (struct.unpack("!I", socket.inet_aton("172.16.0.0"))[0],
     struct.unpack("!I", socket.inet_aton("172.31.255.255"))[0]),
    (struct.unpack("!I", socket.inet_aton("192.168.0.0"))[0],
     struct.unpack("!I", socket.inet_aton("192.168.255.255"))[0]),
]

# ---------------------------------------------------------------------------
# Color helpers (ANSI — disabled on Windows unless colorama or Win10+)
# ---------------------------------------------------------------------------
IS_WIN = platform.system() == "Windows"

def _enable_win_ansi():
    """Enable ANSI escape codes on Windows 10+."""
    if IS_WIN:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)

try:
    _enable_win_ansi()
    _ANSI_OK = True
except Exception:
    _ANSI_OK = False

USE_COLOR = True  # toggled by --no-color

def _c(code, text):
    if USE_COLOR and _ANSI_OK:
        return f"\033[{code}m{text}\033[0m"
    return text

def green(t):  return _c("92", t)
def yellow(t): return _c("93", t)
def red(t):    return _c("91", t)
def cyan(t):   return _c("96", t)
def bold(t):   return _c("1",  t)
def dim(t):    return _c("2",  t)

PASS  = lambda: green("[PASS]")
WARN  = lambda: yellow("[WARN]")
FAIL  = lambda: red("[FAIL]")
INFO  = lambda: cyan("[INFO]")

# ---------------------------------------------------------------------------
# Result accumulator
# ---------------------------------------------------------------------------
class Report:
    def __init__(self):
        self.checks = []   # list of dicts: {section, name, status, detail}

    def add(self, section: str, name: str, status: str, detail: str):
        """status: 'pass' | 'warn' | 'fail' | 'info'"""
        self.checks.append({"section": section, "name": name,
                             "status": status, "detail": detail})
        icon = {"pass": PASS(), "warn": WARN(), "fail": FAIL(), "info": INFO()}[status]
        print(f"  {icon} {name}: {detail}")

    def summary(self):
        counts = defaultdict(int)
        for c in self.checks:
            counts[c["status"]] += 1
        return counts

    def to_json(self):
        return json.dumps({"timestamp": datetime.utcnow().isoformat() + "Z",
                           "checks": self.checks}, indent=2)

    def to_html(self, host: str = platform.node()) -> str:
        counts  = self.summary()
        fails   = counts.get("fail", 0)
        warns   = counts.get("warn", 0)
        passes  = counts.get("pass", 0)
        infos   = counts.get("info", 0)
        total   = sum(counts.values())
        ts      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if fails:
            banner_cls, banner_label = "banner-fail", "Issues Detected"
        elif warns:
            banner_cls, banner_label = "banner-warn", "Warnings Found"
        else:
            banner_cls, banner_label = "banner-pass", "All Clear"

        # Group checks by section
        sections: dict[str, list[dict]] = {}
        for c in self.checks:
            sections.setdefault(c["section"], []).append(c)

        STATUS_ICON  = {"pass": "&#10003;", "warn": "&#9651;", "fail": "&#10007;", "info": "&#8505;"}
        STATUS_CLASS = {"pass": "pass",     "warn": "warn",     "fail": "fail",     "info": "info"}

        rows_html = ""
        for section, items in sections.items():
            sec_fails = sum(1 for i in items if i["status"] == "fail")
            sec_warns = sum(1 for i in items if i["status"] == "warn")
            sec_badge = (f'<span class="badge badge-fail">{sec_fails} fail</span>' if sec_fails else "") + \
                        (f'<span class="badge badge-warn">{sec_warns} warn</span>' if sec_warns else "")
            rows_html += f'<tr class="section-header"><td colspan="3">{section}{sec_badge}</td></tr>\n'
            for item in items:
                cls  = STATUS_CLASS[item["status"]]
                icon = STATUS_ICON[item["status"]]
                name = item["name"].replace("<", "&lt;").replace(">", "&gt;")
                detail = item["detail"].replace("<", "&lt;").replace(">", "&gt;")
                rows_html += (
                    f'<tr class="row-{cls}">'
                    f'<td class="status-cell {cls}">{icon}</td>'
                    f'<td class="name-cell">{name}</td>'
                    f'<td class="detail-cell">{detail}</td>'
                    f'</tr>\n'
                )

        # Highlighted issues block (fails + warns only)
        issues = [c for c in self.checks if c["status"] in ("fail", "warn")]
        issues_html = ""
        if issues:
            issues_html = '<h2 class="section-title">Warnings &amp; Issues</h2><table class="results-table">'
            for item in issues:
                cls  = STATUS_CLASS[item["status"]]
                icon = STATUS_ICON[item["status"]]
                name = item["name"].replace("<", "&lt;").replace(">", "&gt;")
                detail = item["detail"].replace("<", "&lt;").replace(">", "&gt;")
                issues_html += (
                    f'<tr class="row-{cls}">'
                    f'<td class="status-cell {cls}">{icon}</td>'
                    f'<td class="name-cell">[{item["section"]}] {name}</td>'
                    f'<td class="detail-cell">{detail}</td>'
                    f'</tr>\n'
                )
            issues_html += "</table>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNS Guardian Report — {ts}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          background: #0f1117; color: #e2e8f0; min-height: 100vh; padding: 2rem 1rem; }}
  .container {{ max-width: 960px; margin: 0 auto; }}

  /* Banner */
  .banner {{ border-radius: 12px; padding: 2rem; margin-bottom: 2rem; text-align: center; }}
  .banner-pass {{ background: linear-gradient(135deg, #064e3b, #065f46); border: 1px solid #10b981; }}
  .banner-warn {{ background: linear-gradient(135deg, #451a03, #78350f); border: 1px solid #f59e0b; }}
  .banner-fail {{ background: linear-gradient(135deg, #450a0a, #7f1d1d); border: 1px solid #ef4444; }}
  .banner h1 {{ font-size: 1.8rem; font-weight: 700; margin-bottom: 0.4rem; }}
  .banner-pass h1 {{ color: #6ee7b7; }}
  .banner-warn h1 {{ color: #fcd34d; }}
  .banner-fail h1 {{ color: #fca5a5; }}
  .banner .meta {{ font-size: 0.85rem; color: #94a3b8; margin-top: 0.5rem; }}

  /* Score pills */
  .score-row {{ display: flex; justify-content: center; gap: 1rem; margin: 1.2rem 0 0.4rem; flex-wrap: wrap; }}
  .pill {{ border-radius: 999px; padding: 0.3rem 1.1rem; font-size: 0.9rem; font-weight: 600; }}
  .pill-pass {{ background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }}
  .pill-warn {{ background: #451a03; color: #fcd34d; border: 1px solid #f59e0b; }}
  .pill-fail {{ background: #450a0a; color: #fca5a5; border: 1px solid #ef4444; }}
  .pill-info {{ background: #1e3a5f; color: #93c5fd; border: 1px solid #3b82f6; }}

  /* Section title */
  .section-title {{ font-size: 1rem; font-weight: 600; color: #94a3b8;
                    text-transform: uppercase; letter-spacing: .08em;
                    margin: 2rem 0 0.6rem; }}

  /* Table */
  .results-table {{ width: 100%; border-collapse: collapse; border-radius: 10px;
                    overflow: hidden; background: #1e2130; margin-bottom: 1rem; }}
  .results-table td {{ padding: 0.55rem 0.8rem; vertical-align: top;
                       border-bottom: 1px solid #2d3348; font-size: 0.88rem; line-height: 1.5; }}
  .results-table tr:last-child td {{ border-bottom: none; }}

  .section-header td {{ background: #161926; color: #94a3b8; font-size: 0.78rem;
                        font-weight: 700; text-transform: uppercase; letter-spacing: .1em;
                        padding: 0.5rem 0.8rem; }}
  .status-cell {{ width: 2rem; text-align: center; font-weight: 700; font-size: 1rem; }}
  .name-cell {{ width: 28%; color: #cbd5e1; font-weight: 500; }}
  .detail-cell {{ color: #94a3b8; }}

  .pass   {{ color: #10b981; }}
  .warn   {{ color: #f59e0b; }}
  .fail   {{ color: #ef4444; }}
  .info   {{ color: #3b82f6; }}

  .row-fail td {{ background: #1f0f0f; }}
  .row-warn td {{ background: #1a1505; }}
  .row-pass td {{ }}
  .row-info td {{ }}

  .row-fail .detail-cell {{ color: #fca5a5; }}
  .row-warn .detail-cell {{ color: #fcd34d; }}

  .badge {{ display: inline-block; border-radius: 999px; font-size: 0.7rem;
            font-weight: 700; padding: 0.1rem 0.5rem; margin-left: 0.5rem; }}
  .badge-fail {{ background: #450a0a; color: #fca5a5; border: 1px solid #ef4444; }}
  .badge-warn {{ background: #451a03; color: #fcd34d; border: 1px solid #f59e0b; }}

  footer {{ text-align: center; color: #475569; font-size: 0.78rem; margin-top: 3rem; }}
</style>
</head>
<body>
<div class="container">

  <div class="banner {banner_cls}">
    <h1>DNS Guardian &mdash; {banner_label}</h1>
    <div class="score-row">
      <span class="pill pill-fail">{fails} failure{"s" if fails != 1 else ""}</span>
      <span class="pill pill-warn">{warns} warning{"s" if warns != 1 else ""}</span>
      <span class="pill pill-pass">{passes} passed</span>
      <span class="pill pill-info">{infos} info</span>
    </div>
    <div class="meta">
      Host: {host} &nbsp;|&nbsp; {ts} &nbsp;|&nbsp;
      Platform: {platform.system()} {platform.release()} &nbsp;|&nbsp;
      {total} total checks
    </div>
  </div>

  {issues_html}

  <h2 class="section-title">All Results</h2>
  <table class="results-table">
    {rows_html}
  </table>

</div>
<footer>Generated by dns_guardian.py</footer>
</body>
</html>"""


# ===========================================================================
# MODULE 1 — DNS Poisoning Detection
# ===========================================================================
def _query_dns_raw(domain: str, server: str, timeout: int = 4) -> list[str]:
    """
    Resolve `domain` A records using `server` via raw UDP (no system resolver).
    Returns sorted list of IP strings, or [] on failure.
    """
    try:
        if HAS_DNSPYTHON:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [server]
            res.lifetime = timeout
            answers = res.resolve(domain, "A")
            return sorted(str(r) for r in answers)
        else:
            # Fallback: subprocess nslookup
            cmd = ["nslookup", domain, server]
            out = subprocess.check_output(cmd, timeout=timeout + 1,
                                          stderr=subprocess.DEVNULL,
                                          text=True)
            ips = re.findall(r"Address:\s*([\d.]+)", out)
            # nslookup includes the server address first; skip it
            ips = [ip for ip in ips if ip != server]
            return sorted(set(ips))
    except Exception:
        return []


def _query_system_resolver(domain: str) -> list[str]:
    """Resolve via the OS default resolver (what apps actually use)."""
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        return sorted(set(r[4][0] for r in results))
    except Exception:
        return []


def check_dns_poisoning(report: Report, domains: list[str]):
    section = "DNS Poisoning"
    print(f"\n{bold('=== DNS Poisoning Check ===')}")
    print(dim(f"  Resolvers: {', '.join(TRUSTED_RESOLVERS.values())} + system"))

    for domain in domains:
        results: dict[str, list[str]] = {}

        # Query each trusted resolver
        for label, ip in TRUSTED_RESOLVERS.items():
            ans = _query_dns_raw(domain, ip)
            if ans:
                results[label] = ans

        # Query system resolver
        sys_ans = _query_system_resolver(domain)
        if sys_ans:
            results["System"] = sys_ans

        if not results:
            report.add(section, domain, "warn", "No resolvers returned answers")
            continue

        # Collect all IPs seen across all resolvers
        all_ips: list[str] = []
        for ips in results.values():
            all_ips.extend(ips)

        # CDN / anycast awareness: reduce each IP to its /15 supernet for comparison.
        # CDNs (Google, Cloudflare, GitHub, Akamai…) return different IPs from the
        # same provider block depending on resolver location.  A /15 comparison groups
        # adjacent /16 blocks (e.g. 142.250.x and 142.251.x are both Google).
        # A truly poisoned answer comes from a completely different provider block.
        def ip_to_16(ip: str) -> str:
            parts = ip.split(".")
            if len(parts) == 4:
                # Mask second octet to /15 (clear lowest bit) to group sibling /16s
                return f"{parts[0]}.{int(parts[1]) & 0xFE}"
            return ip

        majority_prefixes: set[str] = set()
        for ips in results.values():
            for ip in ips:
                majority_prefixes.add(ip_to_16(ip))

        # Build exact-match groups (for detecting truly different networks)
        answer_groups: dict[str, list[str]] = defaultdict(list)
        for resolver_name, ips in results.items():
            key = ",".join(ips)
            answer_groups[key].append(resolver_name)

        # Check if system resolver's IPs are in a completely different /16
        sys_key = ",".join(sys_ans) if sys_ans else ""
        sys_prefixes = {ip_to_16(ip) for ip in sys_ans} if sys_ans else set()
        trusted_prefixes = set()
        for rname, ips in results.items():
            if rname != "System":
                for ip in ips:
                    trusted_prefixes.add(ip_to_16(ip))

        if len(answer_groups) == 1:
            ips = list(results.values())[0]
            report.add(section, domain, "pass",
                       f"All resolvers agree -> {', '.join(ips)}")
        elif sys_ans and not sys_prefixes.intersection(trusted_prefixes):
            # System resolver returned IPs in a completely different /15 block.
            # Before escalating to FAIL, do a quick ASN ownership check — large
            # providers like Microsoft use many disjoint IP ranges (13.x, 20.x,
            # 40.x, 150.x …), so a /15 miss can still be legit.
            asn_info = _get_asn_info(sys_ans[0])
            asn_org  = (asn_info.get("org", "") if asn_info else "").lower()
            expected = EXPECTED_ASN_OWNERS.get(domain, [])
            asn_match = any(owner in asn_org for owner in expected) if expected else False

            if asn_match:
                # Different /15 block but same verified owner — multi-homed CDN
                all_seen = sorted({ip for ips in results.values() for ip in ips})
                report.add(section, domain, "pass",
                           f"CDN/multi-homed: different IP block but ASN confirms "
                           f"'{asn_info.get('org','')}' — "
                           f"system={sys_key}, trusted resolvers also returned "
                           f"{', '.join(all_seen)}")
            else:
                report.add(section, domain, "fail",
                           f"POISONING SUSPECTED: System DNS returned {sys_key} "
                           f"(prefix {sys_prefixes}) with no overlap vs trusted resolvers "
                           f"({trusted_prefixes})"
                           + (f" and ASN '{asn_org}' does not match expected {expected}"
                              if asn_org else "") +
                           ". Flush DNS cache and investigate!")
        elif len(answer_groups) > 1 and sys_ans and sys_prefixes.intersection(trusted_prefixes):
            # Different exact IPs but same /16 network = CDN load balancing
            all_seen = sorted({ip for ips in results.values() for ip in ips})
            report.add(section, domain, "pass",
                       f"CDN/anycast: resolvers returned different nodes but same "
                       f"network ({'/'.join(sys_prefixes & trusted_prefixes)}.x) -> "
                       f"{', '.join(all_seen)}")
        else:
            # Trusted resolvers disagree among themselves (rare; log as info)
            majority_key = max(answer_groups, key=lambda k: len(answer_groups[k]))
            minority_keys = [k for k in answer_groups if k != majority_key]
            for minority_key in minority_keys:
                bad_resolvers = answer_groups[minority_key]
                # Check if it's within the same /16
                min_prefixes = {ip_to_16(ip) for ip in minority_key.split(",")}
                maj_prefixes  = {ip_to_16(ip) for ip in majority_key.split(",")}
                if min_prefixes & maj_prefixes:
                    report.add(section, domain, "pass",
                               f"CDN variation: {', '.join(bad_resolvers)} returned "
                               f"a different node in the same network")
                else:
                    report.add(section, domain, "warn",
                               f"Resolver disagreement (different /16): "
                               f"{', '.join(bad_resolvers)} -> {minority_key} "
                               f"vs majority -> {majority_key}")


def check_dnssec(report: Report, domains: list[str]):
    """Check if domains have DNSSEC and if validation passes."""
    section = "DNSSEC"
    print(f"\n{bold('=== DNSSEC Validation ===')}")

    if not HAS_DNSPYTHON:
        print(dim("  [skipped] Install dnspython for DNSSEC checks: pip install dnspython"))
        return

    for domain in domains[:5]:  # limit to first 5 to keep it quick
        try:
            request = dns.message.make_query(domain, dns.rdatatype.A,
                                             want_dnssec=True)
            response = dns.query.udp(request, "8.8.8.8", timeout=5)

            ad_flag = bool(response.flags & dns.flags.AD)
            has_rrsig = any(rrset.rdtype == dns.rdatatype.RRSIG
                            for rrset in response.answer)

            if ad_flag:
                report.add(section, domain, "pass",
                           "DNSSEC validated (AD flag set by resolver)")
            elif has_rrsig:
                report.add(section, domain, "warn",
                           "DNSSEC signatures present but AD flag not set (partial)")
            else:
                report.add(section, domain, "info",
                           "No DNSSEC signatures — domain may not be signed")
        except Exception as e:
            report.add(section, domain, "warn", f"DNSSEC check failed: {e}")


# ===========================================================================
# MODULE 2 — ARP Spoof Detection
# ===========================================================================
def _get_arp_table_windows() -> list[dict]:
    """Parse `arp -a` on Windows into list of {ip, mac, type}."""
    try:
        out = subprocess.check_output(["arp", "-a"], text=True,
                                      stderr=subprocess.DEVNULL)
        entries = []
        for line in out.splitlines():
            m = re.match(
                r"\s+([\d.]+)\s+([\da-fA-F-]{17})\s+(\w+)", line)
            if m:
                entries.append({
                    "ip":  m.group(1),
                    "mac": m.group(2).replace("-", ":").lower(),
                    "type": m.group(3).lower(),
                })
        return entries
    except Exception:
        return []


def _get_default_gateway_windows() -> Optional[str]:
    """Return the default gateway IP on Windows."""
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
             "Sort-Object RouteMetric | Select-Object -First 1).NextHop"],
            text=True, stderr=subprocess.DEVNULL)
        gw = out.strip()
        return gw if gw else None
    except Exception:
        return None


def check_arp_spoofing(report: Report):
    section = "ARP / Layer-2"
    print(f"\n{bold('=== ARP Spoof Detection ===')}")

    entries = _get_arp_table_windows()
    if not entries:
        report.add(section, "ARP table", "warn", "Could not read ARP table")
        return

    gateway = _get_default_gateway_windows()
    report.add(section, "Default gateway", "info",
               gateway if gateway else "Could not determine")

    # Check 1: Duplicate MACs (same MAC → multiple IPs)
    mac_to_ips: dict[str, list[str]] = defaultdict(list)
    for e in entries:
        # Skip broadcast and multicast MACs
        if e["mac"] in ("ff:ff:ff:ff:ff:ff",) or e["mac"].startswith("01:"):
            continue
        mac_to_ips[e["mac"]].append(e["ip"])

    dup_found = False
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            dup_found = True
            # Flag extra-hard if gateway is one of the IPs
            gw_involved = gateway and gateway in ips
            severity = "fail" if gw_involved else "warn"
            report.add(section, "Duplicate MAC",
                       severity,
                       f"{mac} maps to multiple IPs: {', '.join(ips)}"
                       + (" [GATEWAY INVOLVED — likely ARP spoof!]" if gw_involved else ""))

    if not dup_found:
        report.add(section, "Duplicate MACs", "pass",
                   "No duplicate MAC addresses found in ARP table")

    # Check 2: Gateway MAC is static (static entries can't be spoofed as easily)
    if gateway:
        gw_entry = next((e for e in entries if e["ip"] == gateway), None)
        if gw_entry:
            if gw_entry["type"] == "static":
                report.add(section, "Gateway ARP entry", "pass",
                           f"Gateway {gateway} has a static ARP entry (spoof-resistant)")
            else:
                report.add(section, "Gateway ARP entry", "warn",
                           f"Gateway {gateway} MAC {gw_entry['mac']} is dynamic — "
                           "consider pinning with `arp -s`")
        else:
            report.add(section, "Gateway ARP entry", "info",
                       "Gateway not found in ARP table (not yet contacted)")

    # Check 3: Broadcast/multicast IP → non-broadcast MAC
    for e in entries:
        octets = e["ip"].split(".")
        if len(octets) == 4 and int(octets[3]) == 255:
            if e["mac"] != "ff:ff:ff:ff:ff:ff":
                report.add(section, "Suspicious broadcast", "warn",
                           f"Broadcast IP {e['ip']} has non-broadcast MAC {e['mac']}")


# ===========================================================================
# MODULE 3 — Hosts File Audit
# ===========================================================================
HOSTS_PATH_WIN  = r"C:\Windows\System32\drivers\etc\hosts"
HOSTS_PATH_UNIX = "/etc/hosts"

# Domains an attacker commonly redirects
HIGH_VALUE_DOMAINS = {
    "paypal.com", "bankofamerica.com", "chase.com", "wellsfargo.com",
    "citibank.com", "usbank.com", "google.com", "microsoft.com",
    "apple.com", "icloud.com", "github.com", "gitlab.com",
    "amazon.com", "aws.amazon.com", "facebook.com", "twitter.com",
    "linkedin.com", "dropbox.com", "outlook.com", "office.com",
    "login.microsoftonline.com", "accounts.google.com",
}

SAFE_LOCALHOST_IPS = {"127.0.0.1", "::1", "0.0.0.0"}


def check_hosts_file(report: Report):
    section = "Hosts File"
    print(f"\n{bold('=== Hosts File Audit ===')}")

    path = HOSTS_PATH_WIN if IS_WIN else HOSTS_PATH_UNIX

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except PermissionError:
        report.add(section, "hosts file", "warn",
                   "Permission denied — run as Administrator for full audit")
        return
    except FileNotFoundError:
        report.add(section, "hosts file", "warn", f"Not found at {path}")
        return

    suspicious: list[str] = []
    high_value_hits: list[str] = []
    custom_entries: list[str] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Parse: IP  hostname [hostname ...]
        parts = line.split()
        if len(parts) < 2:
            continue

        ip = parts[0]
        hostnames = parts[1:]

        for host in hostnames:
            # Skip standard localhost entries
            if host in ("localhost", "localhost.localdomain",
                        "ip6-localhost", "ip6-loopback", "broadcasthost"):
                continue
            # Skip Windows internal entries
            if host in ("local", "rhino.acme.com", "x.acme.com"):
                continue

            # Any non-localhost IP mapping to a real hostname = custom entry
            if ip not in SAFE_LOCALHOST_IPS:
                entry = f"{ip} → {host}"
                custom_entries.append(entry)

                # Check if it's redirecting a high-value domain
                root = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host
                if host in HIGH_VALUE_DOMAINS or root in HIGH_VALUE_DOMAINS:
                    high_value_hits.append(entry)
                    suspicious.append(entry)
            else:
                # localhost-mapped entries — flag high-value domain redirects
                root = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host
                if host in HIGH_VALUE_DOMAINS or root in HIGH_VALUE_DOMAINS:
                    entry = f"{ip} → {host}"
                    high_value_hits.append(entry)
                    suspicious.append(f"[loopback block] {entry}")

    if not custom_entries and not suspicious:
        report.add(section, "hosts file", "pass",
                   "No custom entries found — file is clean")
    else:
        for e in custom_entries:
            if e in [h for h in high_value_hits]:
                report.add(section, "HIGH-VALUE redirect", "fail", e)
            else:
                report.add(section, "Custom entry", "warn", e)

        if suspicious:
            report.add(section, "Summary", "fail",
                       f"{len(suspicious)} suspicious redirect(s) found!")
        else:
            report.add(section, "Summary", "warn",
                       f"{len(custom_entries)} custom host(s) — review manually")


# ===========================================================================
# MODULE 4 — TLS Certificate / SSL Interception Check
# ===========================================================================
def _get_cert_info(host: str, port: int, timeout: int = 6) -> Optional[dict]:
    """Connect and return cert info dict."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                parsed = ssock.getpeercert()
                fingerprint_sha256 = hashlib.sha256(cert).hexdigest()
                fingerprint_sha1   = hashlib.sha1(cert).hexdigest()

                # Extract issuer fields
                issuer = {}
                for rdn in parsed.get("issuer", []):
                    for attr, val in rdn:
                        issuer[attr] = val

                subject = {}
                for rdn in parsed.get("subject", []):
                    for attr, val in rdn:
                        subject[attr] = val

                return {
                    "fingerprint_sha256": fingerprint_sha256,
                    "fingerprint_sha1":   fingerprint_sha1,
                    "issuer_cn":   issuer.get("commonName", ""),
                    "issuer_org":  issuer.get("organizationName", ""),
                    "subject_cn":  subject.get("commonName", ""),
                    "not_after":   parsed.get("notAfter", ""),
                    "not_before":  parsed.get("notBefore", ""),
                }
    except ssl.SSLCertVerificationError as e:
        return {"error": f"cert verification failed: {e}"}
    except Exception as e:
        return {"error": str(e)}


def _is_legitimate_public_ca(issuer_cn: str, issuer_org: str) -> bool:
    combined = f"{issuer_cn} {issuer_org}".lower()
    return any(kw.lower() in combined for kw in LEGITIMATE_PUBLIC_ROOT_KEYWORDS)


def check_tls_interception(report: Report):
    section = "TLS / SSL Interception"
    print(f"\n{bold('=== TLS Certificate Integrity ===')}")
    print(dim("  Checking for SSL inspection proxies via issuer analysis..."))

    for host, port in TLS_CHECK_SITES:
        info = _get_cert_info(host, port)
        if not info:
            report.add(section, host, "warn", "No cert info returned")
            continue

        if "error" in info:
            report.add(section, host, "fail",
                       f"TLS error: {info['error']}")
            continue

        issuer_cn  = info["issuer_cn"]
        issuer_org = info["issuer_org"]
        subj_cn    = info["subject_cn"]
        fp_short   = info["fingerprint_sha256"][:16] + "..."

        is_legit = _is_legitimate_public_ca(issuer_cn, issuer_org)

        if not is_legit:
            report.add(section, host, "fail",
                       f"UNEXPECTED ISSUER — '{issuer_org or issuer_cn}' "
                       f"is not a known public CA. Possible SSL interception! "
                       f"SHA256: {fp_short}")
        else:
            report.add(section, host, "pass",
                       f"Legitimate CA: {issuer_org or issuer_cn} | "
                       f"Subject: {subj_cn} | SHA256: {fp_short}")



# ===========================================================================
# MODULE 4b — Transparent Proxy / Via Header Deep-Dive
# ===========================================================================

# Via values that belong to well-known CDNs — not a threat, just infrastructure.
KNOWN_CDN_VIA = {
    "vegur":        "Heroku router",
    "varnish":      "Fastly/Varnish CDN",
    "cloudflare":   "Cloudflare CDN",
    "google":       "Google frontend",
    "envoy":        "Envoy proxy (GCP/AWS service mesh)",
    "nginx":        "nginx (CDN edge)",
    "squid":        "Squid cache (ISP or corporate)",
    "akamai":       "Akamai CDN",
    "haproxy":      "HAProxy load balancer",
    "traefik":      "Traefik proxy",
    "istio":        "Istio service mesh",
    "apache":       "Apache httpd",
}

# Proxy-indicator response headers and what they reveal
PROXY_HEADER_MEANING = {
    "via":              "traffic passed through an intermediary proxy",
    "x-forwarded-for":  "client IP forwarded by proxy (reveals your real IP to servers)",
    "x-real-ip":        "client real IP set by proxy",
    "x-proxy-id":       "proxy identity header",
    "x-bluecoat-via":   "Symantec/Blue Coat proxy (corporate MITM device)",
    "x-squid-error":    "Squid proxy error — Squid is in the path",
    "x-cache":          "CDN or proxy caching layer present",
    "x-cache-hit":      "CDN cache hit indicator",
    "forwarded":        "RFC 7239 forwarded header (proxy/load balancer)",
    "x-forwarded-host": "original host header rewritten by proxy",
    "x-forwarded-proto":"original protocol rewritten by proxy",
    "proxy-agent":      "proxy software identification",
    "x-waf-event":      "Web Application Firewall in the path",
}

# Test URLs — mix of plain HTTP (no CDN stripping) to catch transparent proxies
PROXY_TEST_URLS = [
    ("http://detectportal.firefox.com/success.txt",  "Firefox captive portal"),
    ("http://connectivitycheck.gstatic.com/generate_204", "Google connectivity check"),
    ("http://www.msftconnecttest.com/connecttest.txt",    "Microsoft connectivity check"),
]


def _parse_via_header(via_value: str) -> list[dict]:
    """
    Parse a Via header value into structured hops.
    RFC 7230 format: [ version SP ] received-by [ SP comment ] *( "," ... )
    Examples:
      "1.1 vegur"
      "1.0 fred, 1.1 nowhere.com"
      "HTTP/1.1 proxy.corp.example.com:8080 (BlueCoat)"
    """
    hops = []
    for part in via_value.split(","):
        part = part.strip()
        if not part:
            continue
        # Strip protocol prefix (HTTP/1.1 → 1.1)
        part = re.sub(r"^HTTP/", "", part, flags=re.IGNORECASE)
        tokens = part.split(None, 2)   # [version, received-by, comment?]
        hop = {"raw": part}
        if len(tokens) >= 2:
            hop["version"] = tokens[0]
            hop["host"]    = tokens[1].split(":")[0]  # strip port
            hop["port"]    = tokens[1].split(":")[1] if ":" in tokens[1] else None
            hop["comment"] = tokens[2].strip("() ") if len(tokens) > 2 else None
        else:
            hop["host"] = tokens[0] if tokens else part
        hops.append(hop)
    return hops


def _classify_via_hop(hop: dict) -> tuple[str, str]:
    """
    Returns (severity, explanation) for a single Via hop.
    severity: 'pass' | 'warn' | 'fail'
    """
    host = hop.get("host", "").lower()
    comment = (hop.get("comment") or "").lower()
    combined = f"{host} {comment}"

    # Known CDN / benign infrastructure
    for keyword, name in KNOWN_CDN_VIA.items():
        if keyword in combined:
            return "pass", f"Known CDN/infrastructure: {name}"

    # IP address as Via host = transparent proxy hiding its identity
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host):
        from_private = _is_rfc1918(host)
        if from_private:
            return "warn", f"Private IP proxy ({host}) in path — likely your router or corporate proxy"
        return "fail", f"Unknown public IP ({host}) acting as proxy — possible MITM"

    # Corporate proxy keywords
    corporate_keywords = ["bluecoat", "blue coat", "symantec", "zscaler",
                          "forcepoint", "checkpoint", "cisco", "palo alto",
                          "ironport", "websense", "trend micro", "mcafee",
                          "barracuda", "sonicwall", "netskope", "iboss"]
    for kw in corporate_keywords:
        if kw in combined:
            return "warn", f"Corporate security proxy detected: '{kw}' — SSL inspection likely active"

    # Generic unknown
    return "warn", f"Unrecognized proxy hop '{hop.get('host', '?')}' — identity unknown"


def _is_rfc1918(ip: str) -> bool:
    try:
        n = struct.unpack("!I", socket.inet_aton(ip))[0]
        return any(lo <= n <= hi for lo, hi in RFC1918_RANGES)
    except Exception:
        return False


def _fetch_headers(url: str, timeout: int = 6) -> Optional[dict]:
    """Return lowercased header dict for a URL, or None on failure."""
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (dns-guardian/1.0)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {k.lower(): v for k, v in resp.headers.items()}
    except Exception:
        return None


def check_transparent_proxy(report: Report):
    section = "Proxy / Via Headers"
    print(f"\n{bold('=== Transparent Proxy Detection ===')}")
    print(dim("  Querying multiple endpoints and analyzing proxy headers..."))

    all_via_hops: list[tuple[str, dict]] = []   # (url_label, hop)
    endpoint_results: list[dict] = []

    for url, label in PROXY_TEST_URLS:
        headers = _fetch_headers(url)
        if headers is None:
            print(dim(f"    {label}: no response"))
            continue

        found_proxy_headers = {k: v for k, v in headers.items()
                               if k in PROXY_HEADER_MEANING}

        endpoint_results.append({
            "label": label, "url": url,
            "proxy_headers": found_proxy_headers,
        })

        if found_proxy_headers:
            for hname, hval in found_proxy_headers.items():
                meaning = PROXY_HEADER_MEANING[hname]
                print(dim(f"    [{label}] {hname}: {hval}  ({meaning})"))
                if hname == "via":
                    hops = _parse_via_header(hval)
                    for hop in hops:
                        all_via_hops.append((label, hop))
        else:
            print(dim(f"    [{label}] no proxy headers"))

    # ---- Summarize Via hops ----
    if all_via_hops:
        # Deduplicate by host
        seen_hosts: dict[str, tuple[str, str]] = {}
        for label, hop in all_via_hops:
            host = hop.get("host", hop.get("raw", "?"))
            if host not in seen_hosts:
                severity, explanation = _classify_via_hop(hop)
                seen_hosts[host] = (severity, explanation)

        for host, (severity, explanation) in seen_hosts.items():
            report.add(section, f"Via: {host}", severity, explanation)

        # Check consistency: if different endpoints return different Via chains,
        # that's unusual and could indicate path-dependent interception
        via_chains = []
        for ep in endpoint_results:
            chain = ep["proxy_headers"].get("via", "")
            if chain:
                via_chains.append(chain)
        unique_chains = set(via_chains)
        if len(unique_chains) > 1:
            report.add(section, "Via chain consistency", "warn",
                       f"Different proxy chains seen across endpoints: "
                       + " | ".join(f'"{c}"' for c in unique_chains))
        elif via_chains:
            report.add(section, "Via chain consistency", "pass",
                       "Same proxy chain seen across all endpoints (consistent)")
    else:
        report.add(section, "Via headers", "pass",
                   "No Via headers found on any test endpoint")

    # ---- Other proxy headers ----
    all_other: dict[str, str] = {}
    for ep in endpoint_results:
        for hname, hval in ep["proxy_headers"].items():
            if hname != "via":
                all_other[hname] = hval

    if all_other:
        for hname, hval in all_other.items():
            meaning = PROXY_HEADER_MEANING.get(hname, "proxy indicator")
            # x-forwarded-for leaking your real IP is a privacy issue
            severity = "warn"
            if hname == "x-bluecoat-via":
                severity = "fail"
            if hname == "x-squid-error":
                severity = "warn"
            report.add(section, hname, severity,
                       f'Value: "{hval}" — {meaning}')
    else:
        report.add(section, "Other proxy headers", "pass",
                   "No additional proxy-indicator headers found")

    # ---- X-Cache analysis (CDN vs unknown cache) ----
    for ep in endpoint_results:
        xcache = ep["proxy_headers"].get("x-cache", "")
        if xcache:
            lower = xcache.lower()
            cdn_hit = any(kw in lower for kw in
                          ["hit", "miss", "cloudflare", "varnish", "fastly",
                           "akamai", "nginx", "squid"])
            if cdn_hit:
                report.add(section, "x-cache", "pass",
                           f'CDN cache layer: "{xcache}"')
            else:
                report.add(section, "x-cache", "warn",
                           f'Unrecognized cache header: "{xcache}"')


# ===========================================================================
# MODULE 5 — Traceroute Anomaly Detection
# ===========================================================================

def _is_private_ip(ip: str) -> bool:
    try:
        n = struct.unpack("!I", socket.inet_aton(ip))[0]
        return any(lo <= n <= hi for lo, hi in RFC1918_RANGES)
    except Exception:
        return False


def _run_tracert_windows(target: str, max_hops: int = 20) -> list[dict]:
    """Run tracert and parse output into hop list."""
    try:
        out = subprocess.check_output(
            ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target],
            text=True, stderr=subprocess.DEVNULL, timeout=60)
    except subprocess.TimeoutExpired:
        return []
    except Exception:
        return []

    hops = []
    for line in out.splitlines():
        # Lines look like:  "  1    <1 ms    <1 ms    <1 ms  192.168.1.1"
        # or                "  2     *        *        *     Request timed out."
        m = re.match(
            r"\s*(\d+)\s+"              # hop number
            r"([\d<\*\s]+ms\s+){1,3}"  # RTT columns
            r"([\d.]+|Request timed out\.)\s*$",
            line)
        if not m:
            # Simpler match for IP-only lines
            m2 = re.match(r"\s*(\d+).*?([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})", line)
            if m2:
                hops.append({"hop": int(m2.group(1)), "ip": m2.group(2),
                             "timeout": False})
        else:
            ip = m.group(3).strip()
            if ip == "Request timed out.":
                hops.append({"hop": int(m.group(1)), "ip": "*", "timeout": True})
            else:
                hops.append({"hop": int(m.group(1)), "ip": ip, "timeout": False})

    return hops


def check_traceroute(report: Report):
    section = "Route / Traceroute"
    print(f"\n{bold('=== Traceroute Anomaly Detection ===')}")
    print(dim("  Tracing routes to 8.8.8.8 and 1.1.1.1 (this may take ~30s)..."))

    targets = [("Google DNS", "8.8.8.8"), ("Cloudflare DNS", "1.1.1.1")]

    for label, target in targets:
        hops = _run_tracert_windows(target)
        if not hops:
            report.add(section, label, "warn",
                       f"tracert to {target} returned no data")
            continue

        # Filter out timeouts for analysis
        real_hops = [h for h in hops if not h["timeout"]]

        if not real_hops:
            report.add(section, label, "warn",
                       "All hops timed out — could indicate filtering or ICMP block")
            continue

        # Check 1: Did we reach the target?
        reached = any(h["ip"] == target for h in real_hops)

        # Check 2: Count private hops after hop 3 (your router is fine, extra ones aren't)
        # Hop 1 = your default gateway (expected private)
        # Hop 2+ private = unexpected LAN device in path
        mid_private = [h for h in real_hops
                       if h["hop"] > 2 and _is_private_ip(h["ip"])]

        # Check 3: Abnormally low hop count (< 4 to reach internet = suspicious)
        if reached and len(real_hops) < 4:
            report.add(section, f"{label} hop count", "warn",
                       f"Only {len(real_hops)} hops to reach {target} — "
                       "unusually short, possible local intercept")
        elif reached:
            report.add(section, label, "pass",
                       f"Reached {target} in {len(real_hops)} hops")
        else:
            report.add(section, label, "warn",
                       f"Did not reach {target} in {len(hops)} hops — "
                       "check connectivity or max_hops")

        if mid_private:
            for h in mid_private:
                report.add(section, f"{label} hop {h['hop']}", "warn",
                           f"Private IP {h['ip']} appears at hop {h['hop']} — "
                           "unexpected if beyond your home network")
        else:
            report.add(section, f"{label} routing", "pass",
                       "No unexpected private IPs in route path")

        # Print hop table
        print(dim(f"    Route to {target}:"))
        for h in hops[:15]:
            ip_str = h["ip"] if not h["timeout"] else "*"
            private_flag = " [PRIVATE]" if not h["timeout"] and _is_private_ip(ip_str) else ""
            print(dim(f"      {h['hop']:>2}  {ip_str}{private_flag}"))


# ===========================================================================
# MODULE 6 — Network Adapter / DNS Server Inspection
# ===========================================================================
def check_dns_servers(report: Report):
    """Check what DNS servers Windows is actually configured to use."""
    section = "DNS Configuration"
    print(f"\n{bold('=== DNS Server Configuration ===')}")

    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientServerAddress -AddressFamily IPv4 | "
             "Where-Object {$_.ServerAddresses.Count -gt 0} | "
             "Select-Object InterfaceAlias, ServerAddresses | "
             "Format-List"],
            text=True, stderr=subprocess.DEVNULL, timeout=10)

        # Parse InterfaceAlias / ServerAddresses pairs
        current_iface = None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("InterfaceAlias"):
                current_iface = line.split(":", 1)[-1].strip()
            elif line.startswith("ServerAddresses") and current_iface:
                addrs_raw = line.split(":", 1)[-1].strip()
                # Could be "{8.8.8.8 1.1.1.1}" or "8.8.8.8"
                addrs = re.findall(r"[\d.]+", addrs_raw)
                if not addrs:
                    continue

                trusted_vals = set(TRUSTED_RESOLVERS.values())
                unknown = [a for a in addrs if a not in trusted_vals]

                if unknown:
                    report.add(section, current_iface, "warn",
                               f"DNS servers: {', '.join(addrs)} — "
                               f"{', '.join(unknown)} not in known-trusted list")
                else:
                    report.add(section, current_iface, "pass",
                               f"DNS servers: {', '.join(addrs)} (all trusted)")
                current_iface = None

    except Exception as e:
        report.add(section, "DNS server config", "warn",
                   f"Could not enumerate DNS servers: {e}")

    # Also check if DoH (DNS-over-HTTPS) is enabled
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientDohServerAddress | "
             "Select-Object ServerAddress, DohTemplate, AutoUpgrade | "
             "Format-List"],
            text=True, stderr=subprocess.DEVNULL, timeout=10)
        if "ServerAddress" in out and "DohTemplate" in out:
            report.add(section, "DNS-over-HTTPS", "pass",
                       "DoH is configured (encrypted DNS active)")
        else:
            report.add(section, "DNS-over-HTTPS", "info",
                       "No DoH servers configured — DNS queries sent in plaintext")
    except Exception:
        report.add(section, "DNS-over-HTTPS", "info",
                   "Could not check DoH status")


# ===========================================================================
# MODULE 7 — DNS Cache Audit
# ===========================================================================
def check_dns_cache(report: Report):
    """
    Parse the local Windows DNS resolver cache and flag entries where a
    public domain resolves to a private/loopback IP — a classic poisoning
    artefact that persists in cache even after the upstream record is fixed.
    """
    section = "DNS Cache"
    print(f"\n{bold('=== Local DNS Cache Audit ===')}")

    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientCache | Select-Object Entry, Data, Type | "
             "ConvertTo-Csv -NoTypeInformation"],
            text=True, stderr=subprocess.DEVNULL, timeout=10)
    except Exception as e:
        report.add(section, "DNS cache", "warn", f"Could not read cache: {e}")
        return

    lines = [l.strip().strip('"') for l in out.splitlines() if l.strip()]
    # Skip CSV header
    records = []
    for line in lines[1:]:
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 3:
            records.append({"entry": parts[0], "data": parts[1], "type": parts[2]})

    if not records:
        report.add(section, "DNS cache", "info", "Cache is empty or could not be parsed")
        return

    report.add(section, "Cache size", "info", f"{len(records)} records in local DNS cache")

    suspicious = []
    for r in records:
        entry = r["entry"].lower().rstrip(".")
        data  = r["data"]
        rtype = r["type"]

        if rtype not in ("1", "A"):   # only check A records
            continue
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", data):
            continue

        # Flag public-looking domain resolving to a private/loopback IP
        is_private_result = _is_private_ip(data) or data.startswith("127.")
        looks_public = (
            not entry.endswith(".local") and
            not entry.endswith(".internal") and
            not entry.endswith(".mshome.net") and   # Hyper-V / WSL virtual network
            not entry.endswith(".home.arpa") and
            not entry in ("localhost", "wpad") and
            "." in entry
        )

        if is_private_result and looks_public:
            # Check if it's a known-safe local redirect (e.g. docker)
            docker_safe = entry in ("host.docker.internal", "gateway.docker.internal")
            severity = "info" if docker_safe else "fail"
            suspicious.append((entry, data, severity))
            label = f"[cache] {entry}"
            report.add(section, label, severity,
                       f"Public domain cached to private IP {data}"
                       + (" (Docker — expected)" if docker_safe else
                          " — possible poisoned cache entry!"))

    if not suspicious:
        report.add(section, "Cache integrity", "pass",
                   "No public domains cached to private/loopback IPs")
    else:
        real_poison = [s for s in suspicious if s[2] == "fail"]
        if real_poison:
            report.add(section, "Cache integrity", "fail",
                       f"{len(real_poison)} suspicious cache entry(s) — "
                       "run 'ipconfig /flushdns' and re-check")


# ===========================================================================
# MODULE 8 — WPAD Detection
# ===========================================================================
# WPAD (Web Proxy Auto-Discovery) lets a network advertise a proxy config
# script.  Attackers on the same LAN can serve a rogue wpad.dat to redirect
# all HTTP/S traffic through themselves.
WPAD_REGISTRY_KEYS = [
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
     "AutoConfigURL"),
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
     "AutoConfigURL"),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad",
     "WpadOverride"),
]

def _reg_query(key: str, value: str) -> Optional[str]:
    """Read a single Windows registry value via reg.exe."""
    try:
        out = subprocess.check_output(
            ["reg", "query", key, "/v", value],
            text=True, stderr=subprocess.DEVNULL, timeout=5)
        for line in out.splitlines():
            if value in line:
                parts = line.split(None, 2)
                return parts[2].strip() if len(parts) >= 3 else ""
        return None
    except Exception:
        return None


def check_wpad(report: Report):
    section = "WPAD / Proxy Auto-Config"
    print(f"\n{bold('=== WPAD & Proxy Auto-Config Detection ===')}")

    # 1. Check registry for AutoConfigURL (PAC file location)
    pac_urls: list[str] = []
    for key, val in WPAD_REGISTRY_KEYS:
        result = _reg_query(key, val)
        if result:
            pac_urls.append(result)

    if pac_urls:
        for url in set(pac_urls):
            lower = url.lower()
            # Local/known-safe PAC files
            is_local = lower.startswith("file://") or "127.0.0.1" in lower or "localhost" in lower
            if is_local:
                report.add(section, "AutoConfigURL", "info",
                           f"Local PAC file configured: {url}")
            else:
                report.add(section, "AutoConfigURL", "warn",
                           f"Network PAC file configured: {url} — "
                           "verify this is your expected proxy server")
    else:
        report.add(section, "AutoConfigURL", "pass", "No PAC/WPAD URL configured in registry")

    # 2. Check if WPAD auto-detect is enabled (can be exploited on open networks)
    try:
        wpad_detect = _reg_query(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "AutoDetect")
        if wpad_detect == "1":
            report.add(section, "WPAD auto-detect", "warn",
                       "WPAD auto-detection is enabled — on untrusted networks an "
                       "attacker can serve a rogue wpad.dat via DNS or DHCP option 252. "
                       "Disable in: Settings > Network > Proxy > Auto-detect settings")
        else:
            report.add(section, "WPAD auto-detect", "pass",
                       "WPAD auto-detection is disabled")
    except Exception:
        report.add(section, "WPAD auto-detect", "info", "Could not determine WPAD auto-detect state")

    # 3. Try to resolve wpad.<localdomain> — a rogue WPAD responder would answer this
    print(dim("  Checking if wpad hostname resolves on your network..."))
    try:
        wpad_ip = socket.gethostbyname("wpad")
        if wpad_ip:
            is_priv = _is_private_ip(wpad_ip)
            severity = "warn" if is_priv else "fail"
            report.add(section, "wpad hostname", severity,
                       f"'wpad' resolves to {wpad_ip} — "
                       + ("a device on your LAN is serving WPAD. Verify it's your router/IT proxy."
                          if is_priv else
                          "resolves to a public IP — highly suspicious, investigate immediately!"))
    except socket.gaierror:
        report.add(section, "wpad hostname", "pass",
                   "'wpad' does not resolve — no WPAD server reachable")
    except Exception as e:
        report.add(section, "wpad hostname", "info", f"WPAD hostname check failed: {e}")


# ===========================================================================
# MODULE 9 — Windows System Proxy Settings
# ===========================================================================
def check_windows_proxy(report: Report):
    """
    Inspect WinHTTP system proxy and IE/WinINET user proxy settings.
    A proxy silently configured here routes all system traffic through it.
    """
    section = "System Proxy Settings"
    print(f"\n{bold('=== Windows System Proxy Settings ===')}")

    # 1. WinHTTP system-wide proxy (used by Windows Update, many system services)
    try:
        out = subprocess.check_output(
            ["netsh", "winhttp", "show", "proxy"],
            text=True, stderr=subprocess.DEVNULL, timeout=8)
        if "Direct access" in out or "no proxy server" in out.lower():
            report.add(section, "WinHTTP proxy", "pass",
                       "WinHTTP: Direct access (no system proxy configured)")
        else:
            # Extract proxy line
            proxy_line = next((l.strip() for l in out.splitlines()
                               if "Proxy Server" in l or "proxy" in l.lower()), out.strip())
            report.add(section, "WinHTTP proxy", "warn",
                       f"WinHTTP system proxy is set: {proxy_line} — "
                       "all system HTTP traffic routes through this address")
    except Exception as e:
        report.add(section, "WinHTTP proxy", "info", f"Could not check WinHTTP proxy: {e}")

    # 2. WinINET / IE user proxy (used by browsers, many apps)
    proxy_server = _reg_query(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyServer")
    proxy_enable = _reg_query(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyEnable")

    if proxy_enable == "0x1" or proxy_enable == "1":
        if proxy_server:
            # Check if it's a known local proxy port (Fiddler, Charles, etc.)
            local_debug_proxies = ["127.0.0.1", "localhost", "::1"]
            is_local = any(p in proxy_server for p in local_debug_proxies)
            severity = "info" if is_local else "warn"
            report.add(section, "WinINET proxy", severity,
                       f"User proxy enabled: {proxy_server}"
                       + (" (local debug proxy — Fiddler/Charles?)" if is_local else
                          " — verify this is intentional"))
        else:
            report.add(section, "WinINET proxy", "warn",
                       "Proxy is enabled but no server address found — check IE/system proxy settings")
    else:
        report.add(section, "WinINET proxy", "pass",
                   "No user-level proxy configured in WinINET settings")

    # 3. Check for proxy bypass list (unusual entries can be a red flag)
    bypass = _reg_query(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyOverride")
    if bypass and bypass not in ("<local>", "<-loopback>", "<local>;<-loopback>"):
        report.add(section, "Proxy bypass list", "info",
                   f"Custom proxy bypass list: {bypass}")


# ===========================================================================
# MODULE 10 — Routing Table Anomaly Detection
# ===========================================================================
def check_routing_table(report: Report):
    """
    Inspect the IPv4 routing table for:
    - Multiple default (0.0.0.0) routes (split-tunnel or route injection)
    - Default route pointing to an unexpected gateway
    - Suspicious host routes (/32) to known DNS/CDN IPs (traffic hijack)
    """
    section = "Routing Table"
    print(f"\n{bold('=== Routing Table Anomaly Detection ===')}")

    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetRoute -AddressFamily IPv4 | "
             "Select-Object DestinationPrefix, NextHop, RouteMetric, InterfaceAlias | "
             "ConvertTo-Csv -NoTypeInformation"],
            text=True, stderr=subprocess.DEVNULL, timeout=10)
    except Exception as e:
        report.add(section, "Routing table", "warn", f"Could not read routing table: {e}")
        return

    routes = []
    for line in out.splitlines()[1:]:
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 4:
            routes.append({
                "dest":    parts[0],
                "nexthop": parts[1],
                "metric":  parts[2],
                "iface":   parts[3],
            })

    if not routes:
        report.add(section, "Routing table", "warn", "No routes found")
        return

    # Check 1: Multiple default routes
    default_routes = [r for r in routes if r["dest"] == "0.0.0.0/0"]
    real_defaults   = [r for r in default_routes if r["nexthop"] not in ("0.0.0.0", "")]

    if len(real_defaults) > 1:
        gateways = [f"{r['nexthop']} ({r['iface']})" for r in real_defaults]
        report.add(section, "Default routes", "warn",
                   f"Multiple default routes detected: {', '.join(gateways)} — "
                   "normal for VPN/multi-homed; suspicious if unexpected")
    elif real_defaults:
        gw = real_defaults[0]
        report.add(section, "Default route", "pass",
                   f"Single default route: {gw['nexthop']} via {gw['iface']}")
    else:
        report.add(section, "Default route", "warn", "No active default route found")

    # Check 2: Host routes (/32) to well-known public DNS IPs
    # Legitimate if VPN split-tunnel; suspicious if unexpected
    dns_ips = set(TRUSTED_RESOLVERS.values())
    host_routes_to_dns = [r for r in routes
                          if r["dest"].endswith("/32") and
                          r["dest"].split("/")[0] in dns_ips]
    if host_routes_to_dns:
        for r in host_routes_to_dns:
            report.add(section, f"Host route to {r['dest']}", "info",
                       f"Specific /32 route to DNS server via {r['nexthop']} ({r['iface']}) — "
                       "expected if VPN split-tunnel is active")
    else:
        report.add(section, "DNS host routes", "pass",
                   "No unexpected /32 host routes to known DNS servers")

    # Check 3: Routes pointing to unexpected public-IP next-hops from a LAN interface
    # (a route with a public-IP gateway on an adapter that should be LAN-only is odd)
    for r in routes:
        nh = r["nexthop"]
        if not nh or nh in ("0.0.0.0", ""):
            continue
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", nh):
            continue
        # If this nexthop is a public IP but the interface name looks like a LAN adapter
        iface_lower = r["iface"].lower()
        lan_iface = any(kw in iface_lower for kw in
                        ["ethernet", "wi-fi", "wireless", "local area"])
        if lan_iface and not _is_private_ip(nh) and not nh.startswith("127."):
            report.add(section, f"Suspicious nexthop on {r['iface']}", "warn",
                       f"Route {r['dest']} has public-IP gateway {nh} on a LAN adapter — "
                       "investigate if this is unexpected")


# ===========================================================================
# MODULE 11 — ASN / Ownership Verification
# ===========================================================================
# Verify that IPs returned for key domains actually belong to the expected
# organisation.  Uses ipinfo.io (free, no key required for basic lookups).
# Maps domain -> acceptable ASN org substrings (owner + known CDN providers).
# Include both direct owner AND CDN providers the domain routes through,
# so legitimate CDN IPs don't trigger false positives.
# Verified 2026-05-09:
#   paypal.com       -> Fastly (AS54113) + Cloudflare (AS13335) for DDoS/CDN
#   bankofamerica.com -> AWS (AS16509) for hosting
#   github.com       -> GitHub own AS (AS36459), owned by Microsoft
EXPECTED_ASN_OWNERS = {
    "google.com":        ["google", "alphabet"],
    "cloudflare.com":    ["cloudflare"],
    "github.com":        ["github", "microsoft"],
    "microsoft.com":     ["microsoft"],
    "apple.com":         ["apple"],
    "amazon.com":        ["amazon", "aws"],
    "facebook.com":      ["facebook", "meta"],
    "paypal.com":        ["paypal", "fastly", "cloudflare", "akamai"],
    "bankofamerica.com": ["bank of america", "bofa", "amazon", "aws", "akamai"],
    "chase.com":         ["jpmorgan", "chase", "amazon", "aws", "akamai"],
}


def _get_asn_info(ip: str, timeout: int = 5) -> Optional[dict]:
    """Query ipinfo.io for ASN / org data for an IP."""
    try:
        req = urllib.request.Request(
            f"https://ipinfo.io/{ip}/json",
            headers={"User-Agent": "dns-guardian/1.0",
                     "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def check_asn_ownership(report: Report, domains: list[str]):
    """
    Resolve each domain via the system resolver, then look up the ASN/org
    of the returned IP and confirm it matches the expected owner.
    A mismatch means traffic for that domain is being served from an
    unexpected network — a strong hijacking indicator.
    """
    section = "ASN / IP Ownership"
    print(f"\n{bold('=== ASN Ownership Verification ===')}")
    print(dim("  Checking IP ownership via ipinfo.io (requires internet)..."))

    checked_ips: dict[str, dict] = {}   # cache IP -> asn info to avoid duplicate lookups

    for domain in domains:
        if domain not in EXPECTED_ASN_OWNERS:
            continue

        expected_owners = EXPECTED_ASN_OWNERS[domain]
        ips = _query_system_resolver(domain)
        if not ips:
            report.add(section, domain, "warn", "Could not resolve domain")
            continue

        # Check one representative IP (first one)
        ip = ips[0]
        if ip not in checked_ips:
            checked_ips[ip] = _get_asn_info(ip) or {}

        info = checked_ips[ip]
        if not info or "org" not in info:
            report.add(section, domain, "info",
                       f"Could not retrieve ASN info for {ip}")
            continue

        org  = info.get("org", "")       # e.g. "AS15169 Google LLC"
        city = info.get("city", "")
        country = info.get("country", "")
        org_lower = org.lower()

        match = any(owner in org_lower for owner in expected_owners)

        if match:
            report.add(section, domain, "pass",
                       f"{ip} -> {org} [{city}, {country}] — owner verified")
        else:
            report.add(section, domain, "fail",
                       f"OWNERSHIP MISMATCH: {ip} belongs to '{org}' "
                       f"but expected one of {expected_owners} — "
                       "possible BGP hijack or DNS poisoning!")


# ===========================================================================
# MAIN
# ===========================================================================
def print_banner():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(bold(cyan(
        "\n+------------------------------------------------------+\n"
        "|       DNS Guardian -- Network Integrity Tool         |\n"
        "|  Detects: DNS poisoning | ARP spoofing | MITM | more|\n"
        "+------------------------------------------------------+"
    )))
    print(dim(f"  Started:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"))
    print(dim(f"  Platform:  {platform.system()} {platform.release()}"))
    print(dim(f"  dnspython: {'available' if HAS_DNSPYTHON else 'not installed (pip install dnspython)'}"))


def print_summary(report: Report):
    counts = report.summary()
    total  = sum(counts.values())
    fails  = counts.get("fail", 0)
    warns  = counts.get("warn", 0)
    passes = counts.get("pass", 0)

    print(f"\n{bold('=== Summary ===')}")
    print(f"  Total checks: {total}")
    print(f"  {green(str(passes) + ' passed')}   "
          f"{yellow(str(warns) + ' warnings')}   "
          f"{red(str(fails) + ' failures')}")

    if fails > 0:
        print(f"\n{red(bold('  CRITICAL ISSUES FOUND:'))}")
        for c in report.checks:
            if c["status"] == "fail":
                print(f"    {red('▶')} [{c['section']}] {c['name']}: {c['detail']}")
        print(f"\n{red('  Recommendation: Investigate the failures above immediately.')}")
        print("  - DNS discrepancies: flush DNS cache, check router DNS settings")
        print("  - ARP anomalies: check for rogue devices on your LAN")
        print("  - Unexpected TLS issuer: check proxy/firewall/AV settings")
        print("  - Hosts file redirects: remove unauthorized entries as Administrator")
    elif warns > 0:
        print(f"\n{yellow('  Some warnings found — review the output above.')}")
    else:
        print(f"\n{green(bold('  All checks passed — no poisoning or MITM indicators detected.'))}")


def main():
    global USE_COLOR

    parser = argparse.ArgumentParser(
        description="DNS Guardian — detect DNS poisoning, ARP spoofing, and MITM attacks")
    parser.add_argument("--domains", default=None,
                        help="Comma-separated domains to check (default: built-in list)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    parser.add_argument("--no-report", action="store_true",
                        help="Do not save any report file")
    parser.add_argument("--json", action="store_true",
                        help="Also save a JSON report alongside the HTML report")
    parser.add_argument("--report-dir", default=".",
                        help="Directory to save reports (default: current directory)")
    parser.add_argument("--skip-traceroute", action="store_true",
                        help="Skip traceroute (saves ~30s)")
    parser.add_argument("--quick", action="store_true",
                        help="Quick mode: fewer domains, skip traceroute")
    args = parser.parse_args()

    if args.no_color:
        USE_COLOR = False

    domains = (args.domains.split(",") if args.domains
               else DEFAULT_CHECK_DOMAINS[:4] if args.quick
               else DEFAULT_CHECK_DOMAINS)

    print_banner()
    report = Report()

    # Run all checks
    check_dns_servers(report)
    check_dns_poisoning(report, domains)
    check_dnssec(report, domains)
    check_arp_spoofing(report)
    check_hosts_file(report)
    check_tls_interception(report)
    check_transparent_proxy(report)
    check_dns_cache(report)
    check_wpad(report)
    check_windows_proxy(report)
    check_routing_table(report)
    check_asn_ownership(report, domains)

    if not args.skip_traceroute and not args.quick:
        check_traceroute(report)
    elif args.quick:
        print(f"\n{dim('=== Traceroute skipped (--quick mode) ===')}")

    print_summary(report)

    if not args.no_report:
        timestamp  = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_dir = os.path.abspath(args.report_dir)
        os.makedirs(report_dir, exist_ok=True)

        html_path = os.path.join(report_dir, f"dns_guardian_{timestamp}.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(report.to_html())
        print(f"\n  HTML report saved to {html_path}")

        if args.json:
            json_path = os.path.join(report_dir, f"dns_guardian_{timestamp}.json")
            with open(json_path, "w", encoding="utf-8") as f:
                f.write(report.to_json())
            print(f"  JSON report saved to {json_path}")


if __name__ == "__main__":
    main()
