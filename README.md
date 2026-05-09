# DNS Guardian

A Windows network integrity tool that detects DNS poisoning, ARP spoofing, man-in-the-middle attacks, and other traffic-hijacking indicators — then saves a color-coded HTML report.

## What it checks

| Module | What it catches |
|---|---|
| **DNS Poisoning** | Queries 6 trusted resolvers + your system DNS and flags IPs from a completely different network block. CDN/anycast variations are filtered out automatically via /15 prefix + ASN cross-validation. |
| **DNSSEC** | Confirms responses carry valid DNSSEC signatures (requires `dnspython`). |
| **ARP Spoofing** | Detects duplicate MACs in the ARP table — the classic LAN MITM technique. |
| **Hosts File** | Flags unauthorized redirects, especially for financial and auth domains. |
| **TLS / SSL Interception** | Checks certificate issuers against known public CAs. An enterprise or unknown CA = SSL inspection proxy in the path. |
| **Transparent Proxy** | Queries multiple endpoints and parses `Via` headers to identify and classify proxy hops — CDN, corporate, or unknown. |
| **DNS Cache Audit** | Scans the local Windows DNS cache for public domains cached to private/loopback IPs — a poisoning artefact that survives resolver fixes. |
| **WPAD Detection** | Checks for rogue Web Proxy Auto-Discovery servers; whether auto-detect is enabled; whether `wpad` resolves on the LAN. |
| **Windows Proxy Settings** | Inspects WinHTTP system proxy and WinINET user proxy — a silently configured proxy routes all traffic. |
| **Routing Table** | Flags multiple default routes, unexpected public-IP next-hops on LAN adapters, and /32 host routes to DNS servers. |
| **ASN Ownership** | Resolves each domain and confirms the returned IPs belong to the expected company (or a known CDN it uses) via ipinfo.io — catches BGP hijacks. |
| **Traceroute** | Flags private IPs appearing mid-route or suspiciously short paths to public resolvers. |

## Download

Get the latest standalone Windows EXE (no Python install needed) from the [Releases](../../releases) page.

## Usage

```
dns_guardian.exe [options]
python dns_guardian.py [options]
```

| Flag | Description |
|---|---|
| *(none)* | Full scan — all checks, saves HTML report to current directory |
| `--quick` | Fewer domains, skip traceroute (~15s vs ~60s) |
| `--skip-traceroute` | Full scan but skip traceroute |
| `--domains a.com,b.com` | Check specific domains instead of the built-in list |
| `--report-dir PATH` | Save report to a specific folder |
| `--no-report` | Console output only, no file saved |
| `--json` | Also save a JSON report alongside the HTML |
| `--no-color` | Plain output (no ANSI colors) |

### Examples

```
# Quick scan — good for a first check
dns_guardian.exe --quick

# Full scan with report saved to Desktop
dns_guardian.exe --report-dir "%USERPROFILE%\Desktop"

# Focus on financial domains
dns_guardian.exe --domains paypal.com,chase.com,bankofamerica.com --skip-traceroute
```

## Report

Every run saves a self-contained HTML report (`dns_guardian_YYYYMMDD_HHMMSS.html`) to the current directory. The report includes:

- Color-coded banner (green / amber / red) based on overall result
- **Warnings & Issues** section at the top — only what needs attention
- Full results table grouped by check module

## Running from source

Requires Python 3.10+.

```
pip install dnspython   # optional — enables DNSSEC checks
python dns_guardian.py --quick
```

No other dependencies. All checks use the Python standard library plus `dnspython` for enhanced DNS queries.

## Notes

- Some checks (ARP table, WinHTTP proxy, hosts file) may produce more detail when run as Administrator.
- The ASN ownership check calls [ipinfo.io](https://ipinfo.io) — one request per checked domain, no API key required.
- Traceroute uses `tracert` (Windows built-in) and takes ~30 seconds. Use `--skip-traceroute` or `--quick` if you just want a fast check.

## License

MIT
