from pathlib import Path

script = r'''#!/usr/bin/env python3
"""
Non-disruptive security baseline for a domain you own or are authorized to assess.
Makes a small number of DNS-over-HTTPS lookups and ONE HTTPS GET request.
Does NOT perform load testing, port scanning, fuzzing, or denial-of-service testing.

Usage:
    python3 riadricos_audit.py
    python3 riadricos_audit.py example.com
Output:
    <domain>_security_report.txt
"""
import json
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DOMAIN = (sys.argv[1] if len(sys.argv) > 1 else "riadricos.com").strip().lower()
if "://" in DOMAIN:
    DOMAIN = urllib.parse.urlparse(DOMAIN).hostname or DOMAIN
DOMAIN = DOMAIN.rstrip(".")

def dns_query(name, record_type):
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
        {"name": name, "type": record_type}
    )
    req = urllib.request.Request(url, headers={"accept": "application/dns-json",
                                               "user-agent": "NonDisruptiveDomainAudit/1.0"})
    with urllib.request.urlopen(req, timeout=12) as response:
        data = json.loads(response.read().decode("utf-8"))
    answers = data.get("Answer", [])
    return [a.get("data", "") for a in answers], data.get("Status")

def add(lines, title, value):
    lines.append(f"{title}: {value}")

def main():
    lines = [
        f"SECURITY BASELINE REPORT — {DOMAIN}",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "Scope: passive DNS checks and one HTTPS GET; no stress/DDoS testing.",
        "=" * 72,
        "",
        "1) DNS RECORDS",
    ]
    record_sets = {}
    for typ in ("A", "AAAA", "MX", "TXT", "NS", "CAA"):
        try:
            vals, status = dns_query(DOMAIN, typ)
            record_sets[typ] = vals
            add(lines, typ, "; ".join(vals) if vals else f"No answer (DNS status {status})")
        except Exception as exc:
            record_sets[typ] = []
            add(lines, typ, f"Lookup failed: {exc}")

    lines += ["", "2) EMAIL AUTHENTICATION"]
    txts = record_sets.get("TXT", [])
    spf = [x for x in txts if x.lower().startswith("v=spf1")]
    add(lines, "SPF", " | ".join(spf) if spf else "NOT FOUND at root; verify provider setup")
    try:
        dmarc, _ = dns_query("_dmarc." + DOMAIN, "TXT")
        dmarc_records = [x for x in dmarc if x.lower().startswith("v=dmarc1")]
        add(lines, "DMARC", " | ".join(dmarc_records) if dmarc_records else "NOT FOUND")
        if dmarc_records:
            rec = dmarc_records[0].lower()
            if "p=none" in rec:
                add(lines, "DMARC assessment", "Monitoring only (p=none); not enforcement")
            elif "p=quarantine" in rec or "p=reject" in rec:
                add(lines, "DMARC assessment", "Enforcement policy detected; validate alignment and reports")
    except Exception as exc:
        add(lines, "DMARC", f"Lookup failed: {exc}")

    lines.append("DKIM selectors (Hostinger defaults; confirm these in hPanel):")
    for selector in ("hostingermail-a", "hostingermail-b", "hostingermail-c"):
        host = f"{selector}._domainkey.{DOMAIN}"
        try:
            vals, _ = dns_query(host, "CNAME")
            add(lines, host, "; ".join(vals) if vals else "No CNAME answer")
        except Exception as exc:
            add(lines, host, f"Lookup failed: {exc}")

    lines += ["", "3) HTTPS / TLS — ONE REQUEST"]
    url = "https://" + DOMAIN + "/"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "NonDisruptiveDomainAudit/1.0"})
        with urllib.request.urlopen(req, timeout=15) as response:
            add(lines, "URL", url)
            add(lines, "HTTP status", response.status)
            add(lines, "Final URL", response.geturl())
            headers = response.headers
            for key in ("strict-transport-security", "content-security-policy",
                        "x-content-type-options", "x-frame-options",
                        "referrer-policy", "permissions-policy",
                        "server", "cf-ray", "cf-cache-status"):
                add(lines, f"Header {key}", headers.get(key, "Not present"))
            add(lines, "Redirect behavior", "Final URL is HTTPS" if response.geturl().startswith("https://")
                else "WARNING: final URL is not HTTPS")
    except Exception as exc:
        add(lines, "HTTPS request", f"Failed: {type(exc).__name__}: {exc}")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((DOMAIN, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=DOMAIN) as tls:
                cert = tls.getpeercert()
                add(lines, "TLS version", tls.version())
                add(lines, "Certificate subject", cert.get("subject", "Unavailable"))
                add(lines, "Certificate expiry", cert.get("notAfter", "Unavailable"))
                add(lines, "Certificate verification", "Passed (system trust store)")
    except Exception as exc:
        add(lines, "TLS details", f"Failed: {type(exc).__name__}: {exc}")

    lines += [
        "",
        "4) IMPORTANT LIMITATIONS",
        "- This is a baseline, not a penetration test or a DDoS-resistance certification.",
        "- Missing headers are review items, not proof of an exploitable vulnerability.",
        "- DNS A records may show Cloudflare anycast addresses when proxying is enabled;",
        "  this script cannot prove whether the origin IP is exposed.",
        "- DKIM selectors and records must be confirmed in Hostinger hPanel.",
        "- No traffic flood, concurrency test, port scan, or origin bypass was attempted.",
        "",
        "5) RECOMMENDED NEXT STEPS",
        "- Confirm Cloudflare proxy (orange cloud) is enabled for web A/AAAA/CNAME records.",
        "- Keep mail-related MX and DKIM records DNS-only; do not proxy mail records.",
        "- Enable and review Cloudflare WAF/security settings appropriate to your plan.",
        "- Configure Hostinger DKIM, then monitor DMARC reports before enforcement.",
        "- Only load-test a staging/approved environment or proceed with written provider approval.",
        "",
        "End of report.",
    ]

    output = f"{DOMAIN}_security_report.txt"
    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Report saved to: {output}")
    print("\n".join(lines))

if __name__ == "__main__":
    main()
'''
path = Path("/mnt/data/riadricos_audit.py")
path.write_text(script, encoding="utf-8")
print(f"Created {path}")
