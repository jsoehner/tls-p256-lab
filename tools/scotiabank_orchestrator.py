#!/usr/bin/env python3
"""
scotiabank_orchestrator.py — Scotiabank TLS Posture Orchestrator

Automates the process of:
1. Subdomain discovery via crt.sh (Certificate Transparency logs).
2. Akamai classification via CNAME/DNS inspection.
3. TLS posture auditing for non-protected (non-Akamai) hosts using existing probes.

Usage:
    python3 scotiabank_orchestrator.py scotiabank.com [--insecure] [--out report.md]
"""

import argparse
import datetime as dt
import os
import subprocess
import sys
import dns.resolver
import requests

# Akamai indicators in CNAME records
AKAMAI_DOMAINS = ["edgekey.net", "akamaiedge.net", "akamai.com"]

def get_subdomains(domain):
    """Retrieve subdomains from crt.sh via HTTPS."""
    print(f"[*] Discovering subdomains for {domain} via crt.sh...")
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        # Use a reasonable timeout for the web request
        response = requests.get(url, timeout=30)
        if response.status_code == 200:
            data = response.json()
            subdomains = set()
            for entry in data:
                # crt.sh often returns multiple names separated by newlines in name_value
                name = entry.get('name_value', '')
                for sub in name.split('\n'):
                    sub = sub.strip().lower()
                    if sub.endswith(domain):
                        subdomains.add(sub)
            return sorted(list(subdomains))
        elif response.status_code == 502:
            print("[!] crt.sh returned 502 Bad Gateway. (This is common under high load).")
            return []
        else:
            print(f"[!] crt.sh returned status {response.status_code}")
            return []
    except Exception as e:
        print(f"[!] Error querying crt.sh: {e}")
        return []

def check_akamai(hostname):
    """
    Check if hostname is behind Akamai by inspecting CNAME records.
    Returns: (is_akamai: bool, cname_found: str)
    """
    try:
        # Perform CNAME lookup
        answers = dns.resolver.resolve(hostname, 'CNAME')
        for rdata in answers:
            cname = str(rdata.target).lower().rstrip('.')
            if any(ak in cname for ak in AKAMAI_DOMAINS):
                return True, cname
        return False, ""
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        # No CNAME record found or domain doesn't exist
        return False, ""
    except Exception as e:
        # Handle other DNS errors (e.g., timeout)
        return False, f"error: {str(e)}"

def run_tls_probe(hostname, port=443, insecure=True):
    """
    Calls the existing tools/tls_p256_probe.py via subprocess.
    This maintains separation of concerns and leverages existing logic.
    """
    cmd = ["python3", "tools/tls_p256_probe.py", hostname, str(port)]
    if insecure:
        cmd.append("--insecure")
    
    print(f"    [>] Probing {hostname}:{port}...")
    try:
        # Run the probe and capture stdout/stderr
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return "", "Error: Probe timed out."
    except Exception as e:
        return "", f"Error running probe: {str(e)}"

def main():
    ap = argparse.ArgumentParser(description="Scotiabank TLS Posture Orchestrator")
    ap.add_argument("domain", help="Base domain to scan (e.g., scotiabank.com)")
    ap.add_argument("--insecure", action="store_true", help="Skip certificate verification in probes")
    ap.add_argument("--out", default="reports/scotiabank_orchestrator_report.md", help="Output Markdown report file")
    args = ap.parse_args()

    # 1. Subdomain Discovery
    subdomains = get_subdomains(args.domain)
    if not subdomains:
        print("[!] No subdomains could be discovered. Exiting.")
        sys.exit(1)

    print(f"[*] Found {len(subdomains)} potential subdomains. Starting Akamai-aware audit...")

    audit_results = []
    
    # 2. Process each subdomain
    for sub in subdomains:
        is_akamai, cname = check_akamai(sub)
        
        if is_akamai:
            print(f"  [-] {sub} (Akamai: {cname}) - Skipping (Protected)")
            continue
        
        if isinstance(cname, str) and "error" in cname:
             print(f"  [!] {sub} (DNS error: {cname}) - Skipping")
             continue

        # 3. Run the TLS probe for non-Akamai hosts
        print(f"  [+] {sub} (Direct/Other) - Auditing TLS posture...")
        stdout, stderr = run_tls_probe(sub, insecure=args.insecure)
        
        audit_results.append({
            "subdomain": sub,
            "akamai": is_akamai,
            "cname": cname,
            "probe_output": stdout,
            "probe_error": stderr
        })

    # 4. Generate Markdown Report
    print(f"[*] Generating final report: {args.out}")
    report_dir = os.path.dirname(args.out)
    if report_dir:
        os.makedirs(report_dir, exist_ok=True)
    
    try:
        with open(args.out, "w") as f:
            f.write(f"# Scotiabank TLS Posture Audit — {args.domain}\n\n")
            f.write(f"- **Generated:** {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"- **Scope:** All non-Akamai hosts identified via DNS/CT\n")
            f.write(f"- **Insecure Mode:** {'Enabled' if args.insecure else 'Disabled'}\n\n")
            
            f.write("## Summary Table\n\n")
            f.write("| Host | Type | Status |\n")
            f.write("| :--- | :--- | :--- |\n")
            for r in audit_results:
                # Determine status based on probe output
                if r["probe_output"].strip():
                    status = "Audited"
                elif r["probe_error"].strip():
                    status = "Error"
                else:
                    status = "No Response"
                
                type_label = "Akamai" if r["akamai"] else "Direct/Other"
                f.write(f"| {r['subdomain']} | {type_label} | {status} |\n")
            
            f.write("\n## Detailed TLS Probes (Non-Akamai Hosts)\n\n")
            if not audit_results:
                f.write("_No non-Akamai hosts were identified for auditing._\n")
            else:
                for r in audit_results:
                    f.write(f"### {r['subdomain']}\n")
                    f.write(f"- **CNAME:** `{r['cname'] if r['cname'] else 'None'}`\n\n")
                    f.write("#### Probe Output\n")
                    f.write("```text\n")
                    if r["probe_output"].strip():
                        f.write(r["probe_output"])
                    else:
                        f.write(f"ERROR: {r['probe_error']}")
                    f.write("\n```\n\n")
        print(f"[+] Audit complete. Report saved to {args.out}")
    except Exception as e:
        print(f"[!] Failed to write report: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
