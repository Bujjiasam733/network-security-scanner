import json
import os
from datetime import datetime
from utils import colorize, RISK_COLORS, BOLD, CYAN, RESET

def print_banner():
    print(f"""
{CYAN}{BOLD}
  Network Security Scanner v1.0
  github.com/bujjiasam
{RESET}""")

def print_results(results):
    if "error" in results:
        print(colorize(f"\n  Error: {results['error']}", RISK_COLORS["HIGH"]))
        return

    print(f"\n{BOLD}  Target    : {results['target']}")
    print(f"  IP        : {results['ip']}")
    print(f"  Scan Type : {results['scan_type']}")
    print(f"  Time      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")

    if not results["hosts"]:
        print(colorize("\n  No hosts found or host is down.", RISK_COLORS["MEDIUM"]))
        return

    for host in results["hosts"]:
        print(f"\n{BOLD}  Host: {host['ip']}  |  Status: {host['state'].upper()}{RESET}")
        print(f"  OS    : {host['os_guess']}")

        if not host["ports"]:
            print(colorize("  No open ports found.", RISK_COLORS["LOW"]))
            continue

        high   = sum(1 for p in host["ports"] if p["risk"] == "HIGH")
        medium = sum(1 for p in host["ports"] if p["risk"] == "MEDIUM")
        low    = sum(1 for p in host["ports"] if p["risk"] == "LOW")

        print(f"\n  Open Ports: {len(host['ports'])}  |  "
              f"{colorize(f'HIGH: {high}', RISK_COLORS['HIGH'])}  |  "
              f"{colorize(f'MEDIUM: {medium}', RISK_COLORS['MEDIUM'])}  |  "
              f"{colorize(f'LOW: {low}', RISK_COLORS['LOW'])}\n")

        print(f"  {'PORT':<10} {'SERVICE':<15} {'VERSION':<20} {'RISK':<10} REASON")
        print(f"  {'-'*75}")

        for p in host["ports"]:
            version = p["version"] or "N/A"
            risk_color = RISK_COLORS.get(p["risk"], RESET)
            print(f"  {str(p['port'])+'/'+p['protocol']:<10} "
                  f"{p['service']:<15} "
                  f"{version:<20} "
                  f"{colorize(p['risk']+'  ', risk_color):<10} "
                  f"{p['reason']}")

    all_ports = [p for h in results["hosts"] for p in h["ports"]]
    high_risk = [p for p in all_ports if p["risk"] == "HIGH"]

    print(f"\n{BOLD}  Security Summary{RESET}")
    print(f"  {'-'*40}")

    if high_risk:
        print(colorize(f"\n  {len(high_risk)} high risk port(s) detected:\n", RISK_COLORS["HIGH"]))
        for p in high_risk:
            print(colorize(f"  port {p['port']} ({p['service']}): {p['reason']}", RISK_COLORS["HIGH"]))
    else:
        print(colorize("\n  No high risk ports detected.", RISK_COLORS["LOW"]))

def save_report(results, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_clean = results.get("ip", "unknown").replace(".", "_")
    filename = f"{output_dir}/scan_{target_clean}_{timestamp}.json"

    with open(filename, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n  Report saved: {filename}")
    return filename
