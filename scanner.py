import nmap
import socket
from utils import get_risk_info

def resolve_hostname(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def scan_target(target, scan_type="basic"):
    nm = nmap.PortScanner()

    ip = resolve_hostname(target)
    if not ip:
        return {"error": f"Could not resolve target: {target}"}

    print(f"\n  Target resolved to: {ip}")

    if scan_type == "quick":
        args = "-F --open"
    elif scan_type == "full":
        args = "-p 1-1024 -sV -O"
    else:
        args = "-p 1-1024 -sV"

    print(f"  Running {scan_type} scan...\n")

    try:
        nm.scan(hosts=ip, arguments=args)
    except nmap.PortScannerError as e:
        return {"error": f"Scan failed: {str(e)}"}
    except Exception as e:
        return {"error": f"Unexpected error: {str(e)}"}

    results = {
        "target": target,
        "ip": ip,
        "scan_type": scan_type,
        "hosts": []
    }

    for host in nm.all_hosts():
        host_data = {
            "ip": host,
            "hostname": nm[host].hostname(),
            "state": nm[host].state(),
            "os_guess": "Unknown",
            "ports": []
        }

        if "osmatch" in nm[host] and nm[host]["osmatch"]:
            match = nm[host]["osmatch"][0]
            host_data["os_guess"] = f"{match['name']} ({match['accuracy']}% confidence)"

        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                info = nm[host][proto][port]
                risk = get_risk_info(port)
                host_data["ports"].append({
                    "port": port,
                    "protocol": proto,
                    "state": info["state"],
                    "service": info.get("name", risk["service"]),
                    "version": f"{info.get('product','')} {info.get('version','')}".strip(),
                    "risk": risk["risk"],
                    "reason": risk["reason"],
                })

        results["hosts"].append(host_data)

    return results
