# Network Security Scanner

A command-line network security auditing tool built with Python and Nmap. Scans target hosts for open ports, identifies running services, flags high-risk exposures, and generates JSON reports.

## Features

- Scans open ports on any target IP or hostname
- Detects running services and versions
- Flags dangerous ports with risk levels (HIGH, MEDIUM, LOW)
- Saves scan results as JSON reports
- Three scan modes: quick, basic, full

## Requirements

- Python 3.8+
- Nmap installed on system
- python-nmap library

## Installation
```bash
git clone https://github.com/bujjiasam/network-security-scanner.git
cd network-security-scanner
python3 -m venv venv
source venv/bin/activate
pip install python-nmap colorama requests
```

## Usage
```bash
sudo venv/bin/python3 main.py 127.0.0.1
sudo venv/bin/python3 main.py 192.168.0.1 -t quick
sudo venv/bin/python3 main.py 192.168.0.1 -t full
sudo venv/bin/python3 main.py 192.168.0.1 -t basic --save
sudo venv/bin/python3 main.py --myip
```

## Scan Types

quick scans the top 100 ports for a fast overview. basic scans ports 1-1024 with service detection. full scans ports 1-1024 with service and OS detection.

## Risk Levels

HIGH means the port is immediately dangerous if publicly exposed. MEDIUM indicates a potential risk depending on configuration. LOW is generally safe but worth monitoring.

## Example Output
```
  Network Security Scanner v1.0

  Target    : 192.168.0.1
  Scan Type : basic

  Open Ports: 3  |  HIGH: 1  |  MEDIUM: 1  |  LOW: 1

  PORT       SERVICE   RISK    REASON
  23/tcp     Telnet    HIGH    Transmits credentials in plaintext
  53/tcp     DNS       MEDIUM  Vulnerable to amplification attacks
  80/tcp     HTTP      LOW     Unencrypted web traffic

  Security Summary
  port 23 (Telnet): Transmits credentials in plaintext
```

## Legal Notice

Only scan networks and devices you own or have explicit permission to test. Unauthorized scanning is illegal.

## Author

Bujji Asam — [LinkedIn](https://linkedin.com/in/bujjiasam) | [GitHub](https://github.com/bujjiasam)
