# Network Vulnerability Scanner

A Python tool that scans a target host for open ports, identifies the services
and versions running on them, looks up known vulnerabilities (CVEs) in the
NIST National Vulnerability Database, and generates a PDF assessment report.

## Features
- Port and service version detection using Nmap
- CVE lookup per detected service via the NVD API
- Severity rating (Critical / High / Medium / Low) from CVSS scores
- PDF report with open ports summary, findings and limitations

## Tech stack
Python, Nmap (python-nmap), NVD REST API (requests), ReportLab

## Setup
1. Install Python 3.14 and Nmap
2. Create a virtual environment and activate it
3. `pip install python-nmap requests reportlab`

## Usage
    python scanner.py <target-ip>
    python cve_lookup.py
    python report.py
    python scanner.py <target-ip> --full

Output: scan_results.json, findings.json, report.pdf

## Sample run (Metasploitable 2)

Tested against Metasploitable 2, an intentionally vulnerable VM, running on an isolated VirtualBox Host-only network (192.168.56.101). The scanner found 30 open ports, and the report lists CVEs for services such as vsftpd, ProFTPD, UnrealIRCd, VNC and Apache JServ.

Sample output: [sample_report_metasploitable2.pdf](sample_report_metasploitable2.pdf)

## Limitations
CVEs are matched by keyword, so some results may not apply to the exact
installed version and need manual verification. Services without a detected
version can produce false positives. A production version would match on
CPE identifiers instead.

## Legal notice
Only scan systems you own or have written permission to test.

## Planned improvements
- CPE-based vulnerability matching
- Scan history stored in MySQL