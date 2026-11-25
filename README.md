# Safe Educational Network Scanner

A lightweight, Python standard-library TCP connect scanner built for learning network fundamentals and authorized local/private host assessment. It validates targets before scanning, performs concurrent rate-limited TCP connect probes, maps common ports to service names, reads passive banners safely, assigns basic exposure-risk ratings, and exports deterministic JSON or CSV reports alongside minimal UTC scan logs.

> **Legal and Ethical Disclaimer**
> Only scan systems you own or have explicit written permission to test. Unauthorized port scanning or network probing may violate local laws and network Acceptable Use Policies.

## Features

- **Standard-library scanner**: Built solely with Python's standard library (`socket`, `ipaddress`, `argparse`, `concurrent.futures`, `csv`, `json`).
- **Safety-first target validation**: Allows `localhost`, loopback (`127.0.0.1`, `::1`), private IP ranges, and local/private hostnames by default; blocks public targets unless `--i-have-permission` is explicitly provided; rejects CIDR ranges, malformed addresses, and dash-prefixed inputs.
- **TCP connect scanning**: Checks open/closed TCP port state using full `connect()` handshakes across a default top-100 TCP port list or user-specified ports/ranges.
- **Concurrency and pacing**: Scans ports concurrently with `ThreadPoolExecutor` while enforcing `--timeout`, `--threads`, and `--rate-limit` limits.
- **Service mapping & passive banners**: Maps common TCP ports to service names and passively reads a bounded number of banner bytes on confirmed open ports without sending payloads or credentials.
- **Basic exposure-risk guidance**: Classifies exposed services (`High`, `Medium`, `Low`) with short explanations.
- **Terminal, JSON, CSV, and log output**: Displays an open-ports summary table in the terminal, optionally writes `.json` or `.csv` reports (`--output`), and records non-sensitive UTC scan summaries (`--log-file`, default `scan.log`).

## Installation

### Prerequisites

- Python 3.11+ (tested on Python 3.13 / 3.14)

### Virtual Environment & Dependencies

```bash
# 1. Create a virtual environment
python -m venv .venv

# 2. Activate the virtual environment
# On Windows (PowerShell):
.venv\Scripts\Activate.ps1
# On macOS / Linux:
source .venv/bin/activate

# 3. Install test dependencies from requirements.txt
pip install -r requirements.txt
```

The `scanner` package itself uses only the Python standard library; `requirements.txt` contains `pytest` for running the test suite.

## Usage Examples

Run the CLI module against `localhost` or `127.0.0.1`:

```bash
# Scan the default top-100 common TCP ports on localhost
python -m scanner.cli localhost

# Scan specific ports and ranges with custom timeout, threads, and rate limit
python -m scanner.cli localhost --ports 22,80,443,8000-8010 --timeout 1.0 --threads 10 --rate-limit 20

# Export results to JSON or CSV and specify a custom log file
python -m scanner.cli localhost --ports 22,80,443 --output localhost_scan.json --log-file scan.log
python -m scanner.cli localhost --ports 22,80,443 --output localhost_scan.csv

# Public targets require explicit authorization confirmation
python -m scanner.cli example.com --ports 80,443 --i-have-permission
```

### Permission Behavior

- **Allowed by default**: `localhost`, loopback (`127.0.0.1`, `::1`), RFC 1918 / private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), and local/private hostnames (such as `.local` or `.internal`).
- **Blocked without permission**: Public IP addresses and public domain names are rejected unless `--i-have-permission` is passed.
- **Always rejected**: Empty targets, inputs starting with `-`, CIDR blocks (e.g., `192.168.1.0/24`), multicast/unspecified addresses, and malformed IP/hostname inputs.

## How It Works

### TCP Connect Scanning & the Three-Way Handshake

A TCP connection begins with the **TCP three-way handshake**:
1. The client sends a `SYN` packet to the target port.
2. If the port is listening, the target replies with `SYN-ACK`. If closed, it replies with `RST`.
3. The client completes the handshake by sending `ACK`, establishing the connection, and then immediately closes it.

This scanner performs a **TCP connect scan** via `socket.create_connection()`, letting the operating system's standard networking stack perform the full three-way handshake without requiring raw-socket privileges.

### Connect Scan vs. SYN Scan

| Aspect | TCP Connect Scan (This Tool) | SYN Scan |
| --- | --- | --- |
| Handshake | Completes full 3-way handshake (`SYN` -> `SYN-ACK` -> `ACK`) | Stops after `SYN-ACK` by sending `RST` |
| Privileges | Standard unprivileged OS user | Requires raw sockets / administrator or root privileges |
| Portability | Uses standard-library `socket` everywhere | Needs raw packet crafting / platform drivers |

### Threads & Rate Limiting

- **Threads (`--threads`, 1–100)**: `ThreadPoolExecutor` checks multiple ports concurrently so closed/timed-out ports do not block the entire scan sequentially.
- **Rate limiting (`--rate-limit`, probes/sec)**: A thread-safe pacing limiter spaces connection attempts across worker threads (`1 / rate_limit` seconds apart when `> 0`) so scanning does not burst excessively on local networks.

### Passive Banner Grabbing

Only after a port is confirmed `open`, the scanner opens a read-only socket with the configured `--timeout`, reads at most `1024` bytes via `recv()`, sends **no** commands or data, and decodes bytes safely with UTF-8 replacement characters (`errors="replace"`). If the server sends nothing or times out, the banner is returned as `""`.

### Exposure Risk Ratings

Open ports are mapped by port number to common service names (`FTP`, `SSH`, `Telnet`, `SMTP`, `DNS`, `HTTP`, `POP3`, `IMAP`, `HTTPS`, `SMB`, `MySQL`, `RDP`, or `Unknown`) and assigned a basic exposure-risk rating:
- **High**: `Telnet`, `RDP`, `SMB`, `MySQL`
- **Medium**: `FTP`, `HTTP`, `SMTP`, `POP3`, `IMAP`
- **Low**: `SSH`, `HTTPS`, `DNS`, and `Unknown` services

## Sample Output

### Sample Terminal Output

```text
Scanning 127.0.0.1 (3 TCP port(s))...
  PORT    STATE  SERVICE  RISK    BANNER               RISK REASON
  ------  -----  -------  ------  -------------------  ------------------------
  22/tcp  open   SSH      Low     SSH-2.0-OpenSSH_8.9  Encrypted remote access
Scan complete: 1 open / 3 scanned.
```

When no scanned ports are open:

```text
Scanning 127.0.0.1 (3 TCP port(s))...
  No open TCP ports found.
Scan complete: 0 open / 3 scanned.
```

### Sample JSON Report (`--output report.json`)

```json
{
  "target": "127.0.0.1",
  "timestamp_utc": "2026-11-25T17:35:00Z",
  "ports_scanned": [22, 80, 443],
  "ports_scanned_count": 3,
  "open_ports_count": 1,
  "open_ports": [
    {
      "port": 22,
      "state": "open",
      "service": "SSH",
      "banner": "SSH-2.0-OpenSSH_8.9",
      "risk": "Low",
      "risk_reason": "Encrypted remote access"
    }
  ],
  "results": [
    {
      "port": 22,
      "state": "open",
      "error": null,
      "service": "SSH",
      "banner": "SSH-2.0-OpenSSH_8.9",
      "risk": "Low",
      "risk_reason": "Encrypted remote access"
    },
    {
      "port": 80,
      "state": "closed",
      "error": null,
      "service": "HTTP",
      "banner": "",
      "risk": "None",
      "risk_reason": "Port is closed; no exposed service detected"
    },
    {
      "port": 443,
      "state": "closed",
      "error": null,
      "service": "HTTPS",
      "banner": "",
      "risk": "None",
      "risk_reason": "Port is closed; no exposed service detected"
    }
  ]
}
```

### Sample CSV Report (`--output report.csv`)

```csv
target,timestamp_utc,port,state,service,banner,risk,risk_reason,error
127.0.0.1,2026-11-25T17:35:00Z,22,open,SSH,SSH-2.0-OpenSSH_8.9,Low,Encrypted remote access,
127.0.0.1,2026-11-25T17:35:00Z,80,closed,HTTP,,None,Port is closed; no exposed service detected,
127.0.0.1,2026-11-25T17:35:00Z,443,closed,HTTPS,,None,Port is closed; no exposed service detected,
```

## Limitations

- This educational scanner is not as capable as Nmap.
- No UDP scanning is supported (TCP connect only).
- No SYN (half-open) scanning is supported.
- Passive banners may be empty if a service waits for client input or times out.
- Risk ratings reflect basic service-exposure guidance only and are **not** vulnerability findings.
- No CVE lookup or version-vulnerability matching is performed.

## Future Improvements

- Optional TLS certificate metadata inspection on HTTPS/TLS ports.
- Service fingerprinting improvements for bannerless protocols.
- Configurable top-port profiles (e.g., top 20, top 100, web-only).
- Optional summary comparison between saved JSON scan reports.

## Current Package Structure

```text
network-security-scanner/
├── scanner/
│   ├── __init__.py     # Public package exports and version
│   ├── cli.py          # Argparse CLI, port parser, target & option validation
│   ├── scan.py         # Concurrent rate-limited TCP connect scanner & TOP_100_PORTS
│   ├── services.py     # Common TCP port-to-service mapping & passive banner grabbing
│   ├── risk.py         # Exposure-risk classification (High / Medium / Low)
│   └── report.py       # Terminal table, JSON/CSV writers, and UTC scan logging
├── tests/
│   ├── __init__.py
│   ├── test_ports.py
│   ├── test_validation.py
│   ├── test_scan.py
│   ├── test_services_risk.py
│   └── test_report.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```
