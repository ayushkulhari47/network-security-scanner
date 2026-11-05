import nmap
import json
import sys

def scan(target):
    nm = nmap.PortScanner()
    nm.scan(hosts=target, arguments="-sV -T4")
    results = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                info = nm[host][proto][port]
                if info["state"] == "open":
                    results.append({
                        "host": host,
                        "port": port,
                        "service": info["name"],
                        "product": info.get("product", ""),
                        "version": info.get("version", ""),
                    })
    return results

if __name__ == "__main__":
    target = sys.argv[1]
    data = scan(target)
    for item in data:
        print(item)
    with open("scan_results.json", "w") as f:
        json.dump(data, f, indent=2)
    print(f"\nFound {len(data)} open ports. Saved to scan_results.json")