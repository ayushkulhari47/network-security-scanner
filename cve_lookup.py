import json
import time
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def severity(score):
    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"

def lookup(product, version):
    keyword = f"{product} {version}".strip()
    params = {"keywordSearch": keyword, "resultsPerPage": 20}
    r = requests.get(NVD_URL, params=params, timeout=30)
    r.raise_for_status()
    cves = []
    for v in r.json().get("vulnerabilities", []):
        cve = v["cve"]
        score = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics:
                score = metrics[key][0]["cvssData"]["baseScore"]
                break
        cves.append({
            "id": cve["id"],
            "score": score,
            "severity": severity(score),
            "description": cve["descriptions"][0]["value"][:200],
        })
    cves.sort(key=lambda c: c["score"] or 0, reverse=True)
    return cves[:5]

if __name__ == "__main__":
    with open("scan_results.json") as f:
        ports = json.load(f)

    findings = []
    for p in ports:
        if not p["product"]:
            continue
        print(f"Checking {p['product']} {p['version']} ...")
        try:
            p["cves"] = lookup(p["product"], p["version"])
        except Exception as e:
            print("  lookup failed:", e)
            p["cves"] = []
        findings.append(p)
        time.sleep(7)  # NVD limits free requests, so we wait between them

    with open("findings.json", "w") as f:
        json.dump(findings, f, indent=2)

    for p in findings:
        print(f"\n{p['product']} {p['version']} (port {p['port']}): {len(p['cves'])} CVEs")
        for c in p["cves"]:
            print(f"  {c['id']}  {c['severity']} ({c['score']})")