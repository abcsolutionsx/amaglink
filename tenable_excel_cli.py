import argparse
import os
import requests
import xml.etree.ElementTree as ET
import pandas as pd
# -----------------------------
# Nessus Parser
# -----------------------------
def parse_nessus(file_path):
    results = []
    tree = ET.parse(file_path)
    root = tree.getroot()
for host in root.findall(".//ReportHost"):
        hostname = host.attrib.get("name")
for item in host.findall("ReportItem"):
            results.append({
                "Source": "Nessus",
                "Asset": hostname,
                "Plugin ID": item.attrib.get("pluginID"),
                "Plugin Name": item.attrib.get("pluginName"),
                "Family": item.attrib.get("pluginFamily"),
                "Severity": item.attrib.get("severity"),
                "Risk": item.findtext("risk_factor"),
                "CVSS": item.findtext("cvss_base_score"),
                "CVE": item.findtext("cve"),
                "Description": item.findtext("description"),
                "Solution": item.findtext("solution"),
                "Evidence": item.findtext("plugin_output")
            })
    return results
# -----------------------------
# Tenable.io Collector
# -----------------------------
def get_tenable_io():
    url = "https://cloud.tenable.com/workbenches/vulnerabilities"
    headers = {
        "X-ApiKeys": f"accessKey={os.getenv('TIO_ACCESS_KEY')}; "
                     f"secretKey={os.getenv('TIO_SECRET_KEY')}"
    }
resp = requests.get(url, headers=headers).json()
    results = []
for v in resp.get("vulnerabilities", []):
        results.append({
            "Source": "Tenable.io",
            "Asset": v.get("asset", {}).get("hostname"),
            "Plugin ID": v.get("plugin_id"),
            "Plugin Name": v.get("plugin_name"),
            "Family": v.get("plugin_family"),
            "Severity": v.get("severity"),
            "Risk": v.get("risk_factor"),
            "CVSS": v.get("cvss_base_score"),
            "CVE": ",".join(v.get("cve", [])),
            "Description": v.get("description"),
            "Solution": v.get("solution"),
            "Evidence": None
        })
    return results
# -----------------------------
# Tenable.sc Collector
# -----------------------------
def get_tenable_sc():
    session = requests.Session()
    session.verify = False
session.post(
        f"{os.getenv('SC_URL')}/rest/token",
        json={
            "username": os.getenv("SC_USERNAME"),
            "password": os.getenv("SC_PASSWORD")
        }
    )
resp = session.post(
        f"{os.getenv('SC_URL')}/rest/analysis",
        json={
            "type": "vuln",
            "query": {
                "tool": "vulndetails",
                "filters": []
            }
        }
    ).json()
results = []
    for r in resp.get("response", {}).get("results", []):
        results.append({
            "Source": "Tenable.sc",
            "Asset": r.get("ip"),
            "Plugin ID": r.get("pluginID"),
            "Plugin Name": r.get("pluginName"),
            "Family": r.get("family"),
            "Severity": r.get("severity"),
            "Risk": r.get("riskFactor"),
            "CVSS": r.get("cvssBaseScore"),
            "CVE": r.get("cve"),
            "Description": r.get("description"),
            "Solution": r.get("solution"),
            "Evidence": None
        })
    return results
# -----------------------------
# Excel Writer
# -----------------------------
def write_excel(data, output):
    df = pd.DataFrame(data)
with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df.to_excel(writer, "Vulnerabilities", index=False)
df[df["Family"].str.contains("compliance", case=False, na=False)] \
            .to_excel(writer, "Compliance", index=False)
df[df["Family"].str.contains("web", case=False, na=False)] \
            .to_excel(writer, "Web Applications", index=False)
df[df["Family"].str.contains("container|docker", case=False, na=False)] \
            .to_excel(writer, "Container Analysis", index=False)
# -----------------------------
# CLI
# -----------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Unified Tenable (Nessus / IO / SC) Excel Generator"
    )
    parser.add_argument("--nessus", help="Path to .nessus file")
    parser.add_argument("--tio", action="store_true", help="Pull from Tenable.io")
    parser.add_argument("--sc", action="store_true", help="Pull from Tenable.sc")
    parser.add_argument("--output", default="Tenable_Report.xlsx")
args = parser.parse_args()
    data = []
if args.nessus:
        print("[+] Parsing Nessus file")
        data.extend(parse_nessus(args.nessus))
if args.tio:
        print("[+] Pulling Tenable.io data")
        data.extend(get_tenable_io())
if args.sc:
        print("[+] Pulling Tenable.sc data")
        data.extend(get_tenable_sc())
write_excel(data, args.output)
    print(f"[✓] Excel report generated: {args.output}")
if __name__ == "__main__":
    main()
