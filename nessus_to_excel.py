import xml.etree.ElementTree as ET
import pandas as pd
NESSUS_FILE = "scan.nessus"
OUTPUT_FILE = "Nessus_Assessment_Report.xlsx"
def parse_nessus(file_path):
    tree = ET.parse(file_path)
    root = tree.getroot()
vulnerabilities = []
    compliance = []
    webapps = []
    containers = []
for report in root.findall(".//Report"):
        for host in report.findall("ReportHost"):
            hostname = host.attrib.get("name")
for item in host.findall("ReportItem"):
                data = {
                    "Hostname": hostname,
                    "Plugin ID": item.attrib.get("pluginID"),
                    "Plugin Name": item.attrib.get("pluginName"),
                    "Severity": item.attrib.get("severity"),
                    "Port": item.attrib.get("port"),
                    "Protocol": item.attrib.get("protocol"),
                    "Service": item.attrib.get("svc_name"),
                    "Description": item.findtext("description"),
                    "Solution": item.findtext("solution"),
                    "Risk": item.findtext("risk_factor"),
                    "CVSS Base Score": item.findtext("cvss_base_score"),
                    "CVE": item.findtext("cve"),
                    "Reference": item.findtext("see_also"),
                }
plugin_family = item.attrib.get("pluginFamily", "").lower()
if "compliance" in plugin_family:
                    compliance.append(data)
                elif "web application" in plugin_family:
                    webapps.append(data)
                elif "container" in plugin_family or "docker" in plugin_family:
                    containers.append(data)
                else:
                    vulnerabilities.append(data)
return vulnerabilities, compliance, webapps, containers
def generate_excel(vulns, comp, web, cont):
    with pd.ExcelWriter(OUTPUT_FILE, engine="openpyxl") as writer:
        pd.DataFrame(vulns).to_excel(writer, sheet_name="Vulnerabilities", index=False)
        pd.DataFrame(comp).to_excel(writer, sheet_name="Compliance", index=False)
        pd.DataFrame(web).to_excel(writer, sheet_name="Web Applications", index=False)
        pd.DataFrame(cont).to_excel(writer, sheet_name="Container Analysis", index=False)
if __name__ == "__main__":
    vulns, comp, web, cont = parse_nessus(NESSUS_FILE)
    generate_excel(vulns, comp, web, cont)
    print(f"[+] Excel report generated: {OUTPUT_FILE}")
