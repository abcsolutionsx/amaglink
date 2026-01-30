import xml.etree.ElementTree as ET
def parse_nessus(file_path):
    tree = ET.parse(file_path)
    root = tree.getroot()
results = []
for host in root.findall(".//ReportHost"):
        hostname = host.attrib.get("name")
for item in host.findall("ReportItem"):
            record = {
                "Source": "Nessus File",
                "Hostname": hostname,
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
                "Output": item.findtext("plugin_output"),
            }
            results.append(record)
return results
