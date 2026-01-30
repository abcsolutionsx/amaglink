import requests
from config import TIO_ACCESS_KEY, TIO_SECRET_KEY, TIO_URL
HEADERS = {
    "X-ApiKeys": f"accessKey={TIO_ACCESS_KEY}; secretKey={TIO_SECRET_KEY}",
    "Content-Type": "application/json"
}
def get_tenable_io_vulns():
    vulns = []
    url = f"{TIO_URL}/workbenches/vulnerabilities"
resp = requests.get(url, headers=HEADERS).json()
for v in resp.get("vulnerabilities", []):
        vulns.append({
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
        })
return vulns
