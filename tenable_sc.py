import requests
from config import SC_URL, SC_USERNAME, SC_PASSWORD
def get_sc_vulns():
    session = requests.Session()
    session.post(
        f"{SC_URL}/rest/token",
        json={"username": SC_USERNAME, "password": SC_PASSWORD},
        verify=False
    )
resp = session.post(
        f"{SC_URL}/rest/analysis",
        json={
            "type": "vuln",
            "query": {
                "tool": "vulndetails",
                "filters": []
            }
        },
        verify=False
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
        })
return results
