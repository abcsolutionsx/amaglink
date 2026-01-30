from openpyxl import load_workbook
SHEET_MAP = {
    "Vulnerabilities": "Vulnerabilities",
    "Compliance": "Compliance",
    "Web Applications": "Web Applications",
    "Container Analysis": "Container Analysis"
}
def detect_sheet(family):
    f = (family or "").lower()
    if "compliance" in f:
        return "Compliance"
    if "web" in f:
        return "Web Applications"
    if "container" in f or "docker" in f:
        return "Container Analysis"
    return "Vulnerabilities"
def append_row(ws, row):
    ws.append(row)
def write_to_template(data, template, output):
    wb = load_workbook(template)
for record in data:
        sheet_name = detect_sheet(record.get("Family"))
        ws = wb[sheet_name]
if sheet_name == "Vulnerabilities":
            append_row(ws, [
                record.get("Asset"),
                record.get("Plugin ID"),
                record.get("Plugin Name"),
                record.get("Severity"),
                record.get("CVSS"),
                record.get("CVE"),
                record.get("Description"),
                record.get("Solution"),
                "",  # Owner
                "Open",
                ""   # SLA
            ])
elif sheet_name == "Compliance":
            append_row(ws, [
                "",  # Framework
                record.get("Plugin ID"),
                record.get("Plugin Name"),
                record.get("Risk"),
                "", "",  # Expected / Actual
                record.get("Solution"),
                "", "Open"
            ])
elif sheet_name == "Web Applications":
            append_row(ws, [
                record.get("Asset"),
                "", "",  # Method / Parameter
                record.get("Plugin Name"),
                record.get("Severity"),
                record.get("Evidence"),
                record.get("Solution"),
                "Open"
            ])
elif sheet_name == "Container Analysis":
            append_row(ws, [
                record.get("Asset"),
                "", "",  # Tag / Package
                "", "",  # Installed / Fixed
                record.get("CVE"),
                record.get("Severity"),
                record.get("Solution")
            ])
wb.save(output)
