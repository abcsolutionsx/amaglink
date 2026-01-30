from nessus_parser import parse_nessus
from tenable_io import get_tenable_io_vulns
from tenable_sc import get_sc_vulns
from excel_writer import write_excel
from config import OUTPUT_FILE
data = []
# Nessus file
data.extend(parse_nessus("scan.nessus"))
# Tenable.io
data.extend(get_tenable_io_vulns())
# Tenable.sc
data.extend(get_sc_vulns())
write_excel(data, OUTPUT_FILE)
print(f"[+] Full Tenable Excel report created: {OUTPUT_FILE}")
