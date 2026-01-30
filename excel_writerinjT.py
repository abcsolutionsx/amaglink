import pandas as pd
from openpyxl.styles import PatternFill
def write_excel(data, output):
    df = pd.DataFrame(data)
with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df[df["Family"].str.contains("compliance", case=False, na=False)] \
            .to_excel(writer, "Compliance", index=False)
df[df["Family"].str.contains("web", case=False, na=False)] \
            .to_excel(writer, "Web Applications", index=False)
df[df["Family"].str.contains("container|docker", case=False, na=False)] \
            .to_excel(writer, "Container Analysis", index=False)
df.to_excel(writer, "Vulnerabilities", index=False)
