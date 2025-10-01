import pandas as pd
import json

all_cves = '../Data_Files/all_features_02_06.csv'

# Source files for CVEs for 
source_files = {
    "2013": '/Users/Anastasia/Sec4AI4Sec/CVE2013/nvdcve-2.0-2013.json',
    "2014": '/Users/Anastasia/Sec4AI4Sec/CVE2014/nvdcve-2.0-2014.json',
    "2017": '/Users/Anastasia/Sec4AI4Sec/CVE2017/nvdcve-2.0-2017.json',
    "2018": '/Users/Anastasia/Sec4AI4Sec/CVE2018/nvdcve-2.0-2018.json',
    "2019": '/Users/Anastasia/Sec4AI4Sec/CVE2019/nvdcve-2.0-2019.json',
    "2020": '/Users/Anastasia/Sec4AI4Sec/CVE2022/nvdcve-2.0-2022.json',
    "2021": '/Users/Anastasia/Sec4AI4Sec/CVE2021/nvdcve-2.0-2021.json',
    "2022": '/Users/Anastasia/Sec4AI4Sec/CVE2022/nvdcve-2.0-2022.json',
    "2023": '/Users/Anastasia/Sec4AI4Sec/CVE2023/nvdcve-2.0-2023.json',
    "2024": '/Users/Anastasia/Sec4AI4Sec/CVE2024/nvdcve-2.0-2024.json',
    "2025": '/Users/Anastasia/Sec4AI4Sec/CVE2025/nvdcve-2.0-2025.json',
}

# Read CVE codes
cves = pd.read_csv(all_cves, usecols=["cve"])["cve"].tolist()

# Load all JSON data once
data_by_year = {}
for year, path in source_files.items():
    with open(path, encoding="utf-8") as f:
        data_by_year[year] = json.load(f)

cve_to_source_code = {}

def find_github_refs(cve, vulnerabilities):
    """Return all GitHub references for a CVE, always as a list."""
    for item in vulnerabilities:
        if item.get("cve", {}).get("id") == cve:
            refs = item.get("cve", {}).get("references", [])
            github_links = [r["url"] for r in refs if "github.com" in r.get("url", "")]
            return github_links if github_links else ["NA"]
    return ["NA"]

for cve in cves:
    for year in source_files.keys():
        if f"-{year}-" in cve:
            cve_to_source_code[cve] = find_github_refs(
                cve, data_by_year[year].get("vulnerabilities", [])
            )
            break
    else:
        print(f"CVE {cve} not matched to any source file")


# Second iteration for available NAs

# cve_to_source_code = json.load(open('../Data_Files/cve_to_source_code.json', encoding="utf-8"))

# for cve in cve_to_source_code:
#     if cve_to_source_code[cve] == ["NA"]:
#         for year in source_files.keys():
#             if f"-{year}-" in cve:
#                 cve_to_source_code[cve] = find_github_refs(
#                     cve, data_by_year[year].get("vulnerabilities", [])
#                 )
#                 break

# Save the results
with open('../Data_Files/cve_to_source_code.json', 'w', encoding="utf-8") as f:
    json.dump(cve_to_source_code, f, indent=4)
