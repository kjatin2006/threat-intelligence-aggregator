from modules.loader import load_file
from modules.parser import extract_iocs
from modules.correlator import correlate
from modules.blocklist import generate_blocklists
from modules.reporter import generate_report

files = [
    "feeds/sample_feed1.txt",
    "feeds/sample_feed2.txt"
]

all_iocs = []
last_results = None

for file in files:
    data = load_file(file)
    results = extract_iocs(data)
    last_results = results

    for category in results:
        all_iocs.extend(results[category])

correlated = correlate(all_iocs)

print("=== Correlated Indicators ===\n")

for item in correlated:
    print(f"{item['indicator']} | Seen: {item['count']} | Risk: {item['severity']}")

generate_blocklists(last_results)
generate_report(files, all_iocs, correlated)

print("\nReports generated in output folder.")
