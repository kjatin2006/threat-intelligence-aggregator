import json
import os

def generate_report(files, all_iocs, correlated):
    os.makedirs("output", exist_ok=True)

    total_feeds = len(files)
    total_iocs = len(all_iocs)
    unique_iocs = len(set(all_iocs))

    high_risk = [x for x in correlated if x["severity"] == "High"]
    medium_risk = [x for x in correlated if x["severity"] == "Medium"]

    # TXT report
    with open("output/report.txt", "w") as f:
        f.write("THREAT INTELLIGENCE REPORT\n")
        f.write("=" * 40 + "\n")
        f.write(f"Feeds Processed: {total_feeds}\n")
        f.write(f"Total Indicators: {total_iocs}\n")
        f.write(f"Unique Indicators: {unique_iocs}\n")
        f.write(f"Medium Risk Indicators: {len(medium_risk)}\n")
        f.write(f"High Risk Indicators: {len(high_risk)}\n\n")

        f.write("Top Correlated Indicators:\n")
        for item in correlated:
            f.write(
                f"{item['indicator']} | Seen {item['count']} | {item['severity']}\n"
            )

    # JSON report
    data = {
        "feeds_processed": total_feeds,
        "total_indicators": total_iocs,
        "unique_indicators": unique_iocs,
        "medium_risk": len(medium_risk),
        "high_risk": len(high_risk),
        "correlated_results": correlated
    }

    with open("output/report.json", "w") as f:
        json.dump(data, f, indent=4)
