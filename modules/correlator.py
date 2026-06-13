from collections import Counter

def correlate(all_iocs):
    counter = Counter(all_iocs)

    results = []

    for ioc, count in counter.items():
        if count >= 3:
            severity = "High"
        elif count == 2:
            severity = "Medium"
        else:
            severity = "Low"

        results.append({
            "indicator": ioc,
            "count": count,
            "severity": severity
        })

    return results
