import os

def generate_blocklists(results):
    os.makedirs("output", exist_ok=True)

    ips = []
    domains = []
    hashes = []

    for category, values in results.items():
        if category == "IPs":
            ips.extend(values)

        elif category == "Domains":
            domains.extend(values)

        elif category == "Hashes":
            hashes.extend(values)

    with open("output/blocklist_ips.txt", "w") as f:
        for item in sorted(set(ips)):
            f.write(item + "\n")

    with open("output/blocklist_domains.txt", "w") as f:
        for item in sorted(set(domains)):
            f.write(item + "\n")

    with open("output/blocklist_hashes.txt", "w") as f:
        for item in sorted(set(hashes)):
            f.write(item + "\n")
