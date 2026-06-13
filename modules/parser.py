import re
import ipaddress

def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except:
        return False

def extract_iocs(text):
    raw_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    urls = re.findall(r'https?://[^\s]+', text)
    emails = re.findall(r'[\w\.-]+@[\w\.-]+\.\w+', text)
    hashes = re.findall(r'\b[a-fA-F0-9]{32,64}\b', text)

    # domains not preceded by @
    domains = re.findall(r'(?<!@)\b[a-zA-Z0-9.-]+\.(?:com|net|org|ru|io)\b', text)

    # validate IPs
    ips = [ip for ip in raw_ips if valid_ip(ip)]

    return {
        "IPs": list(set(ips)),
        "URLs": list(set(urls)),
        "Emails": list(set(emails)),
        "Domains": list(set(domains)),
        "Hashes": list(set(hashes))
    }
