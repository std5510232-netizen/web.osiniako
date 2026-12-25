import requests
import dns.resolver

class OSINTCollector:
    def __init__(self):
        self.headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}

    def scan_username(self, username: str):
        platforms = {
            "GitHub": f"https://github.com{username}",
            "Reddit": f"https://reddit.com{username}",
            "Medium": f"https://medium.com@{username}",
            "Dev.to": f"https://dev.to{username}",
            "GitLab": f"https://gitlab.com{username}",
            "Pinterest": f"https://pinterest.com{username}/"
        }
        found = []
        for platform, url in platforms.items():
            try:
                res = requests.get(url, headers=self.headers, timeout=5)
                if res.status_code == 200:
                    found.append({"platform": platform, "url": url})
            except requests.RequestException:
                continue
        return found

    def scan_domain(self, domain: str):
        records = {"A": [], "MX": [], "NS": []}
        for r_type in records.keys():
            try:
                answers = dns.resolver.resolve(domain, r_type)
                records[r_type] = [rdata.to_text() for rdata in answers]
            except Exception:
                records[r_type] = []
        return records
