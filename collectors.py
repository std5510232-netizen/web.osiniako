import requests
import dns.resolver
from concurrent.futures import ThreadPoolExecutor
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS

class OSINTCollector:
    def __init__(self):
        self.headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}

    def _check_single_platform(self, platform_data):
        platform, url = platform_data
        try:
            res = requests.get(url, headers=self.headers, timeout=6, allow_redirects=True)
            if res.status_code == 200:
                return {"platform": platform, "url": url, "status": "ACTIVE"}
        except requests.RequestException:
            pass
        return None

    def scan_username(self, username: str):
        platforms = {
            "GitHub": f"https://github.com{username}",
            "GitLab": f"https://gitlab.com{username}",
            "Reddit": f"https://reddit.com{username}",
            "Medium": f"https://medium.com@{username}",
            "Dev.to": f"https://dev.to{username}",
            "Pinterest": f"https://pinterest.com{username}/",
            "Telegram": f"https://t.me{username}",
            "TikTok": f"https://tiktok.com@{username}",
            "Instagram": f"https://instagram.com{username}/",
            "X (Twitter)": f"https://x.com{username}",
            "YouTube": f"https://youtube.com@{username}",
            "Twitch": f"https://twitch.tv{username}",
            "SoundCloud": f"https://soundcloud.com{username}",
            "Behance": f"https://behance.net{username}",
            "Dribbble": f"https://dribbble.com{username}",
            "Vimeo": f"https://vimeo.com{username}",
            "About.me": f"https://about.me{username}",
            "Linktree": f"https://linktr.ee{username}",
            "Patreon": f"https://patreon.com{username}",
            "Keybase": f"https://keybase.io{username}"
        }
        
        found = []
        with ThreadPoolExecutor(max_workers=10) as executor:
            results = executor.map(self._check_single_platform, platforms.items())
            for res in results:
                if res:
                    found.append(res)
        return found

    def scan_domain_full(self, domain: str):
        records = {"A": [], "MX": [], "NS": [], "TXT": []}
        for r_type in records.keys():
            try:
                answers = dns.resolver.resolve(domain, r_type)
                records[r_type] = [rdata.to_text() for rdata in answers]
            except Exception:
                records[r_type] = []
        
        # تحديد الموقع الجغرافي لأول IP
        geo_info = {}
        if records["A"]:
            try:
                ip = records["A"][0]
                geo_res = requests.get(f"http://ip-api.com{ip}", timeout=5).json()
                if geo_res.get("status") == "success":
                    geo_info = {
                        "IP": ip,
                        "Country": geo_res.get("country"),
                        "City": geo_res.get("city"),
                        "ISP": geo_res.get("isp")
                    }
            except Exception:
                pass

        # استخراج النطاقات الفرعية من سجلات الشهادات العامة (crt.sh)
        subdomains = set()
        try:
            crt_url = f"https://crt.sh%.{domain}&output=json"
            crt_res = requests.get(crt_url, timeout=8)
            if crt_res.status_code == 200:
                for entry in crt_res.json():
                    name_val = entry.get("name_value", "")
                    for sub in name_val.split("\n"):
                        if "*" not in sub and sub.endswith(domain):
                            subdomains.add(sub.strip())
        except Exception:
            pass

        return {
            "dns": records,
            "geo": geo_info,
            "subdomains": list(subdomains)[:25]  # أول 25 نطاق فرعي لتسريع العرض
        }

    def extract_image_metadata(self, image_file):
        img = Image.open(image_file)
        exif_data = img._getexif()
        metadata = {"Format": img.format, "Mode": img.mode, "Size": f"{img.size[0]}x{img.size[1]}"}
        gps_coords = None

        if exif_data:
            gps_info = {}
            for tag_id, value in exif_data.items():
                tag = TAGS.get(tag_id, tag_id)
                if tag == "GPSInfo":
                    for key in value.keys():
                        sub_tag = GPSTAGS.get(key, key)
                        gps_info[sub_tag] = value[key]
                else:
                    if isinstance(value, bytes):
                        continue
                    metadata[str(tag)] = str(value)

            if "GPSLatitude" in gps_info and "GPSLongitude" in gps_info:
                lat = self._convert_to_degrees(gps_info["GPSLatitude"])
                if gps_info.get("GPSLatitudeRef") != "N":
                    lat = -lat
                lon = self._convert_to_degrees(gps_info["GPSLongitude"])
                if gps_info.get("GPSLongitudeRef") != "E":
                    lon = -lon
                gps_coords = {"lat": lat, "lon": lon}

        return metadata, gps_coords

    def _convert_to_degrees(self, value):
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return d + (m / 60.0) + (s / 3600.0)
