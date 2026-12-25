import requests
import dns.resolver
import re
import hashlib
import phonenumbers
from phonenumbers import geocoder, carrier, timezone
import whois
from concurrent.futures import ThreadPoolExecutor
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS

class OSINTCollector:
    def __init__(self):
        self.headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}

    # 1. فحص الحسابات بالتوازي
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
            "Keybase": f"https://keybase.io{username}",
            "Spotify": f"https://spotify.com{username}",
            "Steam": f"https://steamcommunity.com{username}",
            "Pastebin": f"https://pastebin.com{username}",
            "HackerNews": f"https://ycombinator.com{username}"
        }
        found = []
        with ThreadPoolExecutor(max_workers=15) as executor:
            results = executor.map(self._check_single_platform, platforms.items())
            for res in results:
                if res:
                    found.append(res)
        return found

    # 2 & 3 & 4. استطلاع النطاقات الشامل (DNS + GeoIP + Subdomains + WHOIS)
    def scan_domain_full(self, domain: str):
        records = {"A": [], "MX": [], "NS": [], "TXT": []}
        for r_type in records.keys():
            try:
                answers = dns.resolver.resolve(domain, r_type)
                records[r_type] = [rdata.to_text() for rdata in answers]
            except Exception:
                records[r_type] = []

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
                        "ISP": geo_res.get("isp"),
                        "ASN": geo_res.get("as")
                    }
            except Exception:
                pass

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

        whois_info = {}
        try:
            w = whois.whois(domain)
            whois_info = {
                "Registrar": str(w.registrar),
                "Creation_Date": str(w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date),
                "Expiration_Date": str(w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date),
                "Country": str(w.country)
            }
        except Exception:
            whois_info = {"Status": "WHOIS محمي أو غير متاح"}

        return {
            "dns": records,
            "geo": geo_info,
            "whois": whois_info,
            "subdomains": list(subdomains)[:35]
        }

    # 5. استخبارات البريد الإلكتروني
    def scan_email(self, email: str):
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            return {"valid": False, "error": "صيغة البريد الإلكتروني غير صحيحة"}

        user_part, domain_part = email.split("@")
        mx_records = []
        try:
            answers = dns.resolver.resolve(domain_part, "MX")
            mx_records = [rdata.to_text() for rdata in answers]
        except Exception:
            pass

        linked_profiles = self.scan_username(user_part)
        email_hash = hashlib.md5(email.strip().lower().encode('utf-8')).hexdigest()
        gravatar_url = f"https://gravatar.com{email_hash}?d=404"
        has_gravatar = False
        try:
            if requests.get(gravatar_url, timeout=5).status_code == 200:
                has_gravatar = True
        except Exception:
            pass

        return {
            "valid": True,
            "email": email,
            "domain": domain_part,
            "mx_records": mx_records,
            "has_gravatar": has_gravatar,
            "gravatar_url": f"https://gravatar.com{email_hash}" if has_gravatar else None,
            "linked_profiles": linked_profiles
        }

    # 6 & 7. تفكيك الروابط وفحص الترويسات الأمنية
    def analyze_url(self, url: str):
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        try:
            res = requests.get(url, headers=self.headers, timeout=8, allow_redirects=True)
            redirect_chain = [r.url for r in res.history] + [res.url]
            sec_headers = {
                "Strict-Transport-Security (HSTS)": res.headers.get("Strict-Transport-Security", "❌ مفقود"),
                "Content-Security-Policy (CSP)": res.headers.get("Content-Security-Policy", "❌ مفقود"),
                "X-Frame-Options": res.headers.get("X-Frame-Options", "❌ مفقود"),
                "X-XSS-Protection": res.headers.get("X-XSS-Protection", "❌ مفقود"),
                "Server": res.headers.get("Server", "مخفي")
            }
            return {
                "status": "SUCCESS",
                "final_url": res.url,
                "status_code": res.status_code,
                "redirects": redirect_chain,
                "security_headers": sec_headers
            }
        except Exception as e:
            return {"status": "ERROR", "message": str(e)}

    # 8. جنائيات الصور (EXIF & GPS)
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
        return float(value[0]) + (float(value[1]) / 60.0) + (float(value[2]) / 3600.0)

    # 9. تحليل أرقام الهواتف الدولية
    def analyze_phone(self, phone_str: str):
        try:
            parsed = phonenumbers.parse(phone_str, None)
            if not phonenumbers.is_valid_number(parsed):
                return {"valid": False, "error": "الرقم غير صالح. تأكد من إضافة مفتاح الدولة مثل +964"}
            return {
                "valid": True,
                "International_Format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "Country_Region": geocoder.description_for_number(parsed, "en"),
                "Carrier_ISP": carrier.name_for_number(parsed, "en") or "غير محدد",
                "Timezones": list(timezone.time_zones_for_number(parsed))
            }
        except Exception as e:
            return {"valid": False, "error": f"خطأ في تحليل الرقم: {str(e)}"}

    # 10. مولّد الدوارك الاستخباراتي (Smart Dorks)
    def generate_dorks(self, target: str):
        return {
            "ملفات PDF ووثائق عامة": f'site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx',
            "صفحات تسجيل الدخول ولوحات التحكم": f'site:{target} inurl:admin OR inurl:login OR inurl:dashboard',
