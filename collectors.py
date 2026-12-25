import requests
import dns.resolver
import re
import hashlib
import phonenumbers
from phonenumbers import geocoder, carrier, timezone
import whois
from io import BytesIO
from pypdf import PdfReader
from concurrent.futures import ThreadPoolExecutor
from PIL import Image, ImageChops, ImageEnhance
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
            crt_url = f"https://crt.sh.{domain}&output=json"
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

        return {"dns": records, "geo": geo_info, "whois": whois_info, "subdomains": list(subdomains)[:35]}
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
        gravatar_base = f"https://gravatar.com{email_hash}"
        has_gravatar = False
        try:
            if requests.get(f"{gravatar_base}?d=404", timeout=5).status_code == 200:
                has_gravatar = True
        except Exception:
            pass
        return {
            "valid": True, "email": email, "domain": domain_part,
            "mx_records": mx_records, "has_gravatar": has_gravatar,
            "gravatar_url": gravatar_base if has_gravatar else None,
            "linked_profiles": linked_profiles
        }

    def analyze_phone(self, phone_str: str):
        try:
            parsed = phonenumbers.parse(phone_str, None)
            if not phonenumbers.is_valid_number(parsed):
                return {"valid": False, "error": "الرقم غير صالح. أضف مفتاح الدولة مثل +964"}
            return {
                "valid": True,
                "International": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "Country": geocoder.description_for_number(parsed, "en"),
                "Carrier": carrier.name_for_number(parsed, "en") or "غير محدد",
                "Timezones": list(timezone.time_zones_for_number(parsed))
            }
        except Exception as e:
            return {"valid": False, "error": str(e)}

    def analyze_url(self, url: str):
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        try:
            res = requests.get(url, headers=self.headers, timeout=8, allow_redirects=True)
            redirect_chain = [r.url for r in res.history] + [res.url]
            sec_headers = {
                "HSTS": res.headers.get("Strict-Transport-Security", "❌ مفقود"),
                "CSP": res.headers.get("Content-Security-Policy", "❌ مفقود"),
                "X-Frame-Options": res.headers.get("X-Frame-Options", "❌ مفقود"),
                "Server": res.headers.get("Server", "مخفي")
            }
            return {"status": "SUCCESS", "final_url": res.url, "status_code": res.status_code, "redirects": redirect_chain, "security_headers": sec_headers}
        except Exception as e:
            return {"status": "ERROR", "message": str(e)}

    def scan_tech_and_robots(self, domain: str):
        base_url = "https://" + domain.replace("https://", "").replace("http://", "").strip("/")
        tech = []
        robots_txt = "غير متاح"
        try:
            res = requests.get(base_url, headers=self.headers, timeout=7)
            html = res.text.lower()
            if "wp-content" in html:
                tech.append("WordPress")
            if "__next" in html or "_next/static" in html:
                tech.append("Next.js / React")
            if "shopify" in html:
                tech.append("Shopify")
            if "cloudflare" in str(res.headers).lower():
                tech.append("Cloudflare CDN/WAF")
            if "x-powered-by" in res.headers:
                tech.append(res.headers["x-powered-by"])
        except Exception:
            pass
        try:
            r_res = requests.get(f"{base_url}/robots.txt", headers=self.headers, timeout=5)
            if r_res.status_code == 200:
                robots_txt = r_res.text[:1500]
        except Exception:
            pass
        return {"tech": tech if tech else ["لم يتم التعرف على تقنيات واضحة"], "robots": robots_txt}

    def check_lookalike_domains(self, domain: str):
        parts = domain.split(".")
        if len(parts) < 2:
            return []
        name, ext = parts[0], ".".join(parts[1:])
        variants = [
            f"{name}-login.{ext}", f"{name}-secure.{ext}", f"{name}-support.{ext}",
            f"{name}s.{ext}", f"my-{name}.{ext}", f"{name}.net", f"{name}.org", f"{name}.io"
        ]
        active_fakes = []
        for v in variants:
            if v == domain:
                continue
            try:
                answers = dns.resolver.resolve(v, "A")
                ips = [r.to_text() for r in answers]
                active_fakes.append({"domain": v, "ips": ips})
            except Exception:
                pass
        return active_fakes

    def trace_crypto_wallet(self, coin: str, address: str):
        try:
            if coin == "Bitcoin (BTC)":
                res = requests.get(f"https://blockchain.info{address}", timeout=8).json()
                return {
                    "Address": address,
                    "Total_Received_BTC": res.get("total_received", 0) / 1e8,
                    "Total_Sent_BTC": res.get("total_sent", 0) / 1e8,
                    "Final_Balance_BTC": res.get("final_balance", 0) / 1e8,
                    "Transactions_Count": res.get("n_tx", 0)
                }
            else:
                res = requests.get(f"https://blockcypher.com{address}/balance", timeout=8).json()
                return {
                    "Address": address,
                    "Balance_ETH": res.get("balance", 0) / 1e18,
                    "Total_Received_ETH": res.get("total_received", 0) / 1e18,
                    "Transactions_Count": res.get("n_tx", 0)
                }
        except Exception as e:
            return {"error": "تعذر جلب بيانات المحفظة أو العنوان غير صحيح: " + str(e)}

    def perform_ela(self, image_file):
        orig = Image.open(image_file).convert("RGB")
        buf = BytesIO()
        orig.save(buf, "JPEG", quality=90)
        buf.seek(0)
        resaved = Image.open(buf)
        ela_img = ImageChops.difference(orig, resaved)
        extrema = ela_img.getextrema()
        max_diff = max([ex[1] for ex in extrema]) or 1
        scale = 255.0 / max_diff
        ela_img = ImageEnhance.Brightness(ela_img).enhance(scale)
        return ela_img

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
                        gps_info[GPSTAGS.get(key, key)] = value[key]
                elif not isinstance(value, bytes):
                    metadata[str(tag)] = str(value)
            if "GPSLatitude" in gps_info and "GPSLongitude" in gps_info:
                lat = float(gps_info["GPSLatitude"][0]) + float(gps_info["GPSLatitude"][1])/60 + float(gps_info["GPSLatitude"][2])/3600
                if gps_info.get("GPSLatitudeRef") != "N":
                    lat = -lat
                lon = float(gps_info["GPSLongitude"][0]) + float(gps_info["GPSLongitude"][1])/60 + float(gps_info["GPSLongitude"][2])/3600
                if gps_info.get("GPSLongitudeRef") != "E":
                    lon = -lon
                gps_coords = {"lat": lat, "lon": lon}
        return metadata, gps_coords

    def extract_pdf_metadata(self, pdf_file):
        reader = PdfReader(pdf_file)
        info = reader.metadata or {}
        clean_info = {str(k).replace("/", ""): str(v) for k, v in info.items()}
        clean_info["Total_Pages"] = len(reader.pages)
        return clean_info

    def generate_dorks(self, target: str):
        return {
            "وثائق وملفات عامة": f'site:{target} filetype:pdf OR filetype:docx OR filetype:xlsx',
            "لوحات تحكم وصفحات دخول": f'site:{target} inurl:admin OR inurl:login OR inurl:dashboard',
            "ملفات إعدادات وسجلات": f'site:{target} ext:env OR ext:log OR ext:sql OR ext:bak',
            "بحث في GitHub": f'"{target}" password OR api_key OR secret site:github.com',
            "مواقع التسريبات النصية": f'"{target}" site:pastebin.com OR site:trello.com'
        }



    def inspect_ssl_cert(self, domain: str):
        import ssl, socket
        clean_dom = domain.replace("https://", "").replace("http://", "").split("/")[0]
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=clean_dom) as s:
                s.settimeout(6)
                s.connect((clean_dom, 443))
                cert = s.getpeercert()
            return {
                "Domain": clean_dom,
                "Issuer": dict(x[0] for x in cert.get("issuer", [])),
                "Subject": dict(x[0] for x in cert.get("subject", [])),
                "Valid_From": cert.get("notBefore"),
                "Valid_Until": cert.get("notAfter"),
                "Serial_Number": cert.get("serialNumber")
            }
        except Exception as e:
            return {"error": f"تعذر فحص شهادة SSL: {str(e)}"}

    def inspect_ip_address(self, ip: str):
        import socket
        try:
            hostname = "غير متاح"
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                pass
            res = requests.get(f"http://ip-api.com{ip}?fields=status,message,country,regionName,city,zip,lat,lon,isp,org,as,reverse,mobile,proxy,hosting", timeout=6).json()
            if res.get("status") == "success":
                res["Reverse_DNS"] = hostname
                return res
            return {"error": res.get("message", "فشل الاستعلام عن الـ IP")}
        except Exception as e:
            return {"error": str(e)}

    def get_reverse_image_links(self, image_url: str):
        import urllib.parse
        encoded = urllib.parse.quote(image_url)
        return {
            "Yandex Images (الأقوى للوجوه والأشخاص)": f"https://yandex.com{encoded}",
            "Google Lens (تتبع المصادر والأماكن)": f"https://google.com{encoded}",
            "TinEye (كشف أقدم نسخة للصورة)": f"https://tineye.com{encoded}",
            "Bing Visual Search": f"https://bing.com:{encoded}"
        }
