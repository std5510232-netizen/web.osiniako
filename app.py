import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import json
import urllib.parse
from streamlit_agraph import agraph, Node, Edge, Config
from collectors import OSINTCollector

st.set_page_config(page_title="VIP OSINT // BLUE MATRIX V6", page_icon="💠", layout="wide")

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "tool_idx" not in st.session_state:
    st.session_state.tool_idx = 0

# ================= تعريف الوحدات الـ 12 مع خلفية ماتريكس زرقاء مخصصة لكل وحدة =================
TOOLS = [
    {"title": "1. 👤 تتبع الحسابات (24+ منصة)", "desc": "يمسح 24 منصة رقمية واجتماعية بالتوازي للكشف عن الحسابات المرتبطة باسم المستخدم ورسم خريطة الارتباطات.", "benefit": "تحديد البصمة الرقمية للأهداف وكشف تواجدهم عبر المنصات.", "hue": "#00d4ff", "speed": 35, "size": 14},
    {"title": "2. 🌐 استطلاع النطاقات و WHOIS", "desc": "يفحص سجلات DNS، الموقع الجغرافي للسيرفر، بيانات مالك النطاق، ويستخرج النطاقات الفرعية المخفية.", "benefit": "تحليل البنية التحتية للمواقع واكتشاف الخوادم المرتبطة.", "hue": "#0099ff", "speed": 42, "size": 16},
    {"title": "3. 📧 استخبارات البريد الإلكتروني", "desc": "يفحص خوادم البريد (MX)، يتحقق من وجود صورة مرتبطة في Gravatar، ويبحث عن حسابات بنفس المعرّف.", "benefit": "التحقق من البريد الإلكتروني وكشف الهويات المرتبطة به.", "hue": "#38bdf8", "speed": 38, "size": 13},
    {"title": "4. 📱 تحليل أرقام الهواتف الدولية", "desc": "يحدد الدولة، المنطقة، شركة الاتصالات المزودة للخط، والمنطقة الزمنية لأي رقم دولي دون الاتصال به.", "benefit": "معرفة مصدر الأرقام المجهولة وشبكة الاتصالات التابعة لها.", "hue": "#0ea5e9", "speed": 45, "size": 15},
    {"title": "5. 🔗 فحص الروابط والترويسات الأمنية", "desc": "يتتبع مسار التحويلات المخفية لأي رابط مختصر دون فتحه، ويقيّم إعدادات الحماية الأمنية للموقع.", "benefit": "تجنب روابط التصيد والاحتيال وكشف الوجهة الحقيقية للروابط.", "hue": "#0284c7", "speed": 30, "size": 14},
    {"title": "6. ⚙️ كاشف تقنيات المواقع و robots.txt", "desc": "يكشف أنظمة إدارة المحتوى، لغات البرمجة، خوادم الحماية، ويقرأ المسارات الممنوعة في ملف robots.txt.", "benefit": "معرفة التقنيات التي بُني بها الموقع واستكشاف مساراته.", "hue": "#60a5fa", "speed": 40, "size": 17},
    {"title": "7. 🛡️ كاشف النطاقات المزيفة (Phishing)", "desc": "يفحص النطاقات المشابهة لاسم شركة أو موقع معين للتحقق مما إذا كانت مسجلة وتُستخدم في انتحال الهوية.", "benefit": "حماية العلامات التجارية واكتشاف مواقع التصيد مبكراً.", "hue": "#3b82f6", "speed": 33, "size": 14},
    {"title": "8. 💰 تتبع محافظ العملات الرقمية", "desc": "يستعلم من البلوكشين العام عن رصيد المحفظة، إجمالي المبالغ المستلمة والمرسلة، وعدد المعاملات (BTC/ETH).", "benefit": "تتبع التدفقات المالية المفتوحة على شبكات البلوكشين.", "hue": "#2563eb", "speed": 48, "size": 15},
    {"title": "9. 🔬 كاشف تعديل الصور (ELA Forensics)", "desc": "يحلل مستويات ضغط الصورة (Error Level Analysis) لإظهار المناطق التي تم تعديلها أو إضافتها ببرامج التصميم.", "benefit": "كشف التلاعب البصري والصور المفبركة في التحقيقات.", "hue": "#1d4ed8", "speed": 36, "size": 13},
    {"title": "10. 📸 جنائيات الصور والموقع الجغرافي", "desc": "يستخرج البيانات المخفية (EXIF) مثل نوع الكاميرا وتاريخ الالتقاط وإحداثيات GPS ويعرضها على الخريطة.", "benefit": "تحديد مكان وزمان التقاط الصور بدقة.", "hue": "#00f0ff", "speed": 40, "size": 16},
    {"title": "11. 📄 تحليل البيانات الوصفية لملفات PDF", "desc": "يفحص ملفات PDF لاستخراج اسم المؤلف، البرنامج المستخدم في الإنشاء، وتاريخ التعديل وعدد الصفحات.", "benefit": "كشف هوية منشئ المستندات والملفات المتداولة.", "hue": "#7dd3fc", "speed": 44, "size": 14},
    {"title": "12. 🎯 مولّد أوامر البحث المتقدمة (Dorks)", "desc": "يولّد أوامر بحث استخباراتية جاهزة للعثور على المستندات العامة، صفحات الدخول، أو البيانات المؤرشفة.", "benefit": "الوصول السريع والدقيق للمعلومات المتاحة في محركات البحث.", "hue": "#00b4d8", "speed": 32, "size": 15}
]

cur = TOOLS[st.session_state.tool_idx]

# ================= خلفية الماتريكس الزرقاء الديناميكية حسب الزر المختار =================
matrix_html = f"""
<canvas id="blueMatrix" style="position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: -1; opacity: 0.30; pointer-events: none;"></canvas>
<script>
const canvas = window.parent.document.getElementById('blueMatrix') || document.getElementById('blueMatrix');
if (canvas) {{
    const ctx = canvas.getContext('2d');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const chars = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン0123456789ABCDEF';
    const fontSize = {cur['size']};
    const columns = canvas.width / fontSize;
    const drops = Array(Math.floor(columns)).fill(1);
    if (window.parent.matrixInterval) clearInterval(window.parent.matrixInterval);
    window.parent.matrixInterval = setInterval(function() {{
        ctx.fillStyle = 'rgba(2, 8, 22, 0.09)';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '{cur['hue']}';
        ctx.font = fontSize + 'px monospace';
        for (let i = 0; i < drops.length; i++) {{
            const text = chars.charAt(Math.floor(Math.random() * chars.length));
            ctx.fillText(text, i * fontSize, drops[i] * fontSize);
            if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
            drops[i]++;
        }}
    }}, {cur['speed']});
}}
</script>
"""

st.markdown(f"""
    <style>
    .stApp {{ background-color: rgba(3, 10, 24, 0.87) !important; color: {cur['hue']}; font-family: 'Courier New', monospace; }}
    h1, h2, h3, label {{ color: {cur['hue']} !important; text-shadow: 0 0 10px {cur['hue']}88; }}
    .stTextInput>div>div>input, .stSelectbox>div>div {{ background-color: #06142e !important; color: #ffffff !important; border: 1px solid {cur['hue']} !important; }}
    .stButton>button {{ background: linear-gradient(45deg, #001f4d, #0055cc); color: #ffffff !important; font-weight: bold; border: 1px solid {cur['hue']} !important; box-shadow: 0 0 12px {cur['hue']}66; width: 100%; }}
    .stButton>button:hover {{ background: {cur['hue']} !important; color: #000000 !important; box-shadow: 0 0 25px {cur['hue']}; }}
    .info-card {{ background: rgba(6, 20, 46, 0.88); border-left: 5px solid {cur['hue']}; border: 1px solid {cur['hue']}55; padding: 18px; border-radius: 8px; margin-bottom: 20px; }}
    </style>
""", unsafe_allow_html=True)

components.html(matrix_html, height=0, width=0)

VIP_PASSCODE = "VIP2026"
if not st.session_state.authenticated:
    st.markdown("<br><br>", unsafe_allow_html=True)
    c1, c2, c3 = st.columns([1, 1.5, 1])
    with c2:
        st.markdown("## 💠 [ BLUE MATRIX // VIP OSINT V6.0 ]")
        st.info("النظام محمي. أدخل رمز التصريح الأمني للمتابعة (VIP2026).")
        pwd = st.text_input("رمز الدخول:", type="password", placeholder="أدخل الرمز...")
        if st.button("🔓 فتح بوابة النظام"):
            if pwd == VIP_PASSCODE:
                st.session_state.authenticated = True
                st.rerun()
            else:
                st.error("⛔ رمز الدخول مرفوض!")
    st.stop()

top1, top2 = st.columns([5, 1])
with top1:
    st.title("💠 [ VIP OSINT // BLUE MATRIX COMMAND V6.0 ]")
with top2:
    st.write("")
    if st.button("🔒 قفل"):
        st.session_state.authenticated = False
        st.rerun()

nav_prev, nav_sel, nav_next = st.columns([1, 3, 1])
with nav_prev:
    if st.button("◀ السابق"):
        st.session_state.tool_idx = (st.session_state.tool_idx - 1) % len(TOOLS)
        st.rerun()
with nav_sel:
    titles = [t["title"] for t in TOOLS]
    chosen = st.selectbox("اختر الأداة:", titles, index=st.session_state.tool_idx, label_visibility="collapsed")
    if titles.index(chosen) != st.session_state.tool_idx:
        st.session_state.tool_idx = titles.index(chosen)
        st.rerun()
with nav_next:
    if st.button("التالي ▶"):
        st.session_state.tool_idx = (st.session_state.tool_idx + 1) % len(TOOLS)
        st.rerun()

st.markdown(f"""
<div class="info-card">
    <h3>{cur['title']}</h3>
    <p style="color: #e0f7ff; font-size: 15px;"><b>📌 آلية العمل:</b> {cur['desc']}</p>
    <p style="color: {cur['hue']}; font-size: 14px; margin-bottom: 0;"><b>💡 الفائدة الاستخباراتية:</b> {cur['benefit']}</p>
</div>
""", unsafe_allow_html=True)

collector = OSINTCollector()
idx = st.session_state.tool_idx
if idx == 0:
    c1, c2 = st.columns([3, 1])
    target_user = c1.text_input("اسم المستخدم (Username):", placeholder="مثال: torvalds")
    c2.write(""); c2.write("")
    if c2.button("🚀 مسح الحسابات") and target_user:
        with st.spinner("جاري مسح 24 منصة..."):
            res = collector.scan_username(target_user)
        if res:
            st.progress(min(len(res) * 8, 100) / 100, text=f"مؤشر الانكشاف: {min(len(res)*8, 100)}%")
            g1, g2 = st.columns([2, 1])
            with g1:
                nodes = [Node(id=target_user, label=target_user, size=30, color="#ff0055", shape="diamond")]
                edges = []
                for item in res:
                    nid = item['platform'] + "_" + target_user
                    nodes.append(Node(id=nid, label=item['platform'], size=20, color="#00d4ff"))
                    edges.append(Edge(source=target_user, target=nid, label="ACTIVE", color="#00d4ff88"))
                agraph(nodes=nodes, edges=edges, config=Config(width=700, height=450, directed=True, physics=True))
            with g2:
                st.metric("الحسابات المكتشفة", len(res))
                st.download_button("📥 تحميل CSV", pd.DataFrame(res).to_csv(index=False).encode('utf-8'), f"{target_user}.csv")
                for item in res:
                    st.success(f"**{item['platform']}**: [فتح الرابط]({item['url']})")
        else:
            st.warning("لم يتم العثور على حسابات عامة.")

elif idx == 1:
    c1, c2 = st.columns([3, 1])
    target_dom = c1.text_input("النطاق (Domain):", placeholder="مثال: openai.com")
    c2.write(""); c2.write("")
    if c2.button("📡 فحص النطاق") and target_dom:
        with st.spinner("جاري تحليل البنية التحتية..."):
            d_data = collector.scan_domain_full(target_dom)
        g1, g2 = st.columns([2, 1])
        with g1:
            nodes = [Node(id=target_dom, label=target_dom, size=30, color="#ff0055", shape="diamond")]
            edges = []
            for rt, vals in d_data["dns"].items():
                for v in vals:
                    nodes.append(Node(id=v, label=f"{rt}: {v[:20]}", size=18, color="#ffaa00"))
                    edges.append(Edge(source=target_dom, target=v, label=rt))
            for sub in d_data["subdomains"]:
                if sub != target_dom:
                    nodes.append(Node(id=sub, label=sub, size=15, color="#00d4ff"))
                    edges.append(Edge(source=target_dom, target=sub, label="SUB"))
            agraph(nodes=nodes, edges=edges, config=Config(width=700, height=480, directed=True, physics=True))
        with g2:
            st.subheader("📍 الموقع الجغرافي"); st.json(d_data["geo"])
            st.subheader("📜 سجل WHOIS"); st.json(d_data["whois"])
            st.text_area("النطاقات الفرعية:", "\n".join(d_data["subdomains"]), height=120)

elif idx == 2:
    c1, c2 = st.columns([3, 1])
    target_email = c1.text_input("البريد الإلكتروني:", placeholder="example@domain.com")
    c2.write(""); c2.write("")
    if c2.button("🔍 تحليل البريد") and target_email:
        e_data = collector.scan_email(target_email)
        if not e_data["valid"]: st.error(e_data["error"])
        else:
            ec1, ec2 = st.columns(2)
            ec1.json({"Domain": e_data["domain"], "MX": e_data["mx_records"], "Gravatar": e_data["has_gravatar"]})
            if e_data["gravatar_url"]: ec1.image(e_data["gravatar_url"], width=120)
            for p in e_data["linked_profiles"]:
                ec2.success(f"**{p['platform']}**: [عرض الحساب]({p['url']})")

elif idx == 3:
    c1, c2 = st.columns([3, 1])
    target_phone = c1.text_input("رقم الهاتف مع مفتاح الدولة:", placeholder="+9647800000000")
    c2.write(""); c2.write("")
    if c2.button("📱 تحليل الرقم") and target_phone:
        p_data = collector.analyze_phone(target_phone)
        st.json(p_data) if p_data["valid"] else st.error(p_data["error"])

elif idx == 4:
    c1, c2 = st.columns([3, 1])
    target_url = c1.text_input("الرابط المشبوه أو المختصر:", placeholder="https://bit.ly...")
    c2.write(""); c2.write("")
    if c2.button("🛡️ تفكيك الرابط") and target_url:
        u_data = collector.analyze_url(target_url)
        if u_data["status"] == "SUCCESS":
            st.success(f"الوجهة النهائية: `{u_data['final_url']}`")
            st.write("مسار التحويلات:", u_data["redirects"])
            st.json(u_data["security_headers"])
        else:
            st.error(u_data["message"])

elif idx == 5:
    c1, c2 = st.columns([3, 1])
    tech_dom = c1.text_input("النطاق لفحص التقنيات:", placeholder="مثال: wordpress.org")
    c2.write(""); c2.write("")
    if c2.button("⚙️ فحص التقنيات") and tech_dom:
        t_data = collector.scan_tech_and_robots(tech_dom)
        st.subheader("التقنيات المكتشفة:"); st.json(t_data["tech"])
        st.subheader("محتوى ملف robots.txt:"); st.code(t_data["robots"])

elif idx == 6:
    c1, c2 = st.columns([3, 1])
    fake_dom = c1.text_input("النطاق الأصلي للبحث عن شبيهاته:", placeholder="مثال: google.com")
    c2.write(""); c2.write("")
    if c2.button("🛡️ كشف النطاقات المشابهة") and fake_dom:
        fakes = collector.check_lookalike_domains(fake_dom)
        if fakes: st.warning("تم رصد نطاقات مشابهة نشطة:"); st.json(fakes)
        else: st.success("لم يتم العثور على نطاقات مشابهة نشطة في القائمة المختصرة.")

elif idx == 7:
    c1, c2, c3 = st.columns([1, 2, 1])
    coin = c1.selectbox("العملة:", ["Bitcoin (BTC)", "Ethereum (ETH)"])
    wallet = c2.text_input("عنوان المحفظة (Wallet Address):")
    c3.write(""); c3.write("")
    if c3.button("💰 تتبع المحفظة") and wallet:
        st.json(collector.trace_crypto_wallet(coin, wallet))

elif idx == 8:
    up_ela = st.file_uploader("ارفع صورة لفحص التعديل (JPG/PNG):", type=["jpg", "jpeg", "png"])
    if up_ela:
        c1, c2 = st.columns(2)
        c1.image(up_ela, caption="الصورة الأصلية", use_container_width=True)
        c2.image(collector.perform_ela(up_ela), caption="تحليل التعديل (المناطق الساطعة قد تدل على تعديل)", use_container_width=True)

elif idx == 9:
    up_exif = st.file_uploader("ارفع صورة أصلية لاستخراج EXIF و GPS:", type=["jpg", "jpeg", "tiff"])
    if up_exif:
        meta, gps = collector.extract_image_metadata(up_exif)
        if gps:
            st.error(f"🚨 تم رصد إحداثيات GPS: ({gps['lat']}, {gps['lon']})")
            st.map(pd.DataFrame([gps]), zoom=13)
        st.json(meta)

elif idx == 10:
    up_pdf = st.file_uploader("ارفع ملف PDF لتحليل بياناته الوصفية:", type=["pdf"])
    if up_pdf:
        st.json(collector.extract_pdf_metadata(up_pdf))

elif idx == 11:
    c1, c2 = st.columns([3, 1])
    dk_target = c1.text_input("النطاق أو اسم الشركة:", placeholder="مثال: tesla.com")
    c2.write(""); c2.write("")
    if c2.button("🎯 توليد الدوارك") and dk_target:
        for title, q in collector.generate_dorks(dk_target).items():
            link = "https://google.com" + urllib.parse.quote(q)
            q1, q2 = st.columns([3, 1])
            q1.code(q)
            q2.markdown(f"**{title}**\n\n[🚀 بحث في Google]({link})")
