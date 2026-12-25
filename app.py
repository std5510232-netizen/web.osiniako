import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import json
import urllib.parse
from streamlit_agraph import agraph, Node, Edge, Config
from collectors import OSINTCollector

st.set_page_config(page_title="VIP OSINT // MATRIX V4", page_icon="☣️", layout="wide")

matrix_bg_and_css = """
<canvas id="matrixCanvas" style="position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: -1; opacity: 0.22; pointer-events: none;"></canvas>
<script>
const canvas = window.parent.document.getElementById('matrixCanvas') || document.getElementById('matrixCanvas');
if (canvas) {
    const ctx = canvas.getContext('2d');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const letters = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲンABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const fontSize = 14;
    const columns = canvas.width / fontSize;
    const drops = Array(Math.floor(columns)).fill(1);
    function draw() {
        ctx.fillStyle = 'rgba(2, 6, 12, 0.08)';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '#00ff41';
        ctx.font = fontSize + 'px monospace';
        for (let i = 0; i < drops.length; i++) {
            const text = letters.charAt(Math.floor(Math.random() * letters.length));
            ctx.fillText(text, i * fontSize, drops[i] * fontSize);
            if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
                drops[i] = 0;
            }
            drops[i]++;
        }
    }
    setInterval(draw, 40);
}
</script>
"""

st.markdown("""
    <style>
    .stApp {
        background-color: rgba(3, 7, 14, 0.88) !important;
        color: #00ff41;
        font-family: 'Courier New', Courier, monospace;
    }
    h1, h2, h3, label {
        color: #00ff41 !important;
        text-shadow: 0 0 8px rgba(0, 255, 65, 0.5);
    }
    .stTextInput>div>div>input {
        background-color: #07111a !important;
        color: #00ff41 !important;
        border: 1px solid #00ff41 !important;
        box-shadow: 0 0 10px rgba(0, 255, 65, 0.2);
    }
    .stButton>button {
        background: linear-gradient(45deg, #003b14, #008f2d);
        color: #ffffff !important;
        font-weight: bold;
        border: 1px solid #00ff41 !important;
        box-shadow: 0 0 12px rgba(0, 255, 65, 0.4);
        transition: all 0.3s ease;
        width: 100%;
    }
    .stButton>button:hover {
        background: #00ff41 !important;
        color: #000000 !important;
        box-shadow: 0 0 25px #00ff41;
        transform: scale(1.02);
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 6px;
        background-color: rgba(7, 17, 26, 0.85);
        padding: 8px;
        border-radius: 8px;
        border: 1px solid #00ff4144;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        color: #00ff41;
        border-radius: 5px;
    }
    .stTabs [aria-selected="true"] {
        background-color: #00ff41 !important;
        color: #000000 !important;
        font-weight: bold;
        box-shadow: 0 0 15px #00ff41;
    }
    </style>
""", unsafe_allow_html=True)

components.html(matrix_bg_and_css, height=0, width=0)

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

VIP_PASSCODE = "VIP2026"

if not st.session_state.authenticated:
    st.markdown("<br><br>", unsafe_allow_html=True)
    col1, col2, col3 = st.columns([1, 1.5, 1])
    with col2:
        st.markdown("## 🔒 [ RESTRICTED ACCESS // VIP OSINT V4 ]")
        st.info("النظام محمي. أدخل رمز التصريح الأمني للمتابعة (VIP2026).")
        pwd = st.text_input("رمز الدخول (Passcode):", type="password", placeholder="أدخل الرمز...")
        if st.button("🔓 فك التشفير والدخول"):
            if pwd == VIP_PASSCODE:
                st.session_state.authenticated = True
                st.rerun()
            else:
                st.error("⛔ رمز الدخول مرفوض!")
    st.stop()

header_col1, header_col2 = st.columns([5, 1])
with header_col1:
    st.title("☣️ [ VIP OSINT // PHANTOM COMMAND CENTER V4.0 ]")
    st.caption("10 وحدات استخباراتية متكاملة | تتبع الهويات • النطاقات • الهواتف • الإيميل • الروابط • الدوارك • الجنائيات")
with header_col2:
    st.write("")
    if st.button("🔒 قفل النظام"):
        st.session_state.authenticated = False
        st.rerun()

collector = OSINTCollector()

tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
    "👤 الحسابات (24+)",
    "🌐 النطاقات و WHOIS",
    "📧 الإيميل",
    "📱 الهواتف",
    "🔗 الروابط والحماية",
    "🎯 مولّد الدوارك",
    "📸 جنائيات الصور"
])

with tab1:
    c_in, c_bt = st.columns([3, 1])
    with c_in:
        target_user = st.text_input("اسم المستخدم المستهدف (Username):", placeholder="مثال: torvalds")
    with c_bt:
        st.write("")
        st.write("")
        btn_user = st.button("🚀 إطلاق المسح الفائق", key="u_btn")

    if btn_user and target_user:
        with st.spinner(f"جاري مسح 24 منصة رقمية بالتوازي للهدف [{target_user}]..."):
            results = collector.scan_username(target_user)

        if results:
            exposure_score = min(len(results) * 8, 100)
            st.progress(exposure_score / 100, text=f"مؤشر الانكشاف الرقمي للهدف: {exposure_score}%")
            col_g, col_r = st.columns([2, 1])
            with col_g:
                st.subheader("🕸️ مصفوفة الارتباطات التفاعلية")
                nodes = [Node(id=target_user, label=target_user, size=32, color="#ff0055", shape="diamond")]
                edges = []
                for item in results:
                    nid = f"{item['platform']}_{target_user}"
                    nodes.append(Node(id=nid, label=item['platform'], size=20, color="#00ff41"))
                    edges.append(Edge(source=target_user, target=nid, label="LINKED", color="#00ff4188"))
                agraph(nodes=nodes, edges=edges, config=Config(width=750, height=480, directed=True, physics=True))
            with col_r:
                st.subheader("📋 التقرير الاستخباراتي")
                st.metric("الحسابات النشطة", len(results))
                df = pd.DataFrame(results)
                st.download_button("📥 تصدير التقرير (CSV)", data=df.to_csv(index=False).encode('utf-8'), file_name=f"{target_user}_intel.csv")
                st.divider()
                for item in results:
                    st.success(f"**{item['platform']}**: [فتح الملف الشخصي]({item['url']})")
        else:
            st.warning("لم يتم رصد أي بصمة رقمية عامة لهذا الاسم.")

with tab2:
    c_din, c_dbt = st.columns([3, 1])
    with c_din:
        target_domain = st.text_input("النطاق المستهدف (Domain):", placeholder="مثال: openai.com")
    with c_dbt:
        st.write("")
        st.write("")
        btn_dom = st.button("📡 مسح البنية التحتية", key="d_btn")

    if btn_dom and target_domain:
        with st.spinner(f"جاري سحب سجلات DNS، WHOIS، والشهادات الأمنية لـ [{target_domain}]..."):
            dom_data = collector.scan_domain_full(target_domain)

        col_g2, col_r2 = st.columns([2, 1])
        with col_g2:
            st.subheader("🌐 خريطة الخوادم والنطاقات الفرعية")
            nodes = [Node(id=target_domain, label=target_domain, size=32, color="#ff0055", shape="diamond")]
            edges = []
            for r_type, vals in dom_data["dns"].items():
                for v in vals:
                    nodes.append(Node(id=v, label=f"{r_type}: {v[:22]}", size=18, color="#ffaa00"))
                    edges.append(Edge(source=target_domain, target=v, label=r_type, color="#ffaa0088"))
            for sub in dom_data["subdomains"]:
                if sub != target_domain:
                    nodes.append(Node(id=sub, label=sub, size=15, color="#00d4ff"))
                    edges.append(Edge(source=target_domain, target=sub, label="SUB", color="#00d4ff66"))
            agraph(nodes=nodes, edges=edges, config=Config(width=750, height=520, directed=True, physics=True))
        with col_r2:
            st.subheader("📍 موقع السيرفر (GeoIP)")
            st.json(dom_data["geo"] if dom_data["geo"] else {"Status": "غير متاح"})
            st.subheader("📜 بيانات التسجيل (WHOIS)")
            st.json(dom_data["whois"])
            st.subheader(f"🔗 النطاقات الفرعية ({len(dom_data['subdomains'])})")
            st.text_area("النطاقات المكتشفة:", "\n".join(dom_data["subdomains"]), height=120)
            st.download_button("📥 تحميل ملف JSON", data=json.dumps(dom_data, indent=4).encode('utf-8'), file_name=f"{target_domain}_recon.json")
with tab3:
    c_ein, c_ebt = st.columns([3, 1])
    with c_ein:
        target_email = st.text_input("البريد الإلكتروني المستهدف:", placeholder="example@domain.com")
    with c_ebt:
        st.write("")
        st.write("")
        btn_email = st.button("🔍 تحليل البريد", key="e_btn")

    if btn_email and target_email:
        with st.spinner("جاري تتبع الخوادم والحسابات المرتبطة بالبريد..."):
            e_data = collector.scan_email(target_email)
        if not e_data["valid"]:
            st.error(e_data["error"])
        else:
            ec1, ec2 = st.columns(2)
            with ec1:
                st.subheader("📬 البنية البريدية (MX Servers)")
                st.json({"Domain": e_data["domain"], "MX_Records": e_data["mx_records"], "Gravatar_Active": e_data["has_gravatar"]})
                if e_data["has_gravatar"] and e_data["gravatar_url"]:
                    st.image(e_data["gravatar_url"], width=120, caption="صورة Gravatar")
            with ec2:
                st.subheader("🔗 حسابات محتملة بنفس المعرّف")
                profiles = e_data.get("linked_profiles", [])
                if profiles:
                    for p in profiles:
                        st.success(f"**{p['platform']}**: [عرض الحساب]({p['url']})")
                else:
                    st.info("لم يتم العثور على حسابات مطابقة.")

with tab4:
    c_pin, c_pbt = st.columns([3, 1])
    with c_pin:
        target_phone = st.text_input("أدخل رقم الهاتف مع مفتاح الدولة:", placeholder="مثال: +9647800000000")
    with c_pbt:
        st.write("")
        st.write("")
        btn_phone = st.button("📱 تحليل الرقم", key="p_btn")

    if btn_phone and target_phone:
        p_data = collector.analyze_phone(target_phone)
        if not p_data["valid"]:
            st.error(p_data["error"])
        else:
            st.success("✅ تم تحليل بيانات الرقم بنجاح!")
            st.json(p_data)

with tab5:
    c_uin, c_ubt = st.columns([3, 1])
    with c_uin:
        target_url = st.text_input("أدخل الرابط المختصر أو المشبوه:", placeholder="https://bit.ly...")
    with c_ubt:
        st.write("")
        st.write("")
        btn_url = st.button("🛡️ فحص وتفكيك الرابط", key="url_btn")

    if btn_url and target_url:
        with st.spinner("جاري تتبع التحويلات وفحص الحماية..."):
            u_data = collector.analyze_url(target_url)
        if u_data["status"] == "SUCCESS":
            st.success(f"**الوجهة النهائية:** `{u_data['final_url']}` (الكود: {u_data['status_code']})")
            st.subheader("🔄 سلسلة التحويلات")
            for idx, step in enumerate(u_data["redirects"], 1):
                st.write(f"**الخطوة {idx}:** `{step}`")
            st.subheader("🛡️ الترويسات الأمنية")
            st.json(u_data["security_headers"])
        else:
            st.error(f"فشل الاتصال: {u_data['message']}")

with tab6:
    c_dkin, c_dkbt = st.columns([3, 1])
    with c_dkin:
        dork_target = st.text_input("أدخل النطاق أو اسم الشركة:", placeholder="مثال: tesla.com")
    with c_dkbt:
        st.write("")
        st.write("")
        btn_dork = st.button("🎯 توليد أوامر الاستطلاع", key="dk_btn")

    if btn_dork and dork_target:
        dorks = collector.generate_dorks(dork_target)
        st.subheader(f"🔎 أوامر البحث للهدف: {dork_target}")
        for title, query in dorks.items():
            encoded_q = urllib.parse.quote(query)
            google_link = "https://google.com" + encoded_q
            col_q1, col_q2 = st.columns([3, 1])
            with col_q1:
                st.code(query, language="text")
            with col_q2:
                st.markdown(f"**{title}**\n\n[🚀 بحث في Google]({google_link})")

with tab7:
    st.subheader("📸 استخراج البيانات الوصفية (EXIF) والموقع الجغرافي للصور")
    up_img = st.file_uploader("ارفع صورة أصلية (JPG / JPEG / TIFF):", type=["jpg", "jpeg", "tiff"])
    if up_img:
        ic1, ic2 = st.columns([1, 2])
        with ic1:
            st.image(up_img, caption="الهدف البصري", use_container_width=True)
        with ic2:
            meta, gps = collector.extract_image_metadata(up_img)
            if gps:
                st.error(f"🚨 تم رصد إحداثيات GPS دقيقة! ({gps['lat']}, {gps['lon']})")
                st.map(pd.DataFrame([gps]), zoom=13)
            else:
                st.info("الصورة نظيفة من إحداثيات الـ GPS.")
            st.json(meta)
