import streamlit as st
import pandas as pd
import json
from streamlit_agraph import agraph, Node, Edge, Config
from collectors import OSINTCollector

st.set_page_config(page_title="VIP OSINT Suite V2", page_icon="🛰️", layout="wide")

# تصميم واجهة استخباراتية مظلمة
st.markdown("""
    <style>
    .stApp { background-color: #05080f; color: #00ffcc; font-family: 'Courier New', monospace; }
    h1, h2, h3 { color: #00ffcc !important; }
    .stTextInput>div>div>input { background-color: #111827; color: #00ffcc; border: 1px solid #00ffcc; }
    .stButton>button { background-color: #00ffcc; color: #000000; font-weight: bold; width: 100%; border: none; }
    .stButton>button:hover { background-color: #00cca3; }
    .stTabs [data-baseweb="tab-list"] { gap: 10px; }
    .stTabs [data-baseweb="tab"] { background-color: #111827; color: #00ffcc; border-radius: 4px; padding: 10px 20px; }
    .stTabs [aria-selected="true"] { background-color: #00ffcc !important; color: #000000 !important; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

st.title("🛰️ [ VIP OSINT // INTELLIGENCE SUITE V2.0 ]")
st.caption("منصة الاستطلاع الرقمي، تحليل البنية التحتية، واستخراج البيانات الوصفية")

collector = OSINTCollector()

# تقسيم الواجهة إلى 3 وحدات استخباراتية مستقلة
tab1, tab2, tab3 = st.tabs([
    "👤 تتبع الحسابات (Username Recon)",
    "🌐 استطلاع النطاقات (Domain & Subdomains)",
    "📸 تحليل الصور والـ GPS (Image Forensics)"
])

# ================= التبويب الأول: تتبع الحسابات =================
with tab1:
    col_input, col_btn = st.columns([3, 1])
    with col_input:
        target_user = st.text_input("أدخل اسم المستخدم المستهدف:", placeholder="مثال: torvalds")
    with col_btn:
        st.write("")
        st.write("")
        scan_user_btn = st.button("🚀 بدء المسح الشامل", key="btn_user")

    if scan_user_btn and target_user:
        with st.spinner(f"جاري مسح 20+ منصة رقمية بالتوازي للهدف [{target_user}]..."):
            results = collector.scan_username(target_user)

        if results:
            c1, c2 = st.columns([2, 1])
            with c1:
                st.subheader("🕸️ شبكة الارتباطات الرقمية")
                nodes = [Node(id=target_user, label=target_user, size=30, color="#ff0055", shape="diamond")]
                edges = []
                for item in results:
                    node_id = f"{item['platform']}_{target_user}"
                    nodes.append(Node(id=node_id, label=item['platform'], size=20, color="#00ffcc"))
                    edges.append(Edge(source=target_user, target=node_id, label="ACTIVE", color="#00ffcc88"))

                config = Config(width=750, height=500, directed=True, physics=True, nodeHighlightBehavior=True)
                agraph(nodes=nodes, edges=edges, config=config)

            with c2:
                st.subheader("📋 التقرير والتصدير")
                st.metric("الحسابات النشطة المكتشفة", len(results))
                
                df = pd.DataFrame(results)
                csv_data = df.to_csv(index=False).encode('utf-8')
                st.download_button("📥 تحميل التقرير (CSV)", data=csv_data, file_name=f"{target_user}_osint.csv", mime="text/csv")
                
                st.divider()
                for item in results:
                    st.success(f"**{item['platform']}**: [فتح الرابط]({item['url']})")
        else:
            st.warning("لم يتم العثور على حسابات عامة مطابقة لهذا الاسم.")

# ================= التبويب الثاني: استطلاع النطاقات =================
with tab2:
    col_d_in, col_d_btn = st.columns([3, 1])
    with col_d_in:
        target_domain = st.text_input("أدخل النطاق المستهدف (بدون https):", placeholder="مثال: tesla.com")
    with col_d_btn:
        st.write("")
        st.write("")
        scan_dom_btn = st.button("📡 فحص البنية التحتية", key="btn_dom")

    if scan_dom_btn and target_domain:
        with st.spinner(f"جاري سحب سجلات DNS، الموقع الجغرافي، والنطاقات الفرعية لـ [{target_domain}]..."):
            dom_data = collector.scan_domain_full(target_domain)

        c1, c2 = st.columns([2, 1])
        with c1:
            st.subheader("🌐 خريطة الخوادم والنطاقات الفرعية")
            nodes = [Node(id=target_domain, label=target_domain, size=30, color="#ff0055", shape="diamond")]
            edges = []

            for r_type, vals in dom_data["dns"].items():
                for v in vals:
                    nodes.append(Node(id=v, label=f"{r_type}: {v[:25]}", size=18, color="#ffaa00"))
                    edges.append(Edge(source=target_domain, target=v, label=r_type, color="#ffaa0088"))

            for sub in dom_data["subdomains"]:
                if sub != target_domain:
                    nodes.append(Node(id=sub, label=sub, size=15, color="#00aaff"))
                    edges.append(Edge(source=target_domain, target=sub, label="SUBDOMAIN", color="#00aaff66"))

            config = Config(width=750, height=550, directed=True, physics=True)
            agraph(nodes=nodes, edges=edges, config=config)

        with c2:
            st.subheader("📍 معلومات السيرفر (GeoIP)")
            if dom_data["geo"]:
                st.json(dom_data["geo"])
            else:
                st.info("تعذر تحديد الموقع الجغرافي للخادم.")

            st.subheader(f"🔗 النطاقات الفرعية ({len(dom_data['subdomains'])})")
            if dom_data["subdomains"]:
                st.text_area("قائمة النطاقات المكتشفة:", "\n".join(dom_data["subdomains"]), height=150)

            json_report = json.dumps(dom_data, indent=4).encode('utf-8')
            st.download_button("📥 تحميل التقرير الكامل (JSON)", data=json_report, file_name=f"{target_domain}_recon.json", mime="application/json")

# ================= التبويب الثالث: تحليل الصور =================
with tab3:
    st.subheader("🔍 استخراج البيانات المخفية (EXIF) والموقع الجغرافي من الصور")
    uploaded_img = st.file_uploader("ارفع صورة أصلية (JPG / JPEG / TIFF):", type=["jpg", "jpeg", "tiff"])

    if uploaded_img:
        col_img, col_meta = st.columns([1, 2])
        with col_img:
            st.image(uploaded_img, caption="الصورة قيد الفحص", use_container_width=True)

        with col_meta:
            meta, gps = collector.extract_image_metadata(uploaded_img)
            if gps:
                st.error(f"🚨 تم العثور على إحداثيات GPS دقيقة! ({gps['lat']}, {gps['lon']})")
                map_df = pd.DataFrame([gps])
                st.map(map_df, zoom=12)
            else:
                st.info("لا توجد إحداثيات GPS مدمجة في هذه الصورة.")

            st.subheader("📄 البيانات الوصفية المستخرجة")
            st.json(meta)
