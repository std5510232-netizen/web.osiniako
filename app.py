import streamlit as st
from streamlit_agraph import agraph, Node, Edge, Config
from collectors import OSINTCollector

# إعدادات الصفحة وطابع الـ VIP
st.set_page_config(page_title="VIP OSINT Engine", page_icon="🕵️", layout="wide")

st.markdown("""
    <style>
    .stApp { background-color: #05080f; color: #00ffcc; font-family: 'Courier New', monospace; }
    h1, h2, h3 { color: #00ffcc !important; }
    .stTextInput>div>div>input { background-color: #111827; color: #00ffcc; border: 1px solid #00ffcc; }
    .stButton>button { background-color: #00ffcc; color: #000000; font-weight: bold; width: 100%; border: none; }
    .stButton>button:hover { background-color: #00cca3; color: #000000; }
    </style>
""", unsafe_allow_html=True)

st.title("🕵️ [ VIP OSINT // INTELLIGENCE MATRIX ]")
st.caption("نظام استخبارات المصادر المفتوحة لرسم الشبكات الرقمية وتتبع الارتباطات")

collector = OSINTCollector()

# شريط التحكم الجانبي
with st.sidebar:
    st.header("⚙️ لوحة التحكم")
    scan_type = st.radio("نوع الهدف:", ["اسم مستخدم (Username)", "نطاق موقع (Domain)"])
    target = st.text_input("أدخل الهدف هنا:", placeholder="مثال: torvalds أو github.com")
    run_btn = st.button("🚀 بدء الاستطلاع")

if run_btn and target:
    nodes = []
    edges = []
    
    # العقدة المركزية (الهدف)
    nodes.append(Node(id=target, label=target, size=30, color="#ff0055", shape="diamond"))
    
    if scan_type == "اسم مستخدم (Username)":
        with st.spinner(f"جاري مسح المنصات الرقمية للهدف [{target}]..."):
            results = collector.scan_username(target)
        
        col1, col2 = st.columns([2, 1])
        
        with col1:
            st.subheader("🕸️ خريطة الارتباطات التفاعلية")
            for item in results:
                node_id = f"{item['platform']}_{target}"
                nodes.append(Node(id=node_id, label=item['platform'], size=20, color="#00ffcc"))
                edges.append(Edge(source=target, target=node_id, label="ACTIVE", color="#00ffcc88"))
            
            config = Config(width=750, height=500, directed=True, physics=True, hierarchical=False, nodeHighlightBehavior=True)
            agraph(nodes=nodes, edges=edges, config=config)
            
        with col2:
            st.subheader("📋 التقرير الاستخباراتي")
            st.metric(label="الحسابات المكتشفة", value=len(results))
            for item in results:
                st.success(f"**{item['platform']}**: [فتح الرابط المباشر]({item['url']})")
                
    else:
        with st.spinner(f"جاري فحص البنية التحتية للنطاق [{target}]..."):
            dns_data = collector.scan_domain(target)
            
        col1, col2 = st.columns([2, 1])
        with col1:
            st.subheader("🌐 خريطة الخوادم والسجلات")
            for r_type, values in dns_data.items():
                for val in values:
                    nodes.append(Node(id=val, label=f"{r_type}: {val}", size=20, color="#ffaa00"))
                    edges.append(Edge(source=target, target=val, label=r_type, color="#ffaa0088"))
            
            config = Config(width=750, height=500, directed=True, physics=True)
            agraph(nodes=nodes, edges=edges, config=config)
            
        with col2:
            st.subheader("📡 تفاصيل السجلات")
            st.json(dns_data)

elif run_btn and not target:
    st.warning("⚠️ يرجى إدخال اسم مستخدم أو نطاق موقع أولاً.")
