import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import json
import urllib.parse
from streamlit_agraph import agraph, Node, Edge, Config
from collectors import OSINTCollector

st.set_page_config(page_title="OSINT // TACTICAL WORKSPACE", page_icon="▪", layout="wide")

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "tool_idx" not in st.session_state:
    st.session_state.tool_idx = 0

TOOLS = [
    {"code": "MOD-01", "title": "تتبع الحسابات والهويات (Username Recon)", "desc": "مسح متوازي عبر 24 منصة رقمية وبرمجية لاستخراج الحسابات النشطة وبناء مخطط الارتباط.", "benefit": "تحديد البصمة الرقمية للأهداف وكشف تواجدهم عبر الشبكات."},
    {"code": "MOD-02", "title": "استطلاع النطاقات والبنية التحتية (Domain & WHOIS)", "desc": "سحب سجلات DNS، تحديد الموقع الجغرافي للسيرفر، بيانات التسجيل، واستخراج النطاقات الفرعية.", "benefit": "تحليل البنية التقنية للمواقع واكتشاف الخوادم المرتبطة."},
    {"code": "MOD-03", "title": "استخبارات البريد الإلكتروني (Email & Gravatar)", "desc": "فحص خوادم البريد (MX)، التحقق من الصور المرتبطة في Gravatar، والبحث عن المعرّفات المطابقة.", "benefit": "التحقق من البريد الإلكتروني وكشف الهويات المرتبطة به."},
    {"code": "MOD-04", "title": "تحليل أرقام الهواتف الدولية (Telecom Intel)", "desc": "تحديد الدولة، المنطقة، شركة الاتصالات المزودة للخط، والمنطقة الزمنية لأي رقم دولي.", "benefit": "معرفة مصدر الأرقام المجهولة وشبكة الاتصالات التابعة لها."},
    {"code": "MOD-05", "title": "تفكيك الروابط وفحص الترويسات (URL Security)", "desc": "تتبع سلسلة التحويلات المخفية لأي رابط مختصر دون فتحه، وتقييم إعدادات الحماية للموقع.", "benefit": "الحماية من روابط التصيد وكشف الوجهة الحقيقية للروابط."},
    {"code": "MOD-06", "title": "كاشف تقنيات المواقع و robots.txt (Tech Stack)", "desc": "تحديد أنظمة إدارة المحتوى، أطر العمل، خوادم الحماية، وقراءة المسارات في ملف robots.txt.", "benefit": "معرفة التقنيات المستخدمة في بناء الموقع واستكشاف مساراته."},
    {"code": "MOD-07", "title": "كاشف النطاقات المنتحلة (Phishing Lookalike)", "desc": "فحص النطاقات المشابهة لاسم شركة معينة للتحقق مما إذا كانت مسجلة وتُستخدم في الانتحال.", "benefit": "اكتشاف النطاقات المزيفة وحماية العلامات التجارية."},
    {"code": "MOD-08", "title": "تتبع محافظ العملات الرقمية (Blockchain Tracer)", "desc": "الاستعلام المباشر من البلوكشين عن رصيد المحفظة، المبالغ المستلمة والمرسلة، وعدد المعاملات.", "benefit": "تتبع التدفقات المالية المفتوحة على شبكات BTC و ETH."},
    {"code": "MOD-09", "title": "كاشف التلاعب البصري في الصور (ELA Forensics)", "desc": "تحليل مستويات ضغط الصورة لإظهار المناطق التي تم تعديلها أو دمجها ببرامج التحرير.", "benefit": "كشف التعديل والتزييف في الصور الرقمية."},
    {"code": "MOD-10", "title": "جنائيات الصور والموقع الجغرافي (EXIF & GPS)", "desc": "استخراج البيانات الوصفية المخفية وإحداثيات الموقع الجغرافي وعرضها على الخريطة.", "benefit": "تحديد مكان وزمان التقاط الصور في التحقيقات."},
    {"code": "MOD-11", "title": "تحليل البيانات الوصفية للمستندات (PDF Intel)", "desc": "فحص ملفات PDF لاستخراج اسم المؤلف، البرنامج المستخدم في الإنشاء، وتاريخ التعديل.", "benefit": "كشف هوية منشئ المستندات المتداولة."},
    {"code": "MOD-12", "title": "مولّد استعلامات البحث المتقدمة (Search Dorks)", "desc": "توليد أوامر بحث دقيقة للعثور على المستندات العامة، صفحات الدخول، والملفات المؤرشفة.", "benefit": "الوصول السريع للمعلومات المتاحة في محركات البحث."},
    {"code": "MOD-13", "title": "فاحص شهادات التشفير (SSL/TLS Inspector)", "desc": "سحب تفاصيل شهادة الأمان لأي موقع، الجهة المصدرة، وتاريخ الصلاحية والرقم التسلسلي.", "benefit": "التحقق من موثوقية المواقع وكشف الشهادات المشبوهة."},
    {"code": "MOD-14", "title": "استخبارات عناوين الشبكة (IP & Proxy Detector)", "desc": "فحص أي عنوان IP لكشف اسم المضيف العكسي، المزود، وما إذا كان خادم بروكسي أو استضافة.", "benefit": "تحليل مصادر الاتصال وكشف الخوادم الوسيطة."},
    {"code": "MOD-15", "title": "محرك البحث البصري العكسي (Reverse Image Hub)", "desc": "توليد روابط بحث عكسي فورية عبر Yandex و Google Lens و TinEye لتتبع مصدر أي صورة.", "benefit": "معرفة أصل الصور والبحث عن الحسابات المرتبطة بها."}
]

cur = TOOLS[st.session_state.tool_idx]

tactical_bg = """
<canvas id="tacticalGrid" style="position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: -1; pointer-events: none;"></canvas>
<script>
const canvas = window.parent.document.getElementById('tacticalGrid') || document.getElementById('tacticalGrid');
if (canvas) {
    const ctx = canvas.getContext('2d');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    let particles = [];
    const count = 65;
    for (let i = 0; i < count; i++) {
        particles.push({
            x: Math.random() * canvas.width,
            y: Math.random() * canvas.height,
            vx: (Math.random() - 0.5) * 0.45,
            vy: (Math.random() - 0.5) * 0.45
        });
    }
    if (window.parent.gridAnim) cancelAnimationFrame(window.parent.gridAnim);
    function render() {
        ctx.fillStyle = '#030712';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.strokeStyle = 'rgba(14, 165, 233, 0.04)';
        ctx.lineWidth = 1;
        for (let x = 0; x < canvas.width; x += 50) {
            ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, canvas.height); ctx.stroke();
        }
        for (let y = 0; y < canvas.height; y += 50) {
            ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(canvas.width, y); ctx.stroke();
        }
        for (let i = 0; i < count; i++) {
            let p = particles[i];
            p.x += p.vx; p.y += p.vy;
            if (p.x < 0 || p.x > canvas.width) p.vx *= -1;
            if (p.y < 0 || p.y > canvas.height) p.vy *= -1;
            ctx.fillStyle = 'rgba(56, 189, 248, 0.55)';
            ctx.beginPath(); ctx.arc(p.x, p.y, 1.8, 0, Math.PI * 2); ctx.fill();
            for (let j = i + 1; j < count; j++) {
                let p2 = particles[j];
                let dist = Math.hypot(p.x - p2.x, p.y - p2.y);
                if (dist < 130) {
                    ctx.strokeStyle = `rgba(14, 165, 233, ${0.18 * (1 - dist / 130)})`;
                    ctx.lineWidth = 0.8;
                    ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(p2.x, p2.y); ctx.stroke();
                }
            }
        }
        window.parent.gridAnim = requestAnimationFrame(render);
    }
    render();
}
</script>
"""

st.markdown("""
    <style>
    .stApp { background-color: rgba(3, 7, 18, 0.82) !important; color: #e2e8f0; font-family: 'Courier New', monospace; }
    h1, h2, h3 { color: #38bdf8 !important; letter-spacing: -0.5px; }
    .stTextInput>div>div>input, .stSelectbox>div>div { background-color: rgba(15, 23, 42, 0.9) !important; color: #f8fafc !important; border: 1px solid rgba(56, 189, 248, 0.35) !important; border-radius: 4px !important; }
    .stButton>button { background-color: rgba(14, 165, 233, 0.12) !important; color: #38bdf8 !important; font-weight: 600; border: 1px solid rgba(56, 189, 248, 0.5) !important; border-radius: 4px !important; width: 100%; }
    .stButton>button:hover { background-color: #0284c7 !important; color: #ffffff !important; border-color: #38bdf8 !important; }
    .telemetry-bar { background: rgba(15, 23, 42, 0.85); border: 1px solid rgba(56, 189, 248, 0.25); padding: 8px 16px; border-radius: 4px; font-size: 12px; color: #94a3b8; margin-bottom: 16px; display: flex; justify-content: space-between; }
    .module-card { background: rgba(15, 23, 42, 0.78); border-left: 3px solid #0ea5e9; border-top: 1px solid rgba(56, 189, 248, 0.15); border-right: 1px solid rgba(56, 189, 248, 0.15); border-bottom: 1px solid rgba(56, 189, 248, 0.15); padding: 16px 20px; border-radius: 4px; margin-bottom: 20px; }
    </style>
""", unsafe_allow_html=True)

components.html(tactical_bg, height=0, width=0)

VIP_PASSCODE = "VIP2026"
if not st.session_state.authenticated:
    st.markdown("<br><br><br>", unsafe_allow_html=True)
    c1, c2, c3 = st.columns([1, 1.3, 1])
    with c2:
        st.markdown("### // AUTHENTICATION REQUIRED")
        st.caption("SYSTEM: OSINT TACTICAL WORKSPACE | CLEARANCE: LEVEL 4")
        pwd = st.text_input("ACCESS KEY:", type="password", placeholder="••••••••")
        if st.button("INITIALIZE SESSION"):
            if pwd == VIP_PASSCODE:
                st.session_state.authenticated = True
                st.rerun()
            else:
                st.error("ACCESS DENIED // INVALID KEY")
    st.stop()
st.markdown(f"""
<div class="telemetry-bar">
    <span><b>SYS.STATUS:</b> <span style="color:#22c55e;">ONLINE</span></span>
    <span><b>ACTIVE.UNIT:</b> {cur['code']}</span>
    <span><b>PROTOCOL:</b> TLS 1.3 / OSINT-PASSIVE</span>
    <span><b>SESSION:</b> ENCRYPTED</span>
</div>
""", unsafe_allow_html=True)

top1, top2 = st.columns([5, 1])
with top1:
    st.title("OSINT // TACTICAL INTELLIGENCE WORKSPACE")
with top2:
    st.write("")
    if st.button("LOCK SESSION"):
        st.session_state.authenticated = False
        st.rerun()

nav_prev, nav_sel, nav_next = st.columns([1, 3, 1])
with nav_prev:
    if st.button("◀ PREV"):
        st.session_state.tool_idx = (st.session_state.tool_idx - 1) % len(TOOLS)
        st.rerun()
with nav_sel:
    titles = [f"[{t['code']}] {t['title']}" for t in TOOLS]
    chosen = st.selectbox("UNIT:", titles, index=st.session_state.tool_idx, label_visibility="collapsed")
    if titles.index(chosen) != st.session_state.tool_idx:
        st.session_state.tool_idx = titles.index(chosen)
        st.rerun()
with nav_next:
    if st.button("NEXT ▶"):
        st.session_state.tool_idx = (st.session_state.tool_idx + 1) % len(TOOLS)
        st.rerun()

st.markdown(f"""
<div class="module-card">
    <div style="font-size:11px; color:#38bdf8; margin-bottom:4px;">UNIT SPECIFICATION // {cur['code']}</div>
    <h3 style="margin-top:0;">{cur['title']}</h3>
    <p style="color:#cbd5e1; font-size:14px; margin-bottom:6px;"><b>الوظيفة التقنية:</b> {cur['desc']}</p>
    <p style="color:#7dd3fc; font-size:13px; margin-bottom:0;"><b>نطاق الاستفادة:</b> {cur['benefit']}</p>
</div>
""", unsafe_allow_html=True)

collector = OSINTCollector()
idx = st.session_state.tool_idx

if idx == 0:
    c1, c2 = st.columns([3, 1])
    target_user = c1.text_input("اسم المستخدم (Username):", placeholder="مثال: torvalds")
    c2.write(""); c2.write("")
    if c2.button("EXECUTE SCAN") and target_user:
        with st.spinner("جاري مسح 24 منصة..."):
            res = collector.scan_username(target_user)
        if res:
            st.progress(min(len(res) * 8, 100) / 100, text=f"مؤشر الانكشاف: {min(len(res)*8, 100)}%")
            g1, g2 = st.columns([2, 1])
            with g1:
                nodes = [Node(id=target_user, label=target_user, size=30, color="#ef4444", shape="diamond")]
                edges = []
                for item in res:
                    nid = item['platform'] + "_" + target_user
                    nodes.append(Node(id=nid, label=item['platform'], size=20, color="#38bdf8"))
                    edges.append(Edge(source=target_user, target=nid, label="ACTIVE", color="#38bdf888"))
                agraph(nodes=nodes, edges=edges, config=Config(width=700, height=450, directed=True, physics=True))
            with g2:
                st.metric("الحسابات المكتشفة", len(res))
                st.download_button("EXPORT CSV", pd.DataFrame(res).to_csv(index=False).encode('utf-8'), f"{target_user}.csv")
                for item in res:
                    st.success(f"**{item['platform']}**: [فتح الرابط]({item['url']})")
        else:
            st.warning("لم يتم العثور على حسابات عامة.")

elif idx == 1:
    c1, c2 = st.columns([3, 1])
    target_dom = c1.text_input("النطاق (Domain):", placeholder="مثال: openai.com")
    c2.write(""); c2.write("")
    if c2.button("SCAN INFRASTRUCTURE") and target_dom:
        with st.spinner("جاري تحليل البنية التحتية..."):
            d_data = collector.scan_domain_full(target_dom)
        g1, g2 = st.columns([2, 1])
        with g1:
            nodes = [Node(id=target_dom, label=target_dom, size=30, color="#ef4444", shape="diamond")]
            edges = []
            for rt, vals in d_data["dns"].items():
                for v in vals:
                    nodes.append(Node(id=v, label=f"{rt}: {v[:20]}", size=18, color="#f59e0b"))
                    edges.append(Edge(source=target_dom, target=v, label=rt))
            for sub in d_data["subdomains"]:
                if sub != target_dom:
                    nodes.append(Node(id=sub, label=sub, size=15, color="#38bdf8"))
                    edges.append(Edge(source=target_dom, target=sub, label="SUB"))
            agraph(nodes=nodes, edges=edges, config=Config(width=700, height=480, directed=True, physics=True))
        with g2:
            st.subheader("الموقع الجغرافي"); st.json(d_data["geo"])
            st.subheader("سجل WHOIS"); st.json(d_data["whois"])
            st.text_area("النطاقات الفرعية:", "\n".join(d_data["subdomains"]), height=120)

elif idx == 2:
    c1, c2 = st.columns([3, 1])
    target_email = c1.text_input("البريد الإلكتروني:", placeholder="example@domain.com")
    c2.write(""); c2.write("")
    if c2.button("ANALYZE EMAIL") and target_email:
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
    if c2.button("TRACE NUMBER") and target_phone:
        p_data = collector.analyze_phone(target_phone)
        st.json(p_data) if p_data["valid"] else st.error(p_data["error"])

elif idx == 4:
    c1, c2 = st.columns([3, 1])
    target_url = c1.text_input("الرابط المشبوه أو المختصر:", placeholder="https://bit.ly...")
    c2.write(""); c2.write("")
    if c2.button("AUDIT URL") and target_url:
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
    if c2.button("DETECT TECH STACK") and tech_dom:
        t_data = collector.scan_tech_and_robots(tech_dom)
        st.subheader("التقنيات المكتشفة:"); st.json(t_data["tech"])
        st.subheader("محتوى ملف robots.txt:"); st.code(t_data["robots"])

elif idx == 6:
    c1, c2 = st.columns([3, 1])
    fake_dom = c1.text_input("النطاق الأصلي للبحث عن شبيهاته:", placeholder="مثال: google.com")
    c2.write(""); c2.write("")
    if c2.button("SCAN LOOKALIKES") and fake_dom:
        fakes = collector.check_lookalike_domains(fake_dom)
        if fakes: st.warning("تم رصد نطاقات مشابهة نشطة:"); st.json(fakes)
        else: st.success("لم يتم العثور على نطاقات مشابهة نشطة.")
elif idx == 7:
    c1, c2, c3 = st.columns([1, 2, 1])
    coin = c1.selectbox("العملة:", ["Bitcoin (BTC)", "Ethereum (ETH)"])
    wallet = c2.text_input("عنوان المحفظة (Wallet Address):")
    c3.write(""); c3.write("")
    if c3.button("TRACE WALLET") and wallet:
        st.json(collector.trace_crypto_wallet(coin, wallet))

elif idx == 8:
    up_ela = st.file_uploader("ارفع صورة لفحص التعديل (JPG/PNG):", type=["jpg", "jpeg", "png"])
    if up_ela:
        c1, c2 = st.columns(2)
        c1.image(up_ela, caption="الصورة الأصلية", use_container_width=True)
        c2.image(collector.perform_ela(up_ela), caption="تحليل التعديل (ELA)", use_container_width=True)

elif idx == 9:
    up_exif = st.file_uploader("ارفع صورة أصلية لاستخراج EXIF و GPS:", type=["jpg", "jpeg", "tiff"])
    if up_exif:
        meta, gps = collector.extract_image_metadata(up_exif)
        if gps:
            st.error(f"تم رصد إحداثيات GPS: ({gps['lat']}, {gps['lon']})")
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
    if c2.button("GENERATE DORKS") and dk_target:
        for title, q in collector.generate_dorks(dk_target).items():
            link = "https://google.com" + urllib.parse.quote(q)
            q1, q2 = st.columns([3, 1])
            q1.code(q)
            q2.markdown(f"**{title}**\n\n[فتح في Google]({link})")

elif idx == 12:
    c1, c2 = st.columns([3, 1])
    ssl_dom = c1.text_input("النطاق لفحص شهادة الأمان:", placeholder="مثال: github.com")
    c2.write(""); c2.write("")
    if c2.button("EXECUTE SSL SCAN") and ssl_dom:
        st.json(collector.inspect_ssl_cert(ssl_dom))

elif idx == 13:
    c1, c2 = st.columns([3, 1])
    target_ip = c1.text_input("عنوان الـ IP المستهدف:", placeholder="مثال: 8.8.8.8")
    c2.write(""); c2.write("")
    if c2.button("TRACE IP ADDRESS") and target_ip:
        ip_res = collector.inspect_ip_address(target_ip)
        st.json(ip_res)
        if "lat" in ip_res and "lon" in ip_res:
            st.map(pd.DataFrame([{"lat": ip_res["lat"], "lon": ip_res["lon"]}]), zoom=10)

elif idx == 14:
    c1, c2 = st.columns([3, 1])
    img_url = c1.text_input("ضع رابط الصورة المباشر (Direct Image URL):", placeholder="https://example.com")
    c2.write(""); c2.write("")
    if c2.button("GENERATE SEARCH ENGINES") and img_url:
        links = collector.get_reverse_image_links(img_url)
        for engine, link in links.items():
            st.info(f"**{engine}**: [فتح نتيجة البحث المباشر]({link})")
