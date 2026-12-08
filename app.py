import streamlit as st
import auth
import classical_ciphers as cc
import modern_crypto as mc

st.set_page_config(page_title="CryptoVault - Hybrid Security System", page_icon="🔐", layout="wide")

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.username = ""

# --- شاشة تسجيل الدخول (Password Hashing) ---
if not st.session_state.logged_in:
    st.title("🔐 CryptoVault - بوابة الأمان والتشفير")
    st.caption("نظام حماية متكامل يجمع بين الخوارزميات الكلاسيكية والحديثة مع تأمين كلمات المرور بـ PBKDF2-SHA256")
    
    tab1, tab2 = st.tabs(["تسجيل الدخول", "إنشاء حساب جديد"])
    with tab1:
        u = st.text_input("اسم المستخدم", key="login_u")
        p = st.text_input("كلمة المرور", type="password", key="login_p")
        if st.button("دخول"):
            ok, msg = auth.verify_user(u, p)
            if ok:
                st.session_state.logged_in = True
                st.session_state.username = u
                st.rerun()
            else:
                st.error(msg)
                
    with tab2:
        new_u = st.text_input("اسم مستخدم جديد", key="reg_u")
        new_p = st.text_input("كلمة مرور قوية", type="password", key="reg_p")
        if st.button("تسجيل"):
            if new_u and new_p:
                ok, msg = auth.register_user(new_u, new_p)
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)
            else:
                st.warning("يرجى إدخال جميع البيانات.")
    st.stop()

# --- لوحة التحكم الرئيسية بعد تسجيل الدخول ---
st.sidebar.success(f"مرحباً، {st.session_state.username} 👋")
if st.sidebar.button("تسجيل الخروج"):
    st.session_state.logged_in = False
    st.rerun()

section = st.sidebar.radio("اختر وحدة العمل:", [
    "1. الخوارزميات الكلاسيكية (Classical)",
    "2. التشفير الحديث والملفات (AES & DES)",
    "3. التشفير غير المتماثل وتبادل المفاتيح (RSA)",
    "4. التشفير الهجين المتعدد (Hybrid Multi-Layer)"
])

# === القسم الأول: الخوارزميات الكلاسيكية ===
if section == "1. الخوارزميات الكلاسيكية (Classical)":
    st.header("📜 مختبر الخوارزميات الكلاسيكية (From Scratch)")
    algo = st.selectbox("اختر الخوارزمية:", [
        "Playfair", "Vigenère", "Monoalphabetic", "Vernam",
        "Rail Fence", "Row Transposition", "Hill (2x2)", "Affine"
    ])
    mode = st.radio("العملية:", ["تشفير (Encrypt)", "فك التشفير (Decrypt)"], horizontal=True)
    text_input = st.text_area("أدخل النص:")

    col1, col2 = st.columns(2)
    try:
        if algo == "Affine":
            a = col1.number_input("قيمة a (أولية مع 26):", value=5, step=1)
            b = col2.number_input("قيمة b:", value=8, step=1)
            if st.button("تنفيذ"):
                res = cc.affine_encrypt(text_input, int(a), int(b)) if "تشفير" in mode else cc.affine_decrypt(text_input, int(a), int(b))
                st.code(res)

        elif algo in ["Vigenère", "Playfair", "Row Transposition"]:
            key = st.text_input("أدخل المفتاح النصي (Keyword):", value="SECRET")
            if st.button("تنفيذ"):
                if algo == "Vigenère":
                    res = cc.vigenere_encrypt(text_input, key) if "تشفير" in mode else cc.vigenere_decrypt(text_input, key)
                elif algo == "Playfair":
                    res = cc.playfair_encrypt(text_input, key) if "تشفير" in mode else cc.playfair_decrypt(text_input, key)
                    st.write("مصفوفة Playfair المستخدمة:")
                    st.table(cc.generate_playfair_matrix(key))
                else:
                    res = cc.row_transposition_encrypt(text_input, key) if "تشفير" in mode else cc.row_transposition_decrypt(text_input, key)
                st.code(res)

        elif algo == "Monoalphabetic":
            key_alpha = st.text_input("أدخل أبجدية الاستبدال (26 حرفاً):", value="QWERTYUIOPASDFGHJKLZXCVBNM")
            if st.button("تنفيذ"):
                res = cc.monoalphabetic_encrypt(text_input, key_alpha) if "تشفير" in mode else cc.monoalphabetic_decrypt(text_input, key_alpha)
                st.code(res)

        elif algo == "Vernam":
            key_vernam = st.text_input("أدخل المفتاح (بنفس طول النص أو أطول):")
            if st.button("تنفيذ"):
                res = cc.vernam_cipher(text_input, key_vernam)
                st.code(repr(res))

        elif algo == "Rail Fence":
            rails = st.number_input("عدد الصفوف (Rails):", min_value=2, max_value=10, value=3)
            if st.button("تنفيذ"):
                res = cc.rail_fence_encrypt(text_input, int(rails)) if "تشفير" in mode else cc.rail_fence_decrypt(text_input, int(rails))
                st.code(res)

        elif algo == "Hill (2x2)":
            st.write("أدخل عناصر مصفوفة المفتاح 2x2:")
            k11 = col1.number_input("K[0][0]", value=3)
            k12 = col2.number_input("K[0][1]", value=3)
            k21 = col1.number_input("K[1][0]", value=2)
            k22 = col2.number_input("K[1][1]", value=5)
            if st.button("تنفيذ"):
                mat = [[int(k11), int(k12)], [int(k21), int(k22)]]
                res = cc.hill_encrypt(text_input, mat) if "تشفير" in mode else cc.hill_decrypt(text_input, mat)
                st.code(res)
    except Exception as e:
        st.error(f"خطأ في المدخلات: {e}")

# === القسم الثاني: AES & DES ===
elif section == "2. التشفير الحديث والملفات (AES & DES)":
    st.header("🛡️ التشفير المتماثل الحديث (AES-128 & DES)")
    algo = st.selectbox("اختر الخوارزمية:", ["AES (128-bit CBC)", "DES (64-bit CBC)"])
    target = st.radio("نوع البيانات:", ["نص (Text)", "ملف (File)"], horizontal=True)
    mode = st.radio("العملية:", ["تشفير (Encrypt)", "فك التشفير (Decrypt)"], horizontal=True)
    secret_key = st.text_input("مفتاح التشفير (16 حرف لـ AES / 8 حروف لـ DES):", type="password")

    if target == "نص (Text)":
        txt = st.text_area("أدخل النص:")
        if st.button("تنفيذ"):
            try:
                if "AES" in algo:
                    out = mc.aes_encrypt(txt.encode('utf-8'), secret_key) if "تشفير" in mode else mc.aes_decrypt(txt, secret_key).decode('utf-8')
                else:
                    out = mc.des_encrypt(txt.encode('utf-8'), secret_key) if "تشفير" in mode else mc.des_decrypt(txt, secret_key).decode('utf-8')
                st.code(out)
            except Exception as e:
                st.error(f"فشلت العملية (تأكد من المفتاح والنص المشفر): {e}")
    else:
        uploaded = st.file_uploader("ارفع الملف:")
        if uploaded and st.button("معالجة الملف"):
            try:
                data = uploaded.read()
                if "تشفير" in mode:
                    enc_str = mc.aes_encrypt(data, secret_key) if "AES" in algo else mc.des_encrypt(data, secret_key)
                    st.download_button("تحميل الملف المشفر (.enc)", enc_str, file_name=f"{uploaded.name}.enc")
                else:
                    dec_bytes = mc.aes_decrypt(data.decode('utf-8'), secret_key) if "AES" in algo else mc.des_decrypt(data.decode('utf-8'), secret_key)
                    st.download_button("تحميل الملف الأصلي", dec_bytes, file_name=uploaded.name.replace(".enc", ""))
            except Exception as e:
                st.error(f"خطأ أثناء معالجة الملف: {e}")

# === القسم الثالث: RSA ===
elif section == "3. التشفير غير المتماثل وتبادل المفاتيح (RSA)":
    st.header("🔑 التشفير غير المتماثل RSA (Plus)")
    if st.button("توليد زوج مفاتيح جديد (Public & Private Keys)"):
        pub, priv = mc.generate_rsa_keys()
        st.session_state.rsa_pub = pub
        st.session_state.rsa_priv = priv

    if "rsa_pub" in st.session_state:
        c1, c2 = st.columns(2)
        c1.text_area("المفتاح العام (Public Key):", st.session_state.rsa_pub, height=150)
        c2.text_area("المفتاح الخاص (Private Key):", st.session_state.rsa_priv, height=150)

        msg = st.text_input("الرسالة أو مفتاح الجلسة المراد تشفيره بالمفتاح العام:")
        if st.button("تشفير بـ RSA"):
            st.session_state.rsa_ct = mc.rsa_encrypt(msg, st.session_state.rsa_pub)
            st.code(st.session_state.rsa_ct)

        if "rsa_ct" in st.session_state and st.button("فك التشفير بالمفتاح الخاص"):
            st.success(f"الرسالة الأصلية: {mc.rsa_decrypt(st.session_state.rsa_ct, st.session_state.rsa_priv)}")

# === القسم الرابع: التشفير الهجين المتعدد ===
elif section == "4. التشفير الهجين المتعدد (Hybrid Multi-Layer)":
    st.header("🚀 سيناريو التشفير الهجين الكامل (Hybrid Pipeline)")
    st.info("يقوم هذا السيناريو بتشفير الرسالة بـ Vigenère ثم AES، وتشفير مفتاح AES باستخدام RSA تماماً مثل البروتوكولات الواقعية.")
    
    msg = st.text_input("الرسالة السرية:")
    vig_key = st.text_input("مفتاح Vigenère:", value="ZAGAZIG")
    aes_key = st.text_input("مفتاح AES (16 حرف):", value="MySecretAESKey16")

    if st.button("تشغيل خط التشفير الهجين"):
        pub, priv = mc.generate_rsa_keys()
        step1_classical = cc.vigenere_encrypt(msg, vig_key)
        step2_aes = mc.aes_encrypt(step1_classical.encode('utf-8'), aes_key)
        step3_rsa_key = mc.rsa_encrypt(aes_key, pub)

        st.subheader("نتائج التشفير:")
        st.write("1️⃣ **بعد طبقة Vigenère:**", step1_classical)
        st.write("2️⃣ **بعد طبقة AES-128:**", step2_aes)
        st.write("3️⃣ **مفتاح AES مشفر بـ RSA لإرساله بأمان:**", step3_rsa_key[:80] + "...")

        st.subheader("محاكاة الاستقبال وفك التشفير:")
        recovered_aes_key = mc.rsa_decrypt(step3_rsa_key, priv)
        recovered_step1 = mc.aes_decrypt(step2_aes, recovered_aes_key).decode('utf-8')
        final_plain = cc.vigenere_decrypt(recovered_step1, vig_key)
        st.success(f"✅ الرسالة المستعادة بعد فك الطبقات الثلاث: {final_plain}")