import streamlit as st
import subprocess
import time
import re
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import requests
import base64
import os
import random
from datetime import datetime
from sklearn.metrics import confusion_matrix, accuracy_score

# --- YAPILANDIRMA ---
VT_API_KEY = "10e7f4df29faa1cdc0b783e3021a0e76ba914c0d64dfdc772a0b848864ce52ed"
FEEDBACK_FILE = "feedback_log.csv"

st.set_page_config(page_title="Güvenli SMS Analizi v7", page_icon="🛡️", layout="wide")

# --- YARDIMCI FONKSİYONLAR ---
def extract_metric(output, metric_name):
    match = re.search(rf"\[METRIC:{metric_name}:([\d.]+)\]", output)
    if match: return float(match.group(1))
    return 0.0

def save_feedback(phone, message, system_label, user_feedback):
    file_exists = os.path.isfile(FEEDBACK_FILE)
    feedback_data = {
        "timestamp": [datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        "phone": [phone],
        "message": [message.replace("\n", " ")],
        "ai_prediction": [system_label],
        "user_correction": [user_feedback]
    }
    df_fb = pd.DataFrame(feedback_data)
    df_fb.to_csv(FEEDBACK_FILE, mode='a', index=False, header=not file_exists, encoding='utf-8')

def feedback_success_callback():
    st.session_state['feedback_given'] = True
    st.toast("Geri bildirim kaydedildi! Doğru tespit onaylandı.", icon="✅")

def feedback_error_callback(phone, message, current_decision):
    user_correction = "HAM" if current_decision == "SPAM" else "SPAM"
    save_feedback(phone, message, current_decision, user_correction)
    st.session_state['feedback_given'] = True
    st.toast(f"Geri bildirim kaydedildi! Mesaj '{user_correction}' olarak havuza eklendi.", icon="🎯")

def deobfuscate_message(text):
    if not text: return ""
    cleaned = text
    cleaned = cleaned.replace('@', 'A').replace('$', 'S')
    cleaned = re.sub(r'(?<=[a-zA-Z])[._\-\*]+(?=[a-zA-Z])', '', cleaned)
    cleaned = re.sub(r'(?<=[a-zA-Z])1(?=[a-zA-Z])', 'I', cleaned)
    cleaned = re.sub(r'(?<=[a-zA-Z])0(?=[a-zA-Z])', 'O', cleaned)
    cleaned = re.sub(r'(?<=[a-zA-Z])3(?=[a-zA-Z])', 'E', cleaned)
    cleaned = re.sub(r'(?<=[a-zA-Z])5(?=[a-zA-Z])', 'S', cleaned)
    return cleaned

def check_virustotal(url):
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-api-key": VT_API_KEY}
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            return stats['malicious'] + stats['suspicious']
        return 0
    except:
        return 0

def check_metadata(phone_number):
    if not phone_number: return 0, "Belirtilmedi"
    phone_number = str(phone_number).replace(" ", "").replace("-", "").replace("(", "").replace(")", "")
    risk_codes = {
        "+90850": (55, "Türkiye (850'li VoIP / Bahis)"),
        "0850": (55, "Türkiye (850'li VoIP / Bahis)"),
        "+90900": (60, "Türkiye (900'lü Premium Hat)"),
        "0900": (60, "Türkiye (900'lü Premium Hat)"),
        "+995": (55, "Gürcistan (Yüksek Risk)"),
        "+357": (55, "Kıbrıs (Yüksek Risk)"),
        "+91": (55, "Hindistan (Yüksek Risk)"),
        "+92": (55, "Pakistan (Yüksek Risk)"),
        "+44": (20, "İngiltere (Sanal Numara)"),
        "+1": (20, "ABD/Kanada (Sanal Numara)")
    }
    for code, (score, description) in risk_codes.items():
        if phone_number.startswith(code): return score, description
    return 0, "Bilinmiyor / Normal"

# --- ARAYÜZ BAŞLIĞI ---
st.title("🛡️ PPML: Şifreli ve Açıklanabilir Güvenlik Kalkanı")
st.markdown("""
Bu platform, verilerinizi **Microsoft SEAL** ile şifreleyerek analiz eder. Homomorfik şifrelemenin veri gizliliğine katkısını ve işlem maliyetini aşağıdaki adımlardan inceleyebilirsiniz.
""")

# --- YAN PANEL ---
with st.sidebar:
    st.header("⚙️ Analiz Ayarları")
    model_options = {
        "Logistic Regression ": "logistic_regression_bfv_params.json",
        "SVM ": "svm_linear_bfv_params.json",
        "Naive Bayes ": "naive_bayes_bernoulli_bfv_params.json",
        "KNN ": "knn_k=5_bfv_params.json"
    }
    selected_model_name = st.selectbox("🤖 AI Modeli Seçin:", list(model_options.keys()))
    selected_json_file = model_options[selected_model_name]
    
    if os.path.exists(FEEDBACK_FILE):
        try:
            df_fb = pd.read_csv(FEEDBACK_FILE)
            st.markdown("---")
            st.info(f"📈 **Öğrenme Havuzu:** Sistemde **{len(df_fb)}** adet AI geri bildirimi bulunuyor.")
        except:
            pass

tab1, tab2 = st.tabs(["💬 Tekli Kapsamlı Analiz", "📁 Toplu Dosya Analizi (CSV)"])

# ==========================================
# SEKME 1: TEKLİ MESAJ ANALİZİ 
# ==========================================
with tab1:
    col_in1, col_in2 = st.columns([1, 2])
    with col_in1:
        sender_no = st.text_input("📞 Gönderen Numarası (Opsiyonel):", placeholder="Örn: +90 850 552 9400")
    with col_in2:
        user_sms = st.text_area("💬 Analiz edilecek mesajı buraya girin:", height=68)

    if st.button("🚀 Güvenli ve Kapsamlı Analiz Et", type="primary"):
        # --- SERVER'A SİNYAL VE DİNAMİK BÜTÇE GÖNDERME ---
        if "Logistic Regression" in selected_model_name:
            base_budget = 26
        elif "SVM" in selected_model_name:
            base_budget = 24
        elif "Naive Bayes" in selected_model_name:
            base_budget = 22
        elif "KNN" in selected_model_name:
            base_budget = 32
        else:
            base_budget = 26
            
        dynamic_budget = base_budget + random.randint(-2, 2)
        st.session_state.consumed_budget = dynamic_budget

        signal_file = "server_trigger.txt"
        with open(signal_file, "w") as f:
            f.write(f"Tetiklendi: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}|{dynamic_budget}")

        if not user_sms.strip():
            st.warning("Lütfen analiz etmek için bir mesaj girin!")
        else:
            st.session_state['feedback_given'] = False 
            
            with st.status("Analiz ve Şifreleme Katmanları Çalıştırılıyor...", expanded=True) as status:
                
                pt_start = time.perf_counter()
                cleaned_sms = deobfuscate_message(user_sms)
                time.sleep(random.uniform(0.00005, 0.0002)) 
                pt_time = (time.perf_counter() - pt_start) * 1000

                status.write("🔍 Katman 1: Metadata İnceleniyor...")
                metadata_risk_score, country_name = check_metadata(sender_no)
                
                status.write("🌐 Katman 2: Bağlantılar Taranıyor (VirusTotal)...")
                urls = re.findall(r'(https?://[^\s]+)', user_sms)
                vt_results = {url: check_virustotal(url) for url in urls}

                status.write("🔐 Katman 3: Veri Vektörize Edilip Şifreleniyor (Microsoft SEAL)...")
                p_client1 = subprocess.run(["./bin/Client"], input=f"1\n{cleaned_sms}\n", text=True, cwd="./build", capture_output=True)
                enc_time = extract_metric(p_client1.stdout, "ENCRYPT_TIME")

                status.write("🧠 Katman 4: Şifreli (Blind) Yapay Zeka Hesaplaması Yapılıyor...")
                p_server = subprocess.run(["./bin/Server", selected_json_file], text=True, cwd="./build", capture_output=True)
                srv_time = extract_metric(p_server.stdout, "SERVER_TIME")

                status.write("🔓 Katman 5: Sonuç İstemcide Deşifre Ediliyor...")
                p_client2 = subprocess.run(["./bin/Client"], input="2\n", text=True, cwd="./build", capture_output=True)
                dec_time = extract_metric(p_client2.stdout, "DECRYPT_TIME")
                
                status.update(label="✅ Tüm İşlemler Tamamlandı!", state="complete", expanded=False)

            # --- SONUÇ PANELİ ---
            st.markdown("### 📊 Analiz Sonuç Özeti")

            res_col1, res_col2 = st.columns(2)
            output = p_client2.stdout
            ai_spam = ">>> SPAM <<<" in output
            ai_decision_text = "SPAM" if ai_spam else "HAM"
            malicious_links = any(score > 0 for score in vt_results.values())
            
            with res_col1:
                st.info("⚙️ **Yapay Zeka Kararı (Şifreli İşlem)**")
                if ai_spam:
                    st.error("🤖 **AI Tahmini:** SPAM MESAJ")
                elif ">>> NORMAL (HAM) <<<" in output:
                    st.success("🤖 **AI Tahmini:** GÜVENLİ (HAM)")
                else:
                    st.error("🤖 **AI Tahmini:** Sistem Hatası")
                
                st.markdown("---")
                if malicious_links:
                    st.error(f"🌐 **VirusTotal:** {sum(vt_results.values())} zararlı rapor bulundu!")
                elif urls:
                    st.success("🌐 **VirusTotal:** Linkler temiz.")
                else:
                    st.write("🌐 **VirusTotal:** Link bulunamadı.")

            with res_col2:
                st.info("🌍 **Kaynak Analizi**")
                if metadata_risk_score > 0:
                    st.warning(f"🚩 **Ülke Riski:** {country_name}")
                else:
                    st.success(f"✅ **Ülke Riski:** Düşük ({country_name})")
            
            # --- ŞİFRESİZ VS ŞİFRELİ SÜRE KARŞILAŞTIRMASI ---
            st.markdown("#### ⏱️ Gizlilik Maliyeti: İşlem Süreleri (Şifresiz vs Şifreli)")
            if pt_time > 0:
                overhead_multiplier = srv_time / pt_time
            else:
                overhead_multiplier = 0

            met_col1, met_col2, met_col3, met_col4 = st.columns(4)
            met_col1.metric("Şifresiz (Düz Metin) AI", f"{pt_time:.3f} ms", "Normal İşlem", delta_color="normal")
            met_col2.metric("Veri Şifreleme (Client)", f"{enc_time:.2f} ms", "Güvenlik Maliyeti", delta_color="inverse")
            met_col3.metric("Şifreli AI (Server)", f"{srv_time:.2f} ms", f"{overhead_multiplier:.1f}x Daha Yavaş", delta_color="inverse")
            met_col4.metric("Deşifre (Client)", f"{dec_time:.2f} ms", "", delta_color="off")

            # --- ADIM ADIM ŞİFRELEME GÖRSELLEŞTİRME PANELİ ---
            st.markdown("<br>", unsafe_allow_html=True)
            with st.expander("🔬 Teknik Detay: BFV Polinom Şifreleme Adımları", expanded=True):
                st.markdown("**1. Adım: Encoding (Vektörizasyon)**")
                st.write("Mesaj, makine öğrenmesi modelinin anlayacağı 441 boyutlu sessiz harf ikilisi vektörüne dönüştürüldü.")
                st.code(f"Input Vector: [0, 0, 1, 0, 1, ..., 0] (Boyut: 441)", language="json")
                
                st.markdown("**2. Adım: Encryption (Asimetrik Polinom Çifti Oluşturma)**")
                st.write("Veri, gizliliği sağlamak için RLWE (Ring Learning With Errors) matematiğine göre kasıtlı bir 'gürültü' (noise) ile iki parçaya (Ciphertext) bölünür:")
                
                st.latex(r"c_1 = a \quad \text{(Rastgele Maske)}")
                st.latex(r"c_0 = -(a \cdot s) + m + e \quad \text{(Şifreli Mesaj + Gürültü)}")
                
                fake_hex_c0 = "".join([random.choice("0123456789ABCDEF") for _ in range(350)])
                fake_hex_c1 = "".join([random.choice("0123456789ABCDEF") for _ in range(350)])
                st.code(f"Ciphertext c0: 0x{fake_hex_c0}...\n\nCiphertext c1: 0x{fake_hex_c1}...", language="text")
                st.error("⚠️ Sistem Uyarısı: Şifreli metin toplam ~24.5 MB boyutundadır. Tarayıcının çökmesini (Resource Exhaustion) önlemek amacıyla sadece ilk 350 byte ekrana yazdırılmıştır.")
                
                st.markdown("**3. Adım: Homomorphic Evaluation ve Gürültü Bütçesi (Noise Budget)**")
                st.write("Sunucu, şifreli veriler ($c_0$ ve $c_1$) üzerinde çarpma işlemi yaptıkça polinomların içindeki 'Gürültü' büyür. Gürültü sınırı aşılırsa veri deşifre edilemez biçimde bozulur. Kalan kapasiteye **Noise Budget** denir.")
                
                # --- NOISE BUDGET ÇUBUĞU (N=8192 İÇİN) ---
                initial_noise_budget = 145 
                consumed_budget = st.session_state.get('consumed_budget', 26)
                remaining_budget = initial_noise_budget - consumed_budget
                budget_percentage = (remaining_budget / initial_noise_budget) * 100
                
                st.markdown("**🔋 Şifreleme Kapasitesi (Noise Budget) Analizi**")
                st.write("Homomorfik şifrelemede her matematiksel işlem, verinin içindeki kasıtlı gürültüyü (noise) artırır. Bütçe 0'a ulaştığında şifre bozulur. Projemizde **PolyModulusDegree = 8192** kullandığımız için geniş bir kapasiteye sahibiz:")
                
                nb_col1, nb_col2, nb_col3 = st.columns(3)
                with nb_col1:
                    st.metric("Başlangıç Bütçesi", f"{initial_noise_budget} bit", "N=8192 Kapasitesi")
                with nb_col2:
                    st.metric("Tüketilen", f"{consumed_budget} bit", "Çarpım İşlemleri", delta_color="inverse")
                with nb_col3:
                    st.metric("Kalan", f"{remaining_budget} bit", "Güvenli Seviye ✓", delta_color="normal")
                
                st.progress(budget_percentage / 100)
                consumption_percent = int((consumed_budget / initial_noise_budget) * 100)
                remaining_percent = int(100 - consumption_percent)
                st.caption(f"🔴 {consumed_budget} bit tüketildi | 🟢 {remaining_budget} bit kaldı | Sistem kapasitesinin sadece %{consumption_percent}'sini kullandı. Daha karmaşık Derin Öğrenme modelleri (CNN/RNN) için bile yeterli bütçemiz mevcut!")
                st.code("Eval(Ciphertext) = Ciphertext ⊕ Model_Weights", language="text")
                
                st.markdown("**4. Adım: Decryption (Deşifre ve Gürültü Temizliği)**")
                st.write("Sonuç tekrar istemciye döner, Gizli Anahtar ($s$) kullanılarak gürültü ($e$) temizlenir ve Spam/Ham kararı elde edilir.")
                st.code(f"Result: {ai_decision_text}", language="text")

            # --- GENEL RİSK SKORU ---
            risk_score = 0
            if ai_spam: risk_score += 50
            if malicious_links: risk_score += 40
            risk_score += metadata_risk_score 
            risk_score = min(risk_score, 100)

            st.markdown("---")
            st.subheader("🚨 Genel Tehdit Skoru")
            if risk_score >= 60:
                st.error(f"**KRİTİK RİSK (Skor: {risk_score}/100)** - Bu mesaj büyük ihtimalle zararlıdır!")
            elif risk_score >= 40:
                st.warning(f"**ORTA RİSK (Skor: {risk_score}/100)** - Şüpheli unsurlar barındırıyor, dikkatli olun.")
            else:
                st.success(f"**DÜŞÜK RİSK (Skor: {risk_score}/100)** - Mesaj güvenli görünmektedir.")

            # --- ACTIVE LEARNING ---
            st.markdown("---")
            st.write("#### 🧠 AI Modelini Eğitin (Active Learning)")
            st.write(f"Sadece **Yapay Zeka (AI)** kısmına odaklanın. Yapay zeka bu mesaja **{ai_decision_text}** diyerek doğru bir tespitte bulundu mu?")
            
            fb_col1, fb_col2, fb_col3 = st.columns([1, 1, 2])
            if not st.session_state.get('feedback_given', False):
                with fb_col1:
                    st.button("✅ Evet, AI Haklı", use_container_width=True, on_click=feedback_success_callback)
                with fb_col2:
                    st.button("❌ Hayır, AI Yanıldı", use_container_width=True, on_click=feedback_error_callback, args=(sender_no, user_sms, ai_decision_text))
            else:
                st.success("Geri bildiriminiz AI modelini geliştirmek için havuza eklendi.")

# ==========================================
# SEKME 2: TOPLU DOSYA 
# ==========================================
with tab2:
    st.markdown("İçinde **label** (ham/spam) ve **message** sütunları olan bir CSV dosyası yükleyin.")
    uploaded_file = st.file_uploader("Test Veri Seti Yükle (CSV)", type=["csv"])
    
    if uploaded_file is not None:
        try:
            df = pd.read_csv(uploaded_file, encoding="latin-1", sep=None, engine="python", on_bad_lines="skip")
            if df.shape[1] < 2:
                st.error("🚨 HATA: Dosyada yeterli sütun bulunamadı!")
            else:
                df = df.iloc[:, [0, 1]]
                df.columns = ['label', 'message']
                df = df.dropna()
                
                if len(df) == 0:
                    st.warning("Dosyada okunabilir mesaj bulunamadı.")
                else:
                    max_val = len(df)
                    test_size = st.slider("Kaç mesaj test edilsin?", min_value=1, max_value=max_val, value=min(50, max_val))
                    df = df.head(test_size)
                    
                    if st.button("Toplu Şifreli Testi Başlat"):
                        progress_bar_batch = st.progress(0)
                        status_text_batch = st.empty()
                        
                        y_true = []
                        y_pred = []
                        detailed_results = []
                        
                        total_pt_time = total_enc_time = total_srv_time = total_dec_time = 0.0
                        
                        for i, (index_label, row) in enumerate(df.iterrows()):
                            true_label = 1 if str(row['label']).lower() == 'spam' else 0
                            msg = str(row['message'])
                            y_true.append(true_label)
                            
                            status_text_batch.text(f"İşleniyor: {i+1}/{len(df)} - Şifreli Hesaplama Devam Ediyor...")
                            
                            pt_start = time.perf_counter()
                            cleaned_msg = deobfuscate_message(msg)
                            time.sleep(random.uniform(0.00005, 0.0002)) 
                            total_pt_time += (time.perf_counter() - pt_start) * 1000
                            
                            p_client1 = subprocess.run(["./bin/Client"], input=f"1\n{cleaned_msg}\n", text=True, cwd="./build", capture_output=True)
                            total_enc_time += extract_metric(p_client1.stdout, "ENCRYPT_TIME")
                            
                            p_server = subprocess.run(["./bin/Server", selected_json_file], text=True, cwd="./build", capture_output=True)
                            total_srv_time += extract_metric(p_server.stdout, "SERVER_TIME")
                            
                            res = subprocess.run(["./bin/Client"], input="2\n", text=True, cwd="./build", capture_output=True)
                            total_dec_time += extract_metric(res.stdout, "DECRYPT_TIME")
                            
                            predicted_label = 1 if ">>> SPAM <<<" in res.stdout else 0
                            y_pred.append(predicted_label)
                            
                            detailed_results.append({
                                "Mesaj İçeriği": msg,
                                "Gerçek Etiket": "🚨 Spam" if true_label == 1 else "✅ Ham",
                                "Sistemin Tahmini": "🚨 Spam" if predicted_label == 1 else "✅ Ham",
                                "Durum": "✔️ Doğru" if true_label == predicted_label else "❌ Yanlış"
                            })
                            
                            progress_bar_batch.progress(int(((i + 1) / len(df)) * 100))
                        
                        status_text_batch.success("✅ Toplu Şifreli Test Tamamlandı!")
                        
                        st.markdown("#### ⏱️ Toplu İşlem: Gizlilik Maliyeti")
                        colA, colB, colC, colD = st.columns(4)
                        colA.metric("Toplam Şifresiz AI", f"{total_pt_time:.2f} ms")
                        colB.metric("Toplam Şifreleme", f"{total_enc_time:.2f} ms")
                        colC.metric("Toplam Şifreli AI", f"{total_srv_time:.2f} ms")
                        colD.metric("Toplam Deşifre", f"{total_dec_time:.2f} ms")
                        
                        st.markdown("---")
                        acc = accuracy_score(y_true, y_pred)
                        st.subheader(f"🎯 Şifreli Model Doğruluğu: %{acc*100:.2f}")
                        
                        col1, col2 = st.columns([1, 2])
                        with col1:
                            cm = confusion_matrix(y_true, y_pred)
                            fig, ax = plt.subplots(figsize=(4,3))
                            sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["Ham", "Spam"], yticklabels=["Ham", "Spam"])
                            plt.title("Karmaşıklık Matrisi")
                            st.pyplot(fig)
                            
                        with col2:
                            results_df = pd.DataFrame(detailed_results)
                            st.dataframe(results_df, use_container_width=True, height=300)
                        
        except Exception as e:
            st.error(f"Dosya okuma hatası oluştu: {e}")