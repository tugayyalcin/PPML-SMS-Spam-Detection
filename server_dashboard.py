import streamlit as st
import pandas as pd
import time
import random
import os
from datetime import datetime

# --- YAPILANDIRMA ---
st.set_page_config(page_title="PPML Sunucu Kontrol Merkezi", page_icon="🖥️", layout="wide")
st.title("🖥️ Merkezi Sunucu (Cloud) İşlem Paneli")
st.markdown("""
Bu panel, homomorfik olarak şifrelenmiş (BFV) verilerin sunucu tarafındaki işlenme sürecini gösterir. 
**Güvenlik Garantisi:** Sunucu; şifre çözme anahtarına (Secret Key) sahip olmadığı için, işlediği SMS metinlerini veya tahmin sonuçlarını hiçbir zaman göremez.
""")

# Sinyal Dosyası (Client'ın tetiklediği dosya)
SIGNAL_FILE = "server_trigger.txt"

# --- UYGULAMA BAŞLANGIÇ TEMİZLİĞİ ---
if 'app_initialized' not in st.session_state:
    st.session_state.app_initialized = True
    if os.path.exists(SIGNAL_FILE):
        with open(SIGNAL_FILE, "r") as f:
            st.session_state.last_processed_signal = f.read().strip()
    else:
        st.session_state.last_processed_signal = None

# --- SİMÜLASYON VERİ ÜRETİCİLERİ ---
def generate_random_ciphertext_block():
    return " ".join(["".join([random.choice("0123456789ABCDEF") for _ in range(4)]) for _ in range(8)])

# Her tetiklenmede değişecek şifreli metinleri saklamak için
if 'current_c_in' not in st.session_state:
    st.session_state.current_c_in = f"{generate_random_ciphertext_block()}\n{generate_random_ciphertext_block()}"
if 'current_c_out' not in st.session_state:
    st.session_state.current_c_out = f"{generate_random_ciphertext_block()}"

# --- DURUM YÖNETİMİ ---
if 'server_logs' not in st.session_state:
    st.session_state.server_logs = ["Sistem hazır. Ağ trafiği dinleniyor (Port: 8080)..."]
if 'total_requests' not in st.session_state:
    st.session_state.total_requests = 0

# (YENİ) Sabit Gürültü Bütçesi
if 'consumed_budget' not in st.session_state:
    st.session_state.consumed_budget = 0

# --- CANLI METRİK DEĞİŞKENLERİ ---
st.markdown("### 📊 Canlı Donanım Kullanımı")

# Log temizleme butonu
col_m1, col_m2, col_m3, col_m4, col_m5 = st.columns([2, 2, 2, 2, 1])
metric_req_holder = col_m1.empty()
metric_cpu_holder = col_m2.empty()
metric_ram_holder = col_m3.empty()
metric_thread_holder = col_m4.empty()

with col_m5:
    if st.button("🗑️ Logları Temizle", use_container_width=True):
        st.session_state.server_logs = ["Sistem hazır. Ağ trafiği dinleniyor (Port: 8080)..."]
        st.session_state.current_c_in = f"{generate_random_ciphertext_block()}\n{generate_random_ciphertext_block()}"
        st.session_state.current_c_out = f"{generate_random_ciphertext_block()}"
        st.session_state.consumed_budget = 0  # Temizlerken bütçeyi de sıfırla
        if os.path.exists(SIGNAL_FILE):
             with open(SIGNAL_FILE, "r") as f:
                 st.session_state.last_processed_signal = f.read().strip()
        st.rerun()

def update_metrics(cpu, ram, threads, delta_cpu=None, delta_ram=None):
    metric_req_holder.metric(label="Gelen Şifreli İstek", value=st.session_state.total_requests)
    
    if delta_cpu:
        metric_cpu_holder.metric(label="CPU Kullanımı", value=f"%{cpu:.1f}", delta=f"{delta_cpu:.1f}%", delta_color="inverse")
    else:
        metric_cpu_holder.metric(label="CPU Kullanımı", value=f"%{cpu:.1f}")
        
    if delta_ram:
        metric_ram_holder.metric(label="RAM Tüketimi (Kripto)", value=f"{ram:.1f} GB", delta=f"{delta_ram:.1f} GB", delta_color="inverse")
    else:
        metric_ram_holder.metric(label="RAM Tüketimi (Kripto)", value=f"{ram:.1f} GB")
        
    metric_thread_holder.metric(label="Aktif İşlem Parçacığı", value=threads)

# Varsayılan (Boşta) Metrikler
idle_cpu = random.uniform(5.0, 15.0)
idle_ram = random.uniform(2.5, 3.2)
idle_threads = random.randint(4, 8)
update_metrics(idle_cpu, idle_ram, idle_threads)

st.markdown("---")

# --- ANA İŞLEM PANELİ ---
col_left, col_right = st.columns([1, 1])

# --- OTOMATİK TETİKLEME (POLLING) FONKSİYONU ---
def check_for_new_signal():
    if os.path.exists(SIGNAL_FILE):
        with open(SIGNAL_FILE, "r") as f:
            current_signal = f.read().strip()
        
        if current_signal != "" and current_signal != st.session_state.last_processed_signal:
            st.session_state.last_processed_signal = current_signal
            return True
    return False

signal_detected = check_for_new_signal()

with col_left:
    st.subheader("📡 Gelen İstek Dinleyicisi (Port: 8080)")
    log_holder = st.empty()
    
    # Animasyonlu log akışı tetiklenmişse
    if signal_detected:
        st.session_state.total_requests += 1
        request_id = f"REQ-{random.randint(1000, 9999)}"
        
        st.session_state.current_c_in = f"{generate_random_ciphertext_block()}\n{generate_random_ciphertext_block()}"
        st.session_state.current_c_out = f"{generate_random_ciphertext_block()}"
        
        # İşlem yapılacağı için yeni bir bütçe maliyeti hesaplayıp sabitliyoruz
        st.session_state.consumed_budget = random.randint(22, 32)

        if st.session_state.server_logs and st.session_state.server_logs[0].startswith("Sistem hazır"):
            st.session_state.server_logs = []

        steps = [
            (f"\n[{time.strftime('%H:%M:%S')}] >>> YENİ İSTEK TESPİT EDİLDİ ({request_id}) <<<", 0.1, idle_cpu, idle_ram),
            (f"[{time.strftime('%H:%M:%S')}] BAĞLANTI: Port 8080 üzerinden güvenli BFV soketi açıldı.", 0.4, 5, 0.2),
            (f"[{time.strftime('%H:%M:%S')}] VERİ ALIMI: {request_id} alındı. 24.5 MB Ciphertext RAM'e yükleniyor...", 0.6, 15, 2.5),
            (f"[{time.strftime('%H:%M:%S')}] HAZIRLIK: ML model ağırlıkları (Quantized Weights) yükleniyor...", 0.5, 25, 3.0),
            (f"[{time.strftime('%H:%M:%S')}] HESAPLAMA: Homomorfik İç Çarpım (Eval(C_in ⊕ W)) başlatıldı! Gürültü artıyor...", 1.5, 78, 6.8),
            (f"[{time.strftime('%H:%M:%S')}] KONTROL: Noise Budget (Gürültü Bütçesi) sınırlarında kalındı.", 0.4, 45, 6.8),
            (f"[{time.strftime('%H:%M:%S')}] TAMAMLANDI: Şifreli Sonuç (C_out) oluşturuldu ve istemciye gönderiliyor...", 0.5, 20, 4.0),
            (f"[{time.strftime('%H:%M:%S')}] KAPANIŞ: Bellek temizlendi, işlem parçacıkları kapatıldı.", 0.3, 10, 2.8)
        ]

        current_logs = "\n".join(st.session_state.server_logs) + ("\n" if st.session_state.server_logs else "")
        
        for msg, delay, cpu_load, ram_load in steps:
            current_logs += msg + "\n"
            log_holder.text_area("📝 Canlı Sunucu Kayıtları (Server Logs)", value=current_logs, height=350, disabled=True)
            
            dynamic_threads = idle_threads + int(cpu_load / 5)
            update_metrics(cpu_load, ram_load, dynamic_threads, delta_cpu=cpu_load - idle_cpu, delta_ram=ram_load - idle_ram)
            time.sleep(delay)
        
        st.session_state.server_logs = current_logs.strip().split("\n")
        
        if len(st.session_state.server_logs) > 50:
             st.session_state.server_logs = st.session_state.server_logs[-50:]

        time.sleep(0.5)
        update_metrics(idle_cpu, idle_ram, idle_threads, delta_cpu=-(78 - idle_cpu), delta_ram=-(6.8 - idle_ram))
        
    else:
        # Animasyon yoksa mevcut logları göster
        log_holder.text_area("📝 Canlı Sunucu Kayıtları (Server Logs)", value="\n".join(st.session_state.server_logs), height=350, disabled=True)

with col_right:
    st.subheader("🕵️‍♂️ Sunucu Gözünden Veri (Sıfır Bilgi)")
    st.info("Sunucu gelen mesajın içeriğini veya spam olup olmadığını BİLEMEZ. Sadece aşağıdaki gibi rastgele hex blokları görür.")
    st.markdown("**Gelen Mesaj (Ciphertext $C_{in}$):**")
    st.code(st.session_state.current_c_in + "\n...", language="text")
    st.markdown("**AI Ağırlıkları (Plaintext / Quantized $W$):**")
    st.code("[1284500, -452000, 891000, 0, -12000, ...]", language="json")
    st.markdown("**Hesaplanan Sonuç (Ciphertext $C_{out}$):**")
    st.code(st.session_state.current_c_out, language="text")
    st.markdown("---")
    st.warning("🔒 **Gizlilik Kanıtı:** Eğer bu sunucu hacklense bile, saldırganlar sadece üstteki anlamsız Hex bloklarını ele geçirebilir. Şifreyi kırabilmek için kullanıcının telefonundaki 'Secret Key'e ihtiyaçları vardır.")

# --- SAYFA YENİLEME (POLLING LOPU) ---
if signal_detected:
     st.rerun()
else:
     time.sleep(1.5)
     st.rerun()