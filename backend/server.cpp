#include "seal/seal.h"
#include <nlohmann/json.hpp>
#include <iostream>
#include <fstream>
#include <vector>
#include <chrono>

using namespace std;
using namespace seal;
using json = nlohmann::json;

struct ModelParams { vector<int64_t> weights; int64_t bias; };

ModelParams load_model(string path) {
    ifstream file(path);
    if (!file.is_open()) throw runtime_error("Model JSON bulunamadi!");
    json j; file >> j;
    return {j["weights"].get<vector<int64_t>>(), j["bias"].get<int64_t>()};
}

int main(int argc, char* argv[]) {
    cout << "=== SUNUCU (SERVER) MODULU ===" << endl;

    // Dışarıdan model ismi gelmezse varsayılan olarak Logistic Regression kullan
    string model_file = "../../models/logistic_regression_bfv_params.json"; 
    if (argc > 1) {
        model_file = string("../../models/") + argv[1]; // Python'dan gelen dosya adını al
    }

    EncryptionParameters parms(scheme_type::bfv);
    size_t poly_modulus_degree = 8192;
    parms.set_poly_modulus_degree(poly_modulus_degree);
    parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree));
    parms.set_plain_modulus(PlainModulus::Batching(poly_modulus_degree, 20));
    
    SEALContext context(parms);
    BatchEncoder batch_encoder(context);
    Evaluator evaluator(context);

    try {
        // İstemcinin Public ve Relin Anahtarlarını Yükle
        PublicKey public_key;
        ifstream pk_file("public_key.bin", ios::binary); public_key.load(context, pk_file);
        
        RelinKeys relin_keys;
        ifstream rk_file("relin_keys.bin", ios::binary); relin_keys.load(context, rk_file);

        // YENİ: İstemciden Gelen Galois Anahtarını Yükle (Makaledeki secSum / Rotate için ŞARTTIR!)
        GaloisKeys galois_keys;
        ifstream gk_file("galois_keys.bin", ios::binary);
        if(!gk_file.is_open()) throw runtime_error("galois_keys.bin bulunamadi! Once Client'i calistirin.");
        galois_keys.load(context, gk_file);

        // Şifreli SMS'i Yükle
        Ciphertext c_sms;
        ifstream sms_file("encrypted_sms.bin", ios::binary);
        if(!sms_file.is_open()) throw runtime_error("encrypted_sms.bin bulunamadi! Once Client'i calistirin.");
        c_sms.load(context, sms_file);

        cout << "[+] Istemci verileri ve anahtarlari (Galois dahil) alindi. SMS Icerigi: BİLİNMİYOR (Gizli)" << endl;

        // Modeli dinamik olarak yükle
        cout << "[+] Secilen Model: " << model_file << endl;

        ModelParams model = load_model(model_file);
        
        // Model Ağırlıklarını Şifrele
        vector<int64_t> padded_w = model.weights;
        padded_w.resize(batch_encoder.slot_count(), 0);
        Plaintext p_w; batch_encoder.encode(padded_w, p_w);
        
        Encryptor encryptor(context, public_key);
        Ciphertext c_w; encryptor.encrypt(p_w, c_w);

        cout << "[~] Yapay Zeka modeli sifreli veri uzerinde calistiriliyor..." << endl;
        
        // KRONOMETRE BASLA: Sunucu Hesaplamasi
        auto start_calc = chrono::high_resolution_clock::now();
        
        // 1. ADIM: Homomorfik Çarpma (C x C) - İç çarpımın (Dot Product) ilk aşaması
        evaluator.multiply_inplace(c_sms, c_w);
        evaluator.relinearize_inplace(c_sms, relin_keys);

        // 2. ADIM: Makaledeki 'secSum' Algoritması (Logaritmik Döndürme ve Toplama)
        // 441 feature'umuz var, bunu kapsayan en yakın 2'nin kuvveti 512'dir.
        // log2(512) = 9 adımda tüm vektörü 0. slot'a (res[0]) topluyoruz.
        Ciphertext temp;
        int d = 512; 
        for (int i = 1; i < d; i *= 2) {
            evaluator.rotate_rows(c_sms, i, galois_keys, temp); // i adım sola kaydır
            evaluator.add_inplace(c_sms, temp);                 // Kendi üstüne topla
        }

        // 3. ADIM: Bias Değerini Ekleme
        // secSum sonrası toplam skor 0. slotta (res[0]) biriktiği için, bias'ı sadece 0. slota ekliyoruz.
        vector<int64_t> bias_vec(batch_encoder.slot_count(), 0);
        bias_vec[0] = model.bias;
        Plaintext p_bias; batch_encoder.encode(bias_vec, p_bias);
        evaluator.add_plain_inplace(c_sms, p_bias);
        
        auto end_calc = chrono::high_resolution_clock::now();
        double calc_time = chrono::duration_cast<chrono::microseconds>(end_calc - start_calc).count() / 1000.0;

        // Şifreli Sonucu Kaydet
        ofstream res_file("encrypted_result.bin", ios::binary);
        c_sms.save(res_file);

        // Python arayüzünün okuyabilmesi için özel formatta yazdırıyoruz
        cout << "[METRIC:SERVER_TIME:" << calc_time << "]" << endl;
        cout << "[+] Hesaplama tamamlandi! Sifreli sonuc istemciye gonderilmeye hazir." << endl;

    } catch (const exception &e) { cerr << "HATA: " << e.what() << endl; }

    return 0;
}