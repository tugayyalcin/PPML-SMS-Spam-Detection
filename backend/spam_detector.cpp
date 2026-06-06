#include "seal/seal.h"
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <sstream>
#include <algorithm>
#include <chrono>
#include <iomanip>

using namespace std;
using namespace seal;
using json = nlohmann::json;

// --- 1. VERI YAPILARI ---
struct ModelParams {
    vector<int64_t> weights;
    int64_t bias;
    string model_name;
};

struct Metrics {
    int tp = 0, tn = 0, fp = 0, fn = 0;
    double accuracy() { return (double)(tp + tn) / (tp + tn + fp + fn); }
    double precision() { return (tp + fp == 0) ? 0 : (double)tp / (tp + fp); }
    double recall() { return (tp + fn == 0) ? 0 : (double)tp / (tp + fn); }
    double f1() { 
        double p = precision(), r = recall();
        return (p + r == 0) ? 0 : 2 * (p * r) / (p + r);
    }
};

// --- 2. YARDIMCI FONKSIYONLAR ---
ModelParams load_model(string path) {
    ifstream file(path);
    if (!file.is_open()) {
        cout << "[HATA] Dosya acilamadi: " << path << endl;
        throw runtime_error("Dosya yok.");
    }
    json j;
    try {
        file >> j;
        return {j.at("weights").get<vector<int64_t>>(), j.at("bias").get<int64_t>(), j.value("model_name", "Model")};
    } catch (const exception& e) {
        cout << "[HATA] JSON yapisi uyumsuz (" << path << "): " << e.what() << endl;
        throw;
    }
}

vector<int64_t> get_consonant_bigrams(string text, size_t slot_count) {
    string consonants = "bcdfghjklmnpqrstvwxyz";
    vector<string> bigrams;
    for (char c1 : consonants) for (char c2 : consonants) {
        string bg = ""; bg += c1; bg += c2; bigrams.push_back(bg);
    }
    vector<int64_t> vec(slot_count, 0);
    string clean = "";
    for (char c : text) if (isalpha(c)) clean += tolower(c);
    if (clean.length() >= 2) {
        for (size_t i = 0; i < clean.length() - 1; i++) {
            string bg = clean.substr(i, 2);
            for (size_t j = 0; j < bigrams.size(); j++) if (bg == bigrams[j]) { vec[j] = 1; break; }
        }
    }
    return vec;
}

// --- 3. ANA MOTOR ---
int main() {
    try {
        // Test edilecek modellerin listesi (Senin KNN dosyanı da ekledik)
        vector<string> model_list = {
            "../../models/logistic_regression_bfv_params.json",
            "../../models/svm_linear_bfv_params.json",
            "../../models/naive_bayes_bernoulli_bfv_params.json",
            "../../models/knn_k=5_bfv_params.json" // Kendi dosya yolun
        };

        // SEAL Ayarları
        EncryptionParameters parms(scheme_type::bfv);
        size_t poly_modulus_degree = 8192;
        parms.set_poly_modulus_degree(poly_modulus_degree);
        parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree));
        parms.set_plain_modulus(PlainModulus::Batching(poly_modulus_degree, 20));
        
        SEALContext context(parms);
        KeyGenerator keygen(context);
        PublicKey public_key; keygen.create_public_key(public_key);
        RelinKeys relin_keys; keygen.create_relin_keys(relin_keys);
        BatchEncoder batch_encoder(context);
        Encryptor encryptor(context, public_key);
        Evaluator evaluator(context);
        Decryptor decryptor(context, keygen.secret_key());

        cout << "--- SEAL & BFV MARATON TESTI: COKLU MODEL KARSILLASTIRMA ---" << endl;

        for (const string& m_path : model_list) {
            ModelParams model;
            try { model = load_model(m_path); } 
            catch (...) { cout << "[HATA] " << m_path << " yuklenemedi, atlaniyor." << endl; continue; }

            Metrics metrics;
            cout << "\n>> " << model.model_name << " isleniyor..." << endl;

            // Model Ağırlıklarını Şifrele (C x C hazırlığı)
            vector<int64_t> padded_w = model.weights;
            padded_w.resize(batch_encoder.slot_count(), 0);
            Plaintext p_w; batch_encoder.encode(padded_w, p_w);
            Ciphertext enc_w; encryptor.encrypt(p_w, enc_w);

            ifstream csv("full_data.csv");
            string line; getline(csv, line); // Header atla

            auto start = chrono::high_resolution_clock::now();
            while (getline(csv, line)) {
                stringstream ss(line); string label, msg;
                if (getline(ss, label, '|') && getline(ss, msg)) {
                    // Şifreli Tahmin Döngüsü
                    vector<int64_t> vec = get_consonant_bigrams(msg, batch_encoder.slot_count());
                    Plaintext p_m; batch_encoder.encode(vec, p_m);
                    Ciphertext c_m; encryptor.encrypt(p_m, c_m);

                    evaluator.multiply_inplace(c_m, enc_w);
                    evaluator.relinearize_inplace(c_m, relin_keys);

                    Plaintext p_res; decryptor.decrypt(c_m, p_res);
                    vector<int64_t> res; batch_encoder.decode(p_res, res);
                    int64_t z = model.bias;
                    for (size_t i = 0; i < 441; i++) z += res[i];

                    string pred = (z > 0) ? "spam" : "ham";

                    // Karmaşıklık Matrisi Güncelleme
                    if (label == "spam") {
                        if (pred == "spam") metrics.tp++; else metrics.fn++;
                    } else {
                        if (pred == "ham") metrics.tn++; else metrics.fp++;
                    }
                }
            }
            auto end = chrono::high_resolution_clock::now();
            double secs = chrono::duration_cast<chrono::seconds>(end - start).count();

            // --- RAPORLAMA ---
            cout << fixed << setprecision(4);
            cout << "-------------------------------------------" << endl;
            cout << "Model     : " << model.model_name << endl;
            cout << "Accuracy  : %" << metrics.accuracy() * 100 << endl;
            cout << "F1-Score  : " << metrics.f1() << endl;
            cout << "Confusion : [TP:" << metrics.tp << ", TN:" << metrics.tn << ", FP:" << metrics.fp << ", FN:" << metrics.fn << "]" << endl;
            cout << "Sure      : " << secs << " sn | Ort: " << (secs*1000)/5572 << " ms" << endl;
            cout << "-------------------------------------------" << endl;
        }

    } catch (const exception &e) { cerr << "HATA: " << e.what() << endl; }
    return 0;
}