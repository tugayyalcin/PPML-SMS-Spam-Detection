#include "seal/seal.h"
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>

using namespace std;
using namespace seal;

// Öznitelik Çıkarımı
vector<int64_t> get_consonant_bigrams(string text, size_t slot_count) {
    string consonants = "bcdfghjklmnpqrstvwxyz";
    vector<string> bigrams;
    for (char c1 : consonants) for (char c2 : consonants) bigrams.push_back(string(1, c1) + c2);
    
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

int main() {
    cout << "=== ISTEMCI (CLIENT) MODULU ===" << endl;
    
    EncryptionParameters parms(scheme_type::bfv);
    size_t poly_modulus_degree = 8192;
    parms.set_poly_modulus_degree(poly_modulus_degree);
    parms.set_coeff_modulus(CoeffModulus::BFVDefault(poly_modulus_degree));
    parms.set_plain_modulus(PlainModulus::Batching(poly_modulus_degree, 20));
    
    SEALContext context(parms);
    BatchEncoder batch_encoder(context);

    int secim;
    cout << "1. Anahtarlari Uret, SMS'i Sifrele ve Sunucuya Gonder\n2. Sunucudan Gelen Sonucu Oku\nSeciminiz: ";
    cin >> secim;
    cin.ignore();

    if (secim == 1) {
        // Anahtar Üretimi
        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        PublicKey public_key; keygen.create_public_key(public_key);
        RelinKeys relin_keys; keygen.create_relin_keys(relin_keys);
        
        // YENİ: Makaledeki 'secSum' (Rotate) islemleri icin Galois Anahtari SARTTIR!
        GaloisKeys galois_keys; keygen.create_galois_keys(galois_keys);

        // Anahtarları Dosyaya Kaydet
        ofstream sk_file("secret_key.bin", ios::binary); secret_key.save(sk_file);
        ofstream pk_file("public_key.bin", ios::binary); public_key.save(pk_file);
        ofstream rk_file("relin_keys.bin", ios::binary); relin_keys.save(rk_file);
        
        // YENİ: Galois anahtarını sunucuya gönderiyoruz
        ofstream gk_file("galois_keys.bin", ios::binary); galois_keys.save(gk_file);
        
        cout << "[+] Anahtarlar uretildi (Public, Relin ve Galois) sunucu icin hazirlandi." << endl;

        // Kullanıcıdan SMS Al
        string sms;
        cout << "\nTest edilecek SMS metnini girin: ";
        getline(cin, sms);

        vector<int64_t> features = get_consonant_bigrams(sms, batch_encoder.slot_count());
        Plaintext p_sms; batch_encoder.encode(features, p_sms);
        
        Encryptor encryptor(context, public_key);
        Ciphertext c_sms; 
        
        auto start_enc = chrono::high_resolution_clock::now();
        encryptor.encrypt(p_sms, c_sms);
        auto end_enc = chrono::high_resolution_clock::now();
        double enc_time = chrono::duration_cast<chrono::microseconds>(end_enc - start_enc).count() / 1000.0;

        ofstream sms_file("encrypted_sms.bin", ios::binary);
        c_sms.save(sms_file);
        
        cout << "[METRIC:ENCRYPT_TIME:" << enc_time << "]" << endl;
        cout << "[+] SMS sifrelendi ve gonderilmeye hazir!" << endl;

    } else if (secim == 2) {
        SecretKey secret_key;
        ifstream sk_file("secret_key.bin", ios::binary);
        secret_key.load(context, sk_file);
        
        Decryptor decryptor(context, secret_key);
        
        Ciphertext c_res;
        ifstream res_file("encrypted_result.bin", ios::binary);
        if (!res_file.is_open()) { cout << "HATA: Sunucu henuz sonucu uretmemis!" << endl; return 1; }
        c_res.load(context, res_file);

        auto start_dec = chrono::high_resolution_clock::now();
        Plaintext p_res; decryptor.decrypt(c_res, p_res);
        vector<int64_t> res; batch_encoder.decode(p_res, res);
        auto end_dec = chrono::high_resolution_clock::now();
        double dec_time = chrono::duration_cast<chrono::microseconds>(end_dec - start_dec).count() / 1000.0;

        // YENİ: Artik döngü yok! Sunucu makaledeki secSum'i yapip cevabi 0. slot'a koydu.
        int64_t final_score = res[0]; 

        cout << "[METRIC:DECRYPT_TIME:" << dec_time << "]" << endl;
        cout << "\n[!] SUNUCU KARARI: " << (final_score > 0 ? ">>> SPAM <<<" : ">>> NORMAL (HAM) <<<") << endl;
    }
    return 0;
}