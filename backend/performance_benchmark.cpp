#include "seal/seal.h"
#include <iostream>
#include <vector>
#include <chrono>
#include <iomanip>

using namespace std;
using namespace seal;

void run_benchmark(size_t poly_modulus_degree) {
    EncryptionParameters parms(scheme_type::bfv);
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

    // Test verisi (Sahte ağırlık ve mesaj)
    vector<int64_t> pod(batch_encoder.slot_count(), 1);
    Plaintext p; batch_encoder.encode(pod, p);
    Ciphertext c1, c2;
    encryptor.encrypt(p, c1);
    encryptor.encrypt(p, c2);

    int test_count = 100;
    auto start = chrono::high_resolution_clock::now();
    
    int noise_after = 0;
    for(int i=0; i < test_count; i++) {
        Ciphertext result;
        evaluator.multiply(c1, c2, result);
        evaluator.relinearize_inplace(result, relin_keys);
        if(i == 0) noise_after = decryptor.invariant_noise_budget(result);
    }

    auto end = chrono::high_resolution_clock::now();
    auto total_ms = chrono::duration_cast<chrono::milliseconds>(end - start).count();

    cout << "| " << setw(10) << poly_modulus_degree 
         << " | " << setw(15) << (double)total_ms / test_count 
         << " ms | " << setw(10) << noise_after << " bits |" << endl;
}

int main() {
    cout << "\n--- SEAL/BFV M4 PERFORMANCE BENCHMARK ---" << endl;
    cout << "--------------------------------------------------------" << endl;
    cout << "| Degere (N) | Islem Suresi (Avg) | Kalan Gurultu |" << endl;
    cout << "--------------------------------------------------------" << endl;

    try {
        run_benchmark(4096);
        run_benchmark(8192);
        run_benchmark(16384);
    } catch (exception &e) {
        cout << "[HATA] Parametre hatasi: " << e.what() << endl;
    }
    
    cout << "--------------------------------------------------------" << endl;
    return 0;
}