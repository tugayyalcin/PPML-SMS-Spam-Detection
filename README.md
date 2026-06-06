# 🛡️ PPML-SMS: Privacy-Preserving Machine Learning for Encrypted SMS Spam Detection

<div align="center">

**Homomorphic Encryption-Based Secure SMS Classification Using Microsoft SEAL (BFV Scheme)**

[![SEAL](https://img.shields.io/badge/Microsoft%20SEAL-4.1.2-blue?logo=microsoft)](https://github.com/Microsoft/SEAL)
[![Python](https://img.shields.io/badge/Python-3.10+-yellow?logo=python)](https://python.org)
[![C++17](https://img.shields.io/badge/C++-17-00599C?logo=cplusplus)](https://isocpp.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.54-FF4B4B?logo=streamlit)](https://streamlit.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## 📖 Overview

This project implements a **Privacy-Preserving Machine Learning (PPML)** system that classifies SMS messages as **spam or ham (legitimate)** entirely over **homomorphically encrypted data**. The server performs blind inference on ciphertexts using the BFV (Brakerski/Fan–Vercauteren) scheme provided by [Microsoft SEAL](https://github.com/Microsoft/SEAL) — it **never sees** the plaintext message, the extracted features, or the classification result.

### Key Highlights

- 🔐 **End-to-end encryption**: SMS features are encrypted on the client, classified blindly on the server, and decrypted only by the client.
- 🧠 **4 ML classifiers**: Logistic Regression, SVM (Linear), Naive Bayes (Bernoulli), and KNN — all operating on encrypted data.
- 📊 **Zero accuracy loss**: Encrypted classification produces identical results to plaintext classification (verified on 5,572 messages).
- ⚡ **Efficient**: Leverages SIMD batching (`BatchEncoder`) and logarithmic-complexity `secSum` for fast homomorphic inner-product computation.
- 🌐 **Interactive UI**: Streamlit-based client dashboard + live server monitoring panel.

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         CLIENT (Python / Streamlit)                        │
│                                                                             │
│  SMS Input ──► Deobfuscation ──► C++ Client Binary ──► Encrypted SMS       │
│                                    │  (Key Generation)     (ciphertext)     │
│                                    │  Public Key ──────────────────────┐    │
│                                    │  Relin Keys ──────────────────────┤    │
│                                    │  Galois Keys ─────────────────────┤    │
│                                    │  Encrypted SMS ───────────────────┤    │
└────────────────────────────────────┼──────────────────────────────────┼─────┘
                                     │                                  │
                              Secret Key                                │
                           (stays on client)                            │
                                                                        ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SERVER (C++ / Microsoft SEAL)                      │
│                                                                             │
│  Load Encrypted SMS ──► Load Model Weights ──► Homomorphic Evaluation:     │
│                                                                             │
│    1. SIMD Multiply (secDotP step 1):  c_sms ⊗ c_weights                  │
│    2. Relinearize:                     reduce ciphertext size              │
│    3. secSum (log₂ rotations):         accumulate into slot[0]             │
│    4. Add Bias:                        c_result + bias                     │
│                                                                             │
│  Output: Encrypted Result (ciphertext) ──► Sent back to Client             │
│                                                                             │
│  ⚠️  Server NEVER sees: plaintext SMS, features, or classification result  │
└─────────────────────────────────────────────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         CLIENT (Decryption)                                │
│                                                                             │
│  Load Encrypted Result ──► Decrypt with Secret Key ──► Decode ──► res[0]   │
│                                                                             │
│  if res[0] > 0  →  🚨 SPAM                                                │
│  if res[0] ≤ 0  →  ✅ HAM                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 🔬 Cryptographic Details

### BFV Parameters

| Parameter | Value | Description |
|---|---|---|
| Scheme | BFV | Brakerski/Fan–Vercauteren (SWHE) |
| `poly_modulus_degree` (N) | 8192 | Polynomial ring dimension; enables ~8192 SIMD slots |
| `coeff_modulus` | BFVDefault(8192) | Ciphertext coefficient modulus |
| `plain_modulus` | Batching(8192, 20) | 20-bit plaintext modulus, batching-compatible |
| Initial Noise Budget | ~145 bits | Sufficient for multiply + 9 rotations + add |

### Implemented Secure Algorithms

The homomorphic evaluation pipeline implements two key algorithms from the reference paper:

#### secDotP (Secure Dot Product — Algorithm 4)

Computes the inner product of two encrypted vectors:

1. **SIMD Multiply**: Element-wise homomorphic multiplication of the encrypted feature vector with the quantized model weights (using extremely fast Ciphertext-Plaintext multiplication for parametric models)
2. **Relinearize**: Reduces the ciphertext size after multiplication
3. **secSum**: Accumulates all slots into `slot[0]` (see below)

#### secSum (Secure Sum — Algorithm 1)

Accumulates all elements of a ciphertext vector into the first slot using logarithmic rotate-and-add:

```
for i = 1, 2, 4, 8, ..., 256:
    temp = rotate_rows(ciphertext, i, galois_keys)
    ciphertext += temp
```

- **Feature dimension**: 441 (consonant bigrams from 21 consonants: 21² = 441)
- **d = 512** (nearest power of 2 ≥ 441)
- **Iterations**: log₂(512) = **9 rotation-addition steps**
- **Result**: Sum accumulated in `slot[0]`

### Key Management

| Key | Generated By | Shared With | Purpose |
|---|---|---|---|
| Secret Key | Client | ❌ Nobody | Decryption only |
| Public Key | Client | ✅ Server | Encryption |
| Relinearization Keys | Client | ✅ Server | Size reduction after multiply |
| Galois Keys | Client | ✅ Server | Ciphertext rotation (secSum) |

---

## 📁 Project Structure

```
SEAL/
├── app.py                          # 🖥️  Streamlit client UI (single + batch analysis)
├── server_dashboard.py             # 📡  Streamlit server monitoring dashboard
├── backend/
│   ├── client.cpp                  # 🔐  C++ Client: key gen, encrypt, decrypt
│   ├── server.cpp                  # 🧠  C++ Server: homomorphic evaluation (secDotP + secSum)
│   ├── spam_detector.cpp           # 🧪  Standalone batch encrypted evaluation engine
│   ├── performance_benchmark.cpp   # ⏱️  SEAL/BFV performance benchmark (N=4096/8192/16384)
│   ├── generate_cm.py              # 📊  Batch encrypted testing & confusion matrix generator
│   ├── full_data.csv               # 📋  SMS Spam Collection dataset (5,572 messages)
│   └── test_data.csv               # 📋  Small test dataset
├── models/
│   ├── logistic_regression_bfv_params.json
│   ├── svm_linear_bfv_params.json
│   ├── naive_bayes_bernoulli_bfv_params.json
│   └── knn_k=5_bfv_params.json
├── Sifreli_Sonuclar/               # 📈  Encrypted model results (confusion matrices, metrics)
├── Sifresiz_Sonuclar/              # 📈  Plaintext baseline results for comparison
├── CMakeLists.txt                  # 🔧  Build system (SEAL + Client + Server targets)
├── native/                         # 📦  Microsoft SEAL 4.1.2 source code
├── build/                          # 🏗️  Compiled binaries (bin/Client, bin/Server)
└── venv/                           # 🐍  Python virtual environment
```

---

## 📊 Experimental Results

All experiments were conducted on the **SMS Spam Collection** dataset (5,572 messages: 4,825 ham + 747 spam).

### Classification Accuracy (Encrypted vs. Plaintext)

| Model | Accuracy | Precision | Recall | F1-Score | Accuracy Loss |
|---|---|---|---|---|---|
| **Naive Bayes** | 93.14% | 69.73% | 86.35% | 0.7715 | **0%** ✅ |
| **Logistic Regression** | 91.35% | 62.12% | 90.90% | 0.7380 | **0%** ✅ |
| **SVM (Linear)** | 91.06% | 61.31% | 90.36% | 0.7305 | **0%** ✅ |
| **KNN (k=5)** | 89.09% | 55.95% | 87.55% | 0.6827 | **0%** ✅ |

> **Key Finding**: Encrypted classification produces **identical** results to plaintext classification across all four models and all 5,572 test messages. This confirms that the BFV parameter selection (N=8192, 20-bit plaintext modulus) provides sufficient noise budget for the computation pipeline without any loss of accuracy.

---

## 🚀 Installation & Setup

### Prerequisites

| Requirement | Minimum Version |
|---|---|
| macOS / Linux | macOS 12+ or Ubuntu 20.04+ |
| CMake | ≥ 3.13 |
| C++ Compiler | Clang++ ≥ 5.0 or G++ ≥ 6.0 (C++17) |
| Python | ≥ 3.10 |
| nlohmann/json | (installed via Homebrew or system package manager) |

### Step 1: Clone the Repository

```bash
git clone https://github.com/<your-username>/PPML-SMS-Spam-Detection.git
cd PPML-SMS-Spam-Detection
```

### Step 2: Install C++ Dependencies

```bash
# macOS (Homebrew)
brew install cmake nlohmann-json

# Ubuntu/Debian
sudo apt-get install cmake nlohmann-json3-dev
```

### Step 3: Build Microsoft SEAL & Project Binaries

```bash
cmake -S . -B build
cmake --build build -j$(nproc)
```

This compiles:
- `build/bin/Client` — Client binary (key generation, encryption, decryption)
- `build/bin/Server` — Server binary (homomorphic evaluation)
- `build/bin/Benchmark` — Performance benchmark tool

### Step 4: Set Up Python Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install streamlit pandas numpy scikit-learn matplotlib seaborn requests tqdm
```

---

## ▶️ Usage

### Single Message Analysis (Interactive UI)

```bash
source venv/bin/activate
streamlit run app.py
```

This launches the client interface at `http://localhost:8501` where you can:

1. Select an ML model (LR, SVM, NB, KNN)
2. Enter an SMS message
3. Watch the 5-layer analysis pipeline:
   - **Layer 1**: Sender metadata risk assessment
   - **Layer 2**: URL scanning via VirusTotal API
   - **Layer 3**: Feature extraction & BFV encryption (Client)
   - **Layer 4**: Blind homomorphic classification (Server)
   - **Layer 5**: Decryption & result display (Client)

### Server Dashboard (Monitoring Panel)

In a separate terminal:

```bash
source venv/bin/activate
streamlit run server_dashboard.py --server.port 8502
```

This shows a real-time server monitoring panel with:
- Live CPU/RAM usage during homomorphic computation
- Incoming ciphertext visualization (hex blocks)
- Zero-knowledge proof demonstration

### Batch Encrypted Testing

```bash
source venv/bin/activate
cd backend
python3 generate_cm.py
```

This runs all 5,572 messages through the full encrypt → evaluate → decrypt pipeline for all 4 models and generates confusion matrices and performance metrics.

### Performance Benchmark

```bash
./build/bin/Benchmark
```

Measures average homomorphic multiplication time and remaining noise budget for `N = {4096, 8192, 16384}`.

### Plaintext Training & Baseline Results

Before running encrypted inference, train and evaluate the ML models on plaintext data to establish unencrypted baseline results:

#### Step 1: Build the Consonant Bigram Dataset

```bash
source venv/bin/activate
cd plaintext_training
python3 build_consonant_bigram_dataset.py
```

This script:
- Loads the SMS Spam Collection dataset (`spam.csv`, from Kaggle)
- Extracts **consonant bigrams** (441 features) from each message
- Normalizes labels to `ham` / `spam`
- Outputs `dataset_consonant_bigrams.txt` (binary feature matrix + labels)

**Input Required:** Place `spam.csv` (SMS Spam Collection) in the `plaintext_training/` directory before running this script.

#### Step 2: Train Models & Generate Baseline Results

```bash
python3 main.py
```

This script trains all 4 ML models (Logistic Regression, SVM, Naive Bayes, KNN) on plaintext features and:
- Applies SMOTE for class imbalance handling
- Computes accuracy, precision, recall, F1-score
- Generates **confusion matrices** and performance plots
- Saves results to `results/` subdirectory

**Output Files (in `plaintext_training/results/`):**
- `model_summary.txt` — Overall accuracy and metrics for all 4 models
- `model_metrics.csv` — Per-model performance breakdown
- `confusion_matrix_*.png` — Heatmap plots for each classifier

#### Step 3: Compare with Encrypted Results

After running encrypted batch testing:

```bash
cd backend
python3 generate_cm.py
```

Compare the baseline plaintext results (`Sifresiz_Sonuclar/`) with encrypted results (`Sifreli_Sonuclar/`):
- **Zero Accuracy Loss**: Encrypted classification produces identical results to plaintext
- **Identical Confusion Matrices**: All 5,572 messages classified the same way (encrypted vs. plaintext)

This validates that the BFV parameter selection (N=8192, 20-bit plaintext modulus) has sufficient noise budget for the computation pipeline.

---

## ⚙️ How It Works (Step by Step)

### 1. Feature Extraction (Client-Side)

SMS text → lowercased → extract **consonant bigrams** (pairs of consecutive consonant letters).

- Consonant alphabet: `{b, c, d, f, g, h, j, k, l, m, n, p, q, r, s, t, v, w, x, y, z}` (21 letters)
- Total bigrams: 21 × 21 = **441 features**
- Feature vector: binary (0/1) indicating presence of each bigram

### 2. Encryption (Client-Side)

```
feature_vector → BatchEncoder.encode() → Plaintext → Encryptor.encrypt() → Ciphertext
```

The 441-dimensional binary vector is SIMD-encoded into a single BFV ciphertext occupying all 8192 slots (remaining slots padded with zeros).

### 3. Homomorphic Evaluation (Server-Side)

```
Step 1: c_result = c_sms ⊗ c_weights          (SIMD element-wise multiply)
Step 2: c_result = Relinearize(c_result)        (reduce ciphertext size)
Step 3: c_result = secSum(c_result, d=512)      (9 rotate-add iterations)
Step 4: c_result = c_result + bias_plaintext    (add bias to slot[0])
```

### 4. Decryption & Decision (Client-Side)

```
c_result → Decryptor.decrypt() → BatchEncoder.decode() → result_vector
score = result_vector[0]
decision = (score > 0) ? SPAM : HAM
```

---

## 🔑 Model Files

Each model is stored as a JSON file with quantized integer weights (scaled by 1000×):

```json
{
    "model_name": "Logistic Regression",
    "scale_factor": 1000,
    "weights": [132, 2689, -1878, ...],   // 441 integer weights
    "bias": -146                            // integer bias
}
```

Available models in `models/`:

| File | Model | Features |
|---|---|---|
| `logistic_regression_bfv_params.json` | Logistic Regression | 441 |
| `svm_linear_bfv_params.json` | SVM | 441 |
| `naive_bayes_bernoulli_bfv_params.json` | Naive Bayes | 441 |
| `knn_k=5_bfv_params.json` | KNN | 441 |

---

## 🛡️ Security & Privacy Guarantees

| Property | Status |
|---|---|
| **Query privacy** (SMS hidden from server) | ✅ Guaranteed by BFV exact integer encryption |
| **Model privacy** (weights hidden from client) | ✅ Client only receives the final encrypted scalar score |
| **Result privacy** (classification hidden from server) | ✅ Server evaluates blindly; only client can decrypt |
| **Quantum resistance** | ✅ Based on RLWE (Ring Learning With Errors) |
| **Non-interactive** | ✅ Single round of communication |
| **No accuracy loss** | ✅ Verified: encrypted = plaintext results |

---

## 📚 References

### Academic Reference

This project implements the privacy-preserving classification framework described in:

> **Kjamilji, A., & Güney, O. B.** (2023). *Novel Secure Linear Algebra Operations and Private Machine Learning Classifications.* Journal of King Saud University – Computer and Information Sciences, 35(9), 101718.
> DOI: [10.1016/j.jksuci.2023.101718](https://doi.org/10.1016/j.jksuci.2023.101718)

### Microsoft SEAL

> Microsoft SEAL (release 4.1). Microsoft Research, Redmond, WA.
> [https://github.com/Microsoft/SEAL](https://github.com/Microsoft/SEAL)

### Dataset

> **Almeida, T. A., Gómez Hidalgo, J. M., & Yamakami, A.** (2011). *Contributions to the Study of SMS Spam Filtering: New Collection and Results.* ACM DocEng.
> [SMS Spam Collection v.1](http://www.dt.fee.unicamp.br/~tiago/smsspamcollection/)

---

## 🧰 Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| HE Library | Microsoft SEAL 4.1.2 | BFV encryption, SIMD batching, homomorphic evaluation |
| Backend | C++17 | Cryptographic operations (Client & Server binaries) |
| Frontend | Streamlit 1.54 | Interactive web UI for client & server dashboards |
| ML Metrics | Scikit-learn 1.8 | Accuracy, Precision, Recall, F1, Confusion Matrix |
| Visualization | Matplotlib + Seaborn | Charts, heatmaps, performance plots |
| Data Processing | Pandas + NumPy | Dataset I/O, preprocessing, aggregation |
| Threat Intel | VirusTotal API v3 | URL reputation scanning (supplementary layer) |
| JSON Parsing | nlohmann/json | Model weight deserialization in C++ |
| Build System | CMake 4.2 | Cross-platform compilation |

---

## 👥 Project Team

| Role | Name | Student ID |
|---|---|---|
| 👨‍💻 Developer | **Tugay Yalçın** | 030721025 |
| 👨‍💻 Developer | **Berkay Kantaş** | 030721019 |
| 👨‍💻 Developer | **Serhat Vahapoğlu** | 030721028 |
| 👨‍💻 Developer | **Muhammet Emin Aslantepe** | 030721034 |

**Project Advisor:** Asst. Prof. **Artrim Kjamilji**

---

## 📄 License

This project builds upon [Microsoft SEAL](https://github.com/Microsoft/SEAL), which is released under the [MIT License](LICENSE).

The application code (`app.py`, `server_dashboard.py`, `backend/*.cpp`, `backend/*.py`, `models/*.json`) is also provided under the MIT License.

---

<div align="center">

**Built with 🔐 Microsoft SEAL | 🐍 Python | ⚙️ C++17**

*Privacy-Preserving Machine Learning — Because your data deserves to stay private, even during analysis.*

</div>
