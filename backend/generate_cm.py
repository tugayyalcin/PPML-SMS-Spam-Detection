import subprocess
import pandas as pd
import numpy as np
import os
import sys
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
from tqdm import tqdm

print("🔒 SEAL BFV Encrypted Model Testing Started...")

# =========================================================
# 0) PREPARE OUTPUT DIRECTORY
# =========================================================
output_dir = "results_encrypted"
if not os.path.exists(output_dir):
    os.makedirs(output_dir)

csv_dosyasi = "full_data.csv"
cpp_build_yolu = "/Users/tugay/Desktop/SEAL_Gelistirme/SEAL/build"

try:
    df = pd.read_csv(csv_dosyasi, encoding="latin-1", sep="|", engine="python", on_bad_lines="skip")
    df = df.iloc[:, [0, 1]]
    df.columns = ['label', 'message']
    df = df.dropna()
    print(f"📊 Dataset loaded successfully. Total {len(df)} messages will be tested encrypted.\n")
except Exception as e:
    print(f"❌ Error reading dataset: {e}")
    sys.exit()

# Updated to match the exactly generated JSON filenames from the plaintext script
models = {
    "Logistic Regression": "logistic_regression_bfv_params.json",
    "SVM": "svm_linear_bfv_params.json",
    "Naive Bayes": "naive_bayes_bernoulli_bfv_params.json",
    "KNN": "knn_k=5_bfv_params.json"
}

results = []

for model_name, json_file in models.items():
    print(f"\n⚙️ Testing: {model_name}")
    y_true = []
    y_pred = []

    for index, row in tqdm(df.iterrows(), total=len(df), desc=model_name, unit="msg"):
        true_label = 1 if str(row['label']).lower() == 'spam' else 0
        msg = str(row['message'])
        y_true.append(true_label)

        try:
            # 1. Encrypt (Client)
            subprocess.run(["./bin/Client"], input=f"1\n{msg}\n", text=True, cwd=cpp_build_yolu, capture_output=True)

            # 2. Encrypted Prediction (Server)
            subprocess.run(["./bin/Server", json_file], text=True, cwd=cpp_build_yolu, capture_output=True)

            # 3. Decrypt (Client)
            res = subprocess.run(["./bin/Client"], input="2\n", text=True, cwd=cpp_build_yolu, capture_output=True)

            # Read Result
            predicted_label = 1 if ">>> SPAM <<<" in res.stdout else 0
            y_pred.append(predicted_label)

        except Exception as e:
            print(f"\n❌ SYSTEM ERROR: {e}")
            y_pred.append(0)

    # Calculate Metrics
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()

    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    f1 = f1_score(y_true, y_pred)

    clean_name = model_name.replace(" ", "_").lower()

    # --- 1) Confusion Matrix Plot (Using Greens for Encrypted distinction) ---
    plt.figure(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Greens",
                xticklabels=["Ham", "Spam"], yticklabels=["Ham", "Spam"])
    plt.title(f"Encrypted Confusion Matrix – {model_name}")
    plt.xlabel("Predicted Label")
    plt.ylabel("Actual Label")
    plt.tight_layout()
    plt.savefig(f"{output_dir}/cm_encrypted_{clean_name}.png", dpi=300)
    plt.close()

    # --- 2) Performance Metrics Bar Plot ---
    metrics_names = ["Accuracy", "Precision", "Recall", "F1"]
    metrics_values = [acc, prec, rec, f1]

    plt.figure(figsize=(8, 5))
    ax = sns.barplot(x=metrics_names, y=metrics_values, hue=metrics_names, palette="tab10", legend=False)
    plt.ylim(0, 1.08)
    plt.title(f"Performance Metrics: Encrypted {model_name}")
    plt.ylabel("Score")

    for i, v in enumerate(metrics_values):
        ax.text(i, v + 0.015, f"{v:.3f}", color='black', ha='center', fontweight='bold', fontsize=12)

    plt.tight_layout()
    plt.savefig(f"{output_dir}/metrics_encrypted_{clean_name}.png", dpi=300)
    plt.close()

    results.append({
        "Model": f"Encrypted {model_name}",
        "Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1,
        "TN": tn, "FP": fp, "FN": fn, "TP": tp,
    })

    print(f"✅ {model_name} completed.")

# =========================================================
# SAVE SUMMARY AND FINAL COMPARISON
# =========================================================
results_df = pd.DataFrame(results).sort_values("F1", ascending=False)

# Save CSV and TXT
results_df.to_csv(f"{output_dir}/encrypted_model_metrics.csv", index=False)
with open(f"{output_dir}/encrypted_model_summary.txt", "w") as f:
    f.write(results_df.to_string(index=False))

# Final F1 Score Comparison Plot
plt.figure(figsize=(8, 5))
sns.barplot(data=results_df, x="Model", y="F1", hue="Model", palette="Greens_r", legend=False)
plt.ylim(0, 1)
plt.title("Encrypted Model Comparison (F1-score)")
plt.ylabel("F1 Score")
plt.xticks(rotation=15)
plt.tight_layout()
plt.savefig(f"{output_dir}/f1_score_comparison_encrypted.png", dpi=300)
plt.close()

print(f"\n🎉 All tests finished! Results, plots, and CSV saved to the '{output_dir}' directory.")
print(results_df.round(3).to_string(index=False))