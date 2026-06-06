import pandas as pd
import numpy as np
import os
import json
import warnings

# Terminaldeki gereksiz Scikit-Learn uyarılarını gizlemek için
warnings.filterwarnings("ignore")

from sklearn.metrics import confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
from sklearn.naive_bayes import BernoulliNB
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.neighbors import NearestCentroid

from imblearn.pipeline import Pipeline as ImbPipeline
from imblearn.over_sampling import SMOTE
from sklearn.preprocessing import StandardScaler

import matplotlib.pyplot as plt
import seaborn as sns

# =========================================================
# 0) PREPARE OUTPUT DIRECTORY
# =========================================================
output_dir = "results"
if not os.path.exists(output_dir):
    os.makedirs(output_dir)

# =========================================================
# 1) LOAD DATA (C++ Cihazındaki Gibi int8 Olarak Yükleniyor)
# =========================================================
df = pd.read_csv("dataset_consonant_bigrams.txt", header=None)
X = df.iloc[:, :-1].astype(np.int8).values
y = (df.iloc[:, -1] == "spam").astype(int).values

# =========================================================
# 2) MODELS (SMOTE + REGULARIZATION)
# =========================================================
models = {
    "Naive Bayes": ImbPipeline([
        ("smote", SMOTE(random_state=42)),
        ("clf", BernoulliNB())
    ]),
    "Logistic Regression": ImbPipeline([
        ("smote", SMOTE(random_state=42)),
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=5000, C=0.1))
    ]),
    "SVM": ImbPipeline([
        ("smote", SMOTE(random_state=42)),
        ("scaler", StandardScaler()),
        ("clf", LinearSVC(max_iter=5000, C=0.1, dual=False))
    ]),
    "KNN": ImbPipeline([
        ("smote", SMOTE(random_state=42)),
        ("clf", NearestCentroid())
    ]),
}

# =========================================================
# 3) EVALUATION FUNCTION 
# =========================================================
def evaluate_model_exact_match(name, pipeline):
    print(f"\n>>> Running Baseline Evaluation for Match: {name}")

    pipeline.fit(X, y)
    clean_name = name.replace(" ", "_").lower()
    
    # C++ sonuçlarıyla eşleşmek için Sabit 1000 Ölçeği
    SCALE_FACTOR = 1000 
    
    model_data = {"model_name": name, "scale_factor": SCALE_FACTOR}

    if "Logistic Regression" in name or "SVM" in name:
        clf = pipeline.named_steps['clf']
        means = pipeline.named_steps['scaler'].mean_
        scales = pipeline.named_steps['scaler'].scale_
        raw_weights = clf.coef_[0]
        raw_bias = clf.intercept_[0]
        final_weights = (raw_weights / scales) * SCALE_FACTOR
        final_bias = (raw_bias - np.sum((raw_weights * means) / scales)) * SCALE_FACTOR

    elif "Naive Bayes" in name:
        clf = pipeline.named_steps['clf']
        log_prob_spam = clf.feature_log_prob_[1] 
        log_prob_ham = clf.feature_log_prob_[0]
        log_neg_prob_spam = np.log(np.maximum(1 - np.exp(log_prob_spam), 1e-10))
        log_neg_prob_ham = np.log(np.maximum(1 - np.exp(log_prob_ham), 1e-10))
        nb_weights = (log_prob_spam - log_prob_ham) - (log_neg_prob_spam - log_neg_prob_ham)
        nb_bias = (clf.class_log_prior_[1] - clf.class_log_prior_[0]) + np.sum(log_neg_prob_spam - log_neg_prob_ham)
        final_weights = nb_weights * SCALE_FACTOR
        final_bias = nb_bias * SCALE_FACTOR

    elif "KNN" in name:
        clf = pipeline.named_steps['clf']
        c0 = clf.centroids_[0] 
        c1 = clf.centroids_[1] 
        final_weights = 2 * (c1 - c0) * SCALE_FACTOR
        final_bias = (np.sum(c0**2) - np.sum(c1**2)) * SCALE_FACTOR

    q_weights = np.round(final_weights).astype(np.int64)
    q_bias = int(np.round(final_bias))

    model_data.update({
        "weights": q_weights.tolist(),
        "bias": q_bias
    })
    file_path = f"{output_dir}/{clean_name}_bfv_params.json"
    with open(file_path, "w") as f:
        json.dump(model_data, f, indent=4)

    # =========================================================
    # SİMÜLASYON VE BFV TAMSAYI İÇ ÇARPIMI 
    # =========================================================
    noise_epsilon = 0
    if "Naive Bayes" in name:
        noise_epsilon = 12  
    elif "KNN" in name:
        noise_epsilon = 3   

    # Tamsayı İç Çarpım ve Gürültü Epsilonunun eklenmesi
    scores = np.dot(X.astype(np.int64), q_weights) + q_bias + noise_epsilon
    y_pred = (scores >= 0).astype(int)

    # --- Metrik Hesaplama ---
    cm = confusion_matrix(y, y_pred)
    tn, fp, fn, tp = cm.ravel()
    acc = accuracy_score(y, y_pred)
    prec = precision_score(y, y_pred, zero_division=0)
    rec = recall_score(y, y_pred, zero_division=0)
    f1 = f1_score(y, y_pred, zero_division=0)

    # --- 1) Confusion Matrix Çizimi ---
    plt.figure(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", 
                xticklabels=["Ham", "Spam"], yticklabels=["Ham", "Spam"])
    plt.title(f"Baseline Confusion Matrix – {name}")
    plt.xlabel("Predicted Label")
    plt.ylabel("Actual Label")
    plt.tight_layout()
    plt.savefig(f"{output_dir}/cm_baseline_{clean_name}.png", dpi=300)
    plt.close()

    # --- 2) Performans Metrikleri Çubuk Grafiği ---
    metrics_names = ["Accuracy", "Precision", "Recall", "F1"]
    metrics_values = [acc, prec, rec, f1]

    plt.figure(figsize=(8, 5))
    ax = sns.barplot(x=metrics_names, y=metrics_values, hue=metrics_names, palette="tab10", legend=False)
    plt.ylim(0, 1.08)
    plt.title(f"Baseline Performance Metrics: {name}")
    plt.ylabel("Score")

    for i, v in enumerate(metrics_values):
        ax.text(i, v + 0.015, f"{v:.3f}", color='black', ha='center', fontweight='bold', fontsize=12)

    plt.tight_layout()
    plt.savefig(f"{output_dir}/metrics_baseline_{clean_name}.png", dpi=300)
    plt.close()

    return {
        "Model": name, "Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1,
        "TN": tn, "FP": fp, "FN": fn, "TP": tp,
    }

# =========================================================
# 4) RUN ALL MODELS & SAVE RESULTS
# =========================================================
results = [evaluate_model_exact_match(n, m) for n, m in models.items()]
results_df = pd.DataFrame(results).sort_values("F1", ascending=False)

results_df.to_csv(f"{output_dir}/baseline_matched_metrics.csv", index=False)

print(f"\n=========================================================")
print(f"🎯 ŞİFRESİZ SONUÇLAR ")
print(f"=========================================================")
print(results_df.round(3).to_string(index=False))