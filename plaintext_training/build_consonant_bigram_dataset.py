import pandas as pd
import re
from itertools import product

# =========================================================
# 1) LOAD & CLEAN DATA (KAGGLE spam.csv)
# =========================================================

df = pd.read_csv("spam.csv", encoding="latin-1")

# Sadece gerekli kolonlar
df = df[["v1", "v2"]]
df.columns = ["label", "text"]
print("Before cleaning:")

print(df["label"].value_counts())


# Null SMS varsa (çok nadir) temizle
df = df.dropna(subset=["text"])

# Label normalize (küçük harf garanti)
df["label"] = df["label"].str.lower()

print("After cleaning:")
print(df["label"].value_counts())

# =========================================================
# 2) DEFINE CONSONANTS & BIGRAMS
# =========================================================

consonants = list("bcdfghjklmnpqrstvwxyz")

bigrams = ["".join(bg) for bg in product(consonants, consonants)]
bigram_index = {bg: i for i, bg in enumerate(bigrams)}

# =========================================================
# 3) FEATURE EXTRACTION
# =========================================================

def extract_consonant_bigrams(text):
    text = text.lower()
    text = re.sub(r"[^a-z]", "", text)

    vector = [0] * len(bigrams)

    for i in range(len(text) - 1):
        c1, c2 = text[i], text[i + 1]
        if c1 in consonants and c2 in consonants:
            vector[bigram_index[c1 + c2]] = 1

    return vector

# =========================================================
# 4) BUILD FINAL DATASET
# =========================================================

rows = []

for _, row in df.iterrows():
    features = extract_consonant_bigrams(row["text"])
    features.append(row["label"])
    rows.append(features)

# =========================================================
# 5) SAVE AS TXT
# =========================================================

pd.DataFrame(rows).to_csv(
    "dataset_consonant_bigrams.txt",
    index=False,
    header=False
)

print("dataset_consonant_bigrams.txt başarıyla oluşturuldu (CLEAN).")
