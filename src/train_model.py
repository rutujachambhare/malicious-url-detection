from pathlib import Path
import json
import sys
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from feature_extraction import extract_features, FEATURE_NAMES

DATA = ROOT / "dataset" / "urls.csv"
MODEL_DIR = ROOT / "model"
MODEL_DIR.mkdir(exist_ok=True)


def main():
    if not DATA.exists():
        raise SystemExit("Dataset missing. Add dataset/urls.csv with columns: url,label")
    df = pd.read_csv(DATA).dropna(subset=["url", "label"]).copy()
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    df = df[df["label"].isin(["benign", "phishing", "malware", "defacement"])]
    if df.empty or df["label"].nunique() < 2:
        raise SystemExit("Need at least two supported classes: benign, phishing, malware, defacement.")
    counts = df["label"].value_counts()
    if counts.min() < 2:
        raise SystemExit("Each class needs at least two rows for a stratified train/test split.")

    valid_rows = []
    for url, label in zip(df["url"], df["label"]):
        try:
            valid_rows.append((extract_features(url), label))
        except ValueError:
            continue
    if len(valid_rows) < 10:
        raise SystemExit("Not enough valid URL rows. Check your dataset.")
    X = [r[0] for r in valid_rows]
    y = [r[1] for r in valid_rows]
    if len(set(y)) < 2:
        raise SystemExit("At least two classes must remain after URL validation.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=300, min_samples_leaf=2, class_weight="balanced",
        random_state=42, n_jobs=-1
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "report": classification_report(y_test, predictions, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=model.classes_).tolist(),
        "classes": model.classes_.tolist(),
        "test_rows": len(y_test),
        "feature_names": FEATURE_NAMES
    }
    joblib.dump(model, MODEL_DIR / "url_model.joblib")
    (MODEL_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"Model saved. Test accuracy: {metrics['accuracy']:.3f}")
    print(classification_report(y_test, predictions, zero_division=0))
    print("Classes:", ", ".join(model.classes_))

if __name__ == "__main__":
    main()
