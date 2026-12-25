from pathlib import Path
import json
import os
import sys
import joblib
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from feature_extraction import extract_features, explain_indicators, normalize_url, FEATURE_NAMES
from threat_intel import virustotal_lookup

MODEL_PATH = ROOT / "model" / "url_model.joblib"
METRICS_PATH = ROOT / "model" / "metrics.json"

st.set_page_config(page_title="URL Threat Intelligence Scanner", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp {background: #0b1220; color: #e5edf8;}
[data-testid="stMetric"] {background: #131f33; padding: 16px; border-radius: 12px; border: 1px solid #263750;}
.block-container {padding-top: 2rem; max-width: 1250px;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ AI URL Threat Intelligence Scanner")
st.caption("Machine-learning URL classification · Explainable indicators · Optional threat-intelligence lookup")
st.warning("Educational security tool. A prediction is not a guarantee. Do not open suspicious URLs. This app analyzes URL text and does not visit the submitted website.")

if "history" not in st.session_state:
    st.session_state.history = []

if not MODEL_PATH.exists():
    st.error("Trained model not found. Follow the README to add a labelled dataset and run the training command.")
    st.stop()

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

model = load_model()
metrics = json.loads(METRICS_PATH.read_text()) if METRICS_PATH.exists() else None

with st.sidebar:
    st.header("Scanner settings")
    use_vt = st.checkbox("Enable VirusTotal lookup", value=False)
    st.caption("Optional. When enabled, the URL is sent to VirusTotal to retrieve an existing report. This does not submit a new scan.")
    vt_key = st.text_input("VirusTotal API key", type="password", value=os.getenv("VIRUSTOTAL_API_KEY", ""))
    st.divider()
    st.subheader("Model information")
    st.write("Classes:", ", ".join(str(c) for c in model.classes_))
    if metrics:
        st.metric("Held-out test accuracy", f"{metrics['accuracy'] * 100:.1f}%")
        st.caption(f"Test samples: {metrics['test_rows']}")

st.subheader("Scan a URL")
with st.form("scan_form"):
    raw_url = st.text_input("Website URL", placeholder="https://example.com")
    submitted = st.form_submit_button("Analyze URL", type="primary", use_container_width=True)

if submitted:
    try:
        url = normalize_url(raw_url)
        features = extract_features(url)
        prediction = str(model.predict([features])[0])
        probabilities = model.predict_proba([features])[0]
        scores = {str(label): float(score) for label, score in zip(model.classes_, probabilities)}
        confidence = max(scores.values())
        record = {"url": url, "prediction": prediction, "confidence": confidence, "scores": scores}
        st.session_state.history.insert(0, record)
        st.session_state.history = st.session_state.history[:30]

        st.subheader("Machine-learning result")
        if prediction == "benign":
            st.success(f"Predicted class: {prediction.upper()}")
        else:
            st.error(f"Predicted class: {prediction.upper()}")
        c1, c2 = st.columns(2)
        c1.metric("Model confidence", f"{confidence * 100:.1f}%")
        c2.metric("Predicted category", prediction.title())
        st.caption("Confidence is the model's estimated class probability, not a verified probability that the URL is safe or harmful.")
        st.write("Class scores")
        st.bar_chart(pd.DataFrame({"Class score": scores}).sort_values("Class score", ascending=False))

        st.subheader("Why might it be suspicious?")
        for item in explain_indicators(url):
            st.write("•", item)
        st.caption("These are interpretable URL heuristics, not proof. The model also uses learned patterns from its training data.")

        if use_vt:
            st.subheader("VirusTotal existing report")
            if not vt_key:
                st.info("Enter an API key in the sidebar to use VirusTotal.")
            else:
                vt = virustotal_lookup(url, vt_key)
                st.write(vt["message"])
                if vt["status"] == "found":
                    a, b, c, d = st.columns(4)
                    a.metric("Malicious", vt["malicious"])
                    b.metric("Suspicious", vt["suspicious"])
                    c.metric("Harmless", vt["harmless"])
                    d.metric("Undetected", vt["undetected"])
                elif vt["status"] == "not_found":
                    st.info("No existing report. No scan was submitted.")
                elif vt["status"] == "error":
                    st.warning(vt["message"])
    except Exception as exc:
        st.error(f"Could not analyze this input: {exc}")

st.divider()
st.subheader("Recent scans (this browser session only)")
if st.session_state.history:
    history_df = pd.DataFrame([
        {"URL": x["url"], "Prediction": x["prediction"], "Confidence": f"{x['confidence']*100:.1f}%"}
        for x in st.session_state.history
    ])
    st.dataframe(history_df, use_container_width=True, hide_index=True)
    st.download_button("Download scan history CSV", history_df.to_csv(index=False), "url_scan_history.csv", "text/csv")
else:
    st.info("No URLs scanned in this session yet.")

if metrics:
    st.divider()
    st.subheader("Model evaluation")
    report = metrics.get("report", {})
    rows = []
    for label in metrics.get("classes", []):
        r = report.get(label, {})
        rows.append({"Class": label, "Precision": r.get("precision", 0), "Recall": r.get("recall", 0), "F1-score": r.get("f1-score", 0), "Support": r.get("support", 0)})
    if rows:
        st.dataframe(pd.DataFrame(rows).set_index("Class").style.format({"Precision":"{:.2f}","Recall":"{:.2f}","F1-score":"{:.2f}"}), use_container_width=True)
    st.caption("Metrics are based on the held-out test split. Dataset quality, duplicate URLs, class imbalance and data leakage can strongly affect results.")

st.caption("Privacy: scan history is kept in Streamlit session memory. VirusTotal lookups are optional and disclose the submitted URL to VirusTotal.")
