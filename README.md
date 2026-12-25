# AI-Based Malicious URL Detection — Version 2

A student cybersecurity project that classifies URL strings using a Random Forest model, displays interpretable URL indicators, reports held-out evaluation metrics, keeps session-only scan history, and optionally looks up an existing VirusTotal report.

## Important limitations and safe use

- The app analyzes URL text only. It does not visit, crawl, resolve, or execute the submitted URL.
- A model prediction is not proof that a URL is safe or malicious. Never use this project as the sole security control.
- Multi-class predictions require a dataset with reliable labels for `benign`, `phishing`, `malware`, and/or `defacement`. If you only have binary labels, train a binary model and change the UI claims accordingly; do not invent class labels.
- The starter code's URL features are intentionally simple. Attackers can evade them, and benign URLs can contain the same patterns.
- VirusTotal integration is optional. It retrieves an existing report only; it does not submit a new scan. Enabling it sends the URL to VirusTotal. Obtain user consent and review VirusTotal's terms and privacy policy before use.
- Scan history exists only in the current Streamlit session. It is not a permanent database.

## 1. Requirements

- Python 3.10 or newer
- VS Code (recommended)
- Internet only for installing packages and optional VirusTotal lookups

## 2. Setup on Windows 11

Open this folder in VS Code. In the terminal, run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, use Command Prompt terminal and run:

```cmd
.venv\Scripts\activate.bat
```

## 3. Prepare your dataset

Create `dataset/urls.csv` with columns `url,label`. See `dataset/README.md` for supported labels and dataset guidance. Keep a record of each source and its label meaning. Deduplicate before splitting; ideally split by domain or time to reduce leakage.

## 4. Train the model

From the project root:

```powershell
python src/train_model.py
```

The model and evaluation report are saved under `model/`. The script uses a stratified 80/20 split and reports per-class precision, recall and F1-score. For a research-quality evaluation, use domain/time-based holdout and an independent test set.

## 5. Run the app

```powershell
streamlit run app.py
```

Streamlit will show a local address in the terminal, usually `http://localhost:8501`.

## 6. Optional VirusTotal integration

Create an API key in your VirusTotal account. The app sidebar accepts the key, or set an environment variable before running Streamlit:

```powershell
$env:VIRUSTOTAL_API_KEY="YOUR_API_KEY"
streamlit run app.py
```

Only enable the lookup when you are comfortable sending the URL to VirusTotal. The integration requests an existing URL report and does not upload a new scan. API access and quotas depend on your VirusTotal plan.

## 7. GitHub deployment

1. Create a GitHub repository and upload the source files.
2. Do not upload API keys, `.env` files, private datasets, or raw threat feeds.
3. For Streamlit Community Cloud, connect the repository, select `app.py` as the entry point, and configure `VIRUSTOTAL_API_KEY` under app secrets if you want the optional lookup.
4. The trained model file must be available to the deployed app. Check dataset redistribution rights before committing a model trained on third-party data.
5. Re-train and evaluate whenever the dataset changes.

## Project structure

```text
malicious-url-detection-v2/
├── app.py
├── requirements.txt
├── README.md
├── dataset/
│   └── README.md
├── model/                 # generated after training
└── src/
    ├── feature_extraction.py
    ├── threat_intel.py
    └── train_model.py
```

## Suggested next improvements

- Add domain-aware and time-aware evaluation.
- Add calibrated probabilities and drift monitoring.
- Add a larger, balanced, carefully labelled dataset.
- Add SHAP explanations after validating compatibility and performance.
- Add authenticated users and a database only if persistent scan history is needed.
