# Dataset instructions

Create `urls.csv` in this folder with exactly these columns:

```csv
url,label
https://www.example.org,benign
http://sample-phishing-test.invalid/login,phishing
```

Supported labels (lowercase): `benign`, `phishing`, `malware`, `defacement`.

Use reputable, appropriately licensed datasets. Keep source, collection date, label definitions and deduplication notes. Do not use the illustrative `.invalid` example as real training data. For a meaningful multiclass model, collect many correctly labelled examples per class; the training script requires at least two rows per class and two classes overall, but that minimum is only for running the code, not for model quality.

Recommended sources to investigate:
- PhishTank: https://phishtank.org/ (phishing reports; review access and terms)
- URLhaus: https://urlhaus.abuse.ch/ (malware URL intelligence; review usage terms)
- Tranco: https://tranco-list.eu/ (popular-domain list that may help build a benign set; verify labels and sampling)

A popular-domain list is not a guaranteed benign list. Validate labels, remove duplicates, avoid train/test overlap and document dataset limitations. Do not download or visit live malicious URLs on your everyday machine.
