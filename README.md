# 🛡️ AI Phishing Email Detector Pro

![Python](https://img.shields.io/badge/Python-3.12+-blue?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.38+-FF4B4B?logo=streamlit&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4+-F7931E?logo=scikitlearn&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-4ADE80)
![Status](https://img.shields.io/badge/Status-Production--Ready-00E5FF)

An explainable, ML-powered cybersecurity web application for detecting phishing
emails — combining a TF-IDF + Logistic Regression classifier with rule-based
security heuristics (URL analysis, header/spoofing detection, attachment
inspection, and keyword scoring), wrapped in a premium dark glassmorphism
dashboard.

---

## ✨ Features

- **Dual input modes** — paste raw email text or upload a `.eml` / `.txt` file
- **ML phishing classification** with probability & confidence scores
- **Weighted 0–100 risk score** (Low / Medium / High / Critical) with a live gauge
- **Explainable AI** — top model-weighted indicator words + human-readable reasons
- **Suspicious keyword highlighting** directly in the email body
- **Sender & header analysis** — From / Reply-To / Return-Path mismatch, SPF, DKIM,
  and brand-impersonation (look-alike domain) detection
- **URL analyzer** — flags raw IP links, shortened URLs, suspicious TLDs, non-HTTPS links
- **Attachment analyzer** — flags dangerous extensions (`.exe`, `.scr`, `.js`, `.docm`, ...)
- **Downloadable PDF threat report** with full breakdown and recommendations
- **Interactive dashboard** — model performance (accuracy/precision/recall/F1/ROC/
  confusion matrix) and aggregate threat charts from scan history
- **Scan history** with search, CSV/JSON export
- **Custom dark cybersecurity UI** — glassmorphism cards, gradient buttons, animated
  hover states, no default Streamlit look

---

## 🏗️ Architecture

```
User Input (paste / upload)
        │
        ▼
  utils.parse_email_*  ──────►  ParsedEmail (subject, sender, headers, body, urls, attachments)
        │
        ├──► predict.PhishingDetector   → TF-IDF vectorize → Logistic Regression → probability
        ├──► utils.analyze_headers      → spoofing / SPF / DKIM / brand-impersonation signals
        ├──► utils.analyze_urls         → per-URL risk classification
        ├──► utils.analyze_attachments  → dangerous extension detection
        │
        ▼
  utils.compute_risk_score  →  weighted 0–100 score + explainable reasons
        │
        ▼
  components/analyzer.py  →  Streamlit UI (charts, badges, highlighted body)
        │
        ▼
  components/pdf_generator.py  →  downloadable PDF report
```

**Design principle:** `utils.py` and `predict.py` contain all business logic and
are UI-framework agnostic (pure functions / dataclasses), while `components/*.py`
and `app.py` are purely responsible for rendering. This keeps the detection logic
testable and reusable outside Streamlit if needed.

---

## 📂 Project Structure

```
AI-Phishing-Detector/
├── app.py                   # Streamlit entrypoint
├── train.py                 # Model training & evaluation
├── predict.py                # Inference pipeline (ML + rules + explainability)
├── utils.py                  # Parsing, analyzers, risk scoring
├── config.py                  # Theme, paths, weights, keyword lexicons
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── dataset/
│   ├── generate_dataset.py    # Synthetic dataset generator
│   └── phishing.csv           # Labeled training data (text, label)
├── models/
│   ├── model.pkl               # Trained Logistic Regression model
│   ├── vectorizer.pkl           # Fitted TF-IDF vectorizer
│   └── metrics.json              # Saved evaluation metrics
├── reports/                       # Generated PDF reports & scan history (gitignored)
├── assets/
│   ├── logo.png / logo.svg          # App logo
│   ├── background.jpg                # Cybersecurity-themed background asset
│   └── icons/
├── components/
│   ├── sidebar.py                     # Navigation, branding, live model status
│   ├── dashboard.py                    # Model performance + threat overview
│   ├── analyzer.py                      # Main scan UI & results
│   ├── charts.py                         # All Plotly chart builders
│   └── pdf_generator.py                   # ReportLab PDF report builder
├── css/
│   └── styles.css                          # Custom dark glassmorphism theme
└── screenshots/
```

---

## 🚀 Installation

```bash
git clone <your-repo-url>
cd AI-Phishing-Detector

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

## 🧠 Train the Model

The repo ships with a pre-trained model, but if `models/model.pkl` is missing
(or you want to retrain on your own data):

```bash
# Optional: regenerate the bundled synthetic dataset
python dataset/generate_dataset.py

# Train + evaluate + save model.pkl, vectorizer.pkl, metrics.json
python train.py
```

> ⚠️ **Important:** the bundled `dataset/phishing.csv` is a small **synthetic**
> dataset generated for demonstration, and the model will show near-perfect
> metrics on it because the synthetic phishing/legitimate templates are highly
> separable. For real-world, production-grade accuracy, replace it with a
> large labeled corpus of real emails (e.g. a merged Enron + public phishing
> corpus) before deploying this for anything beyond a demo or research
> baseline.

## ▶️ Usage

```bash
streamlit run app.py
```

Then open the local URL Streamlit prints (typically `http://localhost:8501`).

1. Go to **🔍 Analyzer**
2. Paste an email (headers included, for best spoofing/URL detection) or upload a `.eml` / `.txt` file
3. Click **Analyze**
4. Review the verdict, risk meter, explainability, and per-signal breakdown
5. Download the PDF report if needed
6. Check **📊 Dashboard** for model metrics and aggregate threat trends
7. Check **🕓 Scan History** to search, review, or export past scans

---

## 📊 Risk Scoring

A transparent, weighted rule engine (fully defined in `config.RISK_WEIGHTS`) combines
with the ML probability to compute a 0–100 risk score:

| Signal                         | Points |
|--------------------------------|--------|
| Urgent/pressure language        | +10    |
| Password / OTP / credential ask  | +20    |
| Banking / financial keywords      | +15    |
| Shortened URL                       | +15    |
| Raw IP address URL                    | +20    |
| Dangerous attachment                    | +20    |
| Spoofed / impersonated sender             | +20    |
| Suspicious TLD                              | +10    |
| High density of suspicious keywords           | +10    |

| Score Range | Level     |
|-------------|-----------|
| 0–24        | Low       |
| 25–49       | Medium    |
| 50–74       | High      |
| 75–100      | Critical  |

---

## ☁️ Deployment

### Streamlit Community Cloud
1. Push this repo to GitHub (see `.gitignore` — `models/*.pkl` are tracked by
   default so the app works immediately; remove that exclusion if you'd rather
   train on first boot).
2. On [share.streamlit.io](https://share.streamlit.io), point to `app.py`.
3. Streamlit Cloud installs `requirements.txt` automatically.

### Render
1. Create a new **Web Service** from this repo.
2. Build command: `pip install -r requirements.txt`
3. Start command: `streamlit run app.py --server.port $PORT --server.address 0.0.0.0`

---

## 🧪 Tech Stack

| Layer            | Technology                                   |
|-------------------|-----------------------------------------------|
| Language            | Python 3.12+                                  |
| Frontend              | Streamlit + custom CSS (glassmorphism)         |
| ML                       | scikit-learn (Logistic Regression, TF-IDF)      |
| NLP                        | Regex-based cleaning/tokenization                |
| Security analysis             | Custom analyzers + `tldextract`                   |
| Visualization                    | Plotly                                              |
| PDF Reports                        | ReportLab                                            |
| Data                                  | Pandas, NumPy                                         |
| Persistence                             | Joblib (model), JSON (scan history)                    |

---

## 🔮 Future Scope

- Swap Logistic Regression for a transformer-based classifier (e.g. DistilBERT) for
  higher accuracy on nuanced phishing language
- Live threat-intel integration (VirusTotal / URLhaus / PhishTank API lookups)
- Real SPF/DKIM/DMARC validation against DNS records instead of header-string parsing
- Multi-user auth + a database-backed (Postgres) scan history instead of local JSON
- Browser extension / Outlook & Gmail add-in front-end reusing the same `predict.py` core
- Model monitoring & drift detection for retraining triggers in production

---

## ⚠️ Limitations & Responsible Use

This is a **decision-support and educational tool**, not a certified enterprise
email security gateway. It should not be the sole control protecting an
organization's inbox. Always combine automated detection with user awareness
training, a real email security gateway, and verified reporting channels.

---

## 📄 Resume Description

> **AI Phishing Email Detector Pro** — Built a full-stack, explainable ML
> cybersecurity web app (Python, scikit-learn, Streamlit) that classifies
> phishing emails via a TF-IDF/Logistic Regression pipeline combined with
> rule-based header, URL, and attachment threat analysis; features a weighted
> risk-scoring engine, model-explainability output, PDF report generation
> (ReportLab), and an interactive Plotly analytics dashboard, all wrapped in a
> custom-designed dark glassmorphism UI.

---

## 📝 License

MIT — see [LICENSE](LICENSE).
