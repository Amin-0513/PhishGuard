# PhishGuard AI

**Real-time agentic phishing email detection for Gmail.**

PhishGuard AI watches a Gmail inbox and analyses every new email within seconds. Two machine-learning models trained for this project do a fast first scan: a Linear SVM spam classifier and a fine-tuned DistilBERT phishing-link model. Risky or uncertain emails then go to a multi-agent investigation built with LangGraph and Groq LLMs, which uses WHOIS, safe page fetching and Google Safe Browsing. Each email is classified as **Legitimate, Suspicious, Phishing or Malicious**, with a 0–100 risk score and a report explaining the verdict, all in a Streamlit dashboard.

## Features

- **Real-time monitoring.** Uses Gmail IMAP IDLE, so new mail is analysed within seconds of arriving.
- **Custom ML models.** An SVM (TF-IDF) spam classifier and a DistilBERT phishing-URL classifier.
- **Header analysis.** Checks SPF, DKIM and DMARC, detects spoofed senders, and flags Reply-To mismatches and look-alike domains.
- **Content lure detection.** Flags urgency, threats, credential or payment requests, prize bait, and dangerous attachments.
- **Multi-agent investigation.** A Supervisor, the Email Analysis, URL/Domain and Threat Intel agents, and an Evidence Verifier.
- **Explainable risk score.** Weighted signals with hard safety floors. The LLM can move the score by at most ±15 points.
- **Dashboard.** A live inbox, a pop-up report for each email, a reports archive, and manual email analysis.
- **Response actions.** Quarantine an email to a Gmail label, mark it safe, or re-run the analysis.
- **Docker.** The dashboard, the inbox worker and an optional Cloudflare tunnel each run in their own container.

## How It Works

When a new email arrives, the inbox monitor picks it up through Gmail IMAP IDLE and runs a fast first-stage scan. The Linear SVM (TF-IDF) model checks the email text for spam, and the DistilBERT model scores every link for phishing. The sender's SPF, DKIM and DMARC results are checked for spoofing, and the text is scanned for phishing lures and dangerous attachments. A clearly safe email gets its verdict straight away. A risky or uncertain one is passed to a multi-agent investigation built with LangGraph and Groq LLMs (`gpt-oss-120b` and `gpt-oss-20b`). A Supervisor agent plans the investigation, and three agents then work in parallel: the Email Analysis agent studies the content and intent, the URL/Domain agent fetches the suspicious pages safely and checks each domain's age with WHOIS, and the Threat Intel agent checks the links against Google Safe Browsing. An Evidence Verifier cross-checks their findings before every signal is combined into a risk score from 0 to 100. A score from 0 to 29 is Legitimate, 30 to 59 is Suspicious, 60 to 84 is Phishing, and 85 or more is Malicious. The verdict and a full report appear in the Streamlit dashboard, where the user can quarantine the email, mark it safe or run the analysis again. Results are stored in SQLite, and the whole system runs with Docker Compose, with an optional Cloudflare Tunnel for public access.

## Datasets

### 1. Spam Email Dataset (email text model)

| Property | Value |
|---|---|
| File | `spam_Emails_data.csv` |
| Task | Binary classification: **Ham (0)** vs **Spam (1)** |
| Input | Cleaned email text |
| Location in repo | `training/datasets/spam_detection_dataset/spam_Emails_data.csv` |
| Rows after cleaning | 695 |
| Split | Train 556 · Validation 69 · Test 70 |
| Test set | 36 Ham, 34 Spam |
| Preprocessing | Lower-casing; e-mail addresses, URLs and numbers replaced by tokens; non-letters removed; max 20,000 characters |

![Spam class distribution](docs/images/spam_email/eda_class_distribution.png)
![Spam email lengths](docs/images/spam_email/eda_length_distributions.png)
![Spam top words](docs/images/spam_email/eda_top_words.png)
![Spam word clouds](docs/images/spam_email/eda_word_clouds.png)

### 2. Phishing Website Dataset (link model)

| Property | Value |
|---|---|
| Source | [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (Hugging Face) |
| Task | Binary classification: **Benign (0)** vs **Phish (1)** |
| Input | URL + visible page text |
| Rows used | 20,000 train + 5,000 test |
| Split | Train 18,000 · Validation 2,000 · Test 5,000 |
| Test set | 2,500 Benign, 2,500 Phish |
| Preprocessing | URL tokenisation, HTML-to-text, max 5,000 characters of page text |
| Location in repo | Not included (161 MB). Download `train.parquet` and `test.parquet` from the Hugging Face link above into `training/datasets/email_phishing_detection_dataset/` |

![Phishing class distribution](docs/images/phishing_link/eda_class_distribution.png)
![URL and page lengths](docs/images/phishing_link/eda_length_distributions.png)
![Impersonated brands and languages](docs/images/phishing_link/eda_brands_languages.png)
![Top words on pages](docs/images/phishing_link/eda_top_words.png)
![Top URL tokens](docs/images/phishing_link/eda_top_url_tokens.png)
![Phishing word clouds](docs/images/phishing_link/eda_word_clouds.png)

## Training and Evaluation

Three algorithms were trained and compared on each dataset: Multinomial Naive Bayes, Linear SVM (TF-IDF) and DistilBERT (`distilbert-base-uncased`, max length 256). Results are measured on the held-out test sets. The best model for each task, shown in **bold**, is the one used in PhishGuard AI.

### Spam Email Dataset – Test Results (70 emails)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | Latency (ms/email) |
|---|---|---|---|---|---|---|---|
| Multinomial Naive Bayes | 0.900 | 1.000 | 0.794 | 0.885 | 0.998 | 0.000 | 0.81 |
| **Linear SVM (TF-IDF)** ✅ | **0.971** | **1.000** | **0.941** | **0.970** | **0.998** | **0.000** | **2.20** |
| DistilBERT | 0.886 | 0.933 | 0.824 | 0.875 | 0.955 | 0.056 | 5.79 |

**Selected model:** Linear SVM (TF-IDF, C = 0.3, word 1–2 grams), with calibrated probabilities. It has the best F1 and no false positives.

![Spam model comparison](docs/images/spam_email/model_comparison.png)
![Spam ROC comparison](docs/images/spam_email/roc_comparison.png)

<details>
<summary>Spam: confusion matrices and ROC curves for each model</summary>

| Naive Bayes | Linear SVM | DistilBERT |
|---|---|---|
| ![](docs/images/spam_email/cm_naive_bayes.png) | ![](docs/images/spam_email/cm_linear_svm.png) | ![](docs/images/spam_email/cm_distilbert.png) |
| ![](docs/images/spam_email/roc_naive_bayes.png) | ![](docs/images/spam_email/roc_linear_svm.png) | ![](docs/images/spam_email/roc_distilbert.png) |

</details>

### Phishing Website Dataset – Test Results (5,000 pages)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | Latency (ms/page) |
|---|---|---|---|---|---|---|---|
| Multinomial Naive Bayes | 0.894 | 0.988 | 0.798 | 0.882 | 0.984 | 0.010 | 3.17 |
| Linear SVM (TF-IDF) | 0.938 | 0.982 | 0.892 | 0.935 | 0.989 | 0.016 | 3.93 |
| **DistilBERT** ✅ | **0.970** | **0.984** | **0.956** | **0.970** | **0.995** | **0.016** | **4.82** |

**Selected model:** DistilBERT (fine-tuned for 3 epochs, batch size 64). It has the highest accuracy, recall and F1.

![Phishing model comparison](docs/images/phishing_link/model_comparison.png)
![Phishing ROC comparison](docs/images/phishing_link/roc_comparison.png)

<details>
<summary>Phishing: confusion matrices and ROC curves for each model</summary>

| Naive Bayes | Linear SVM | DistilBERT |
|---|---|---|
| ![](docs/images/phishing_link/cm_naive_bayes.png) | ![](docs/images/phishing_link/cm_linear_svm.png) | ![](docs/images/phishing_link/cm_distilbert.png) |
| ![](docs/images/phishing_link/roc_naive_bayes.png) | ![](docs/images/phishing_link/roc_linear_svm.png) | ![](docs/images/phishing_link/roc_distilbert.png) |

</details>

The training notebooks are in [`training/`](training/).

## Getting the API Keys

Copy `.env.example` to `.env` and fill in the values below. Never commit `.env`; it is already listed in `.gitignore`.

```env
GROQ_API_KEY=
EMAIL_USER=
EMAIL_APP_PASSWORD=
GOOGLE_SAFE_BROWSING_KEY=
```

### `GROQ_API_KEY` (required, free)

1. Go to <https://console.groq.com> and sign in with Google or GitHub.
2. Open **API Keys** in the left menu and click **Create API Key**.
3. Give it a name (for example `phishguard`) and copy the key, which starts with `gsk_`. It is shown only once.
4. Paste it into `.env` as `GROQ_API_KEY=gsk_...`.

### `EMAIL_USER` and `EMAIL_APP_PASSWORD` (required for real-time monitoring)

Gmail does not accept your normal password over IMAP. You need an **App Password**:

1. Open <https://myaccount.google.com/security> and turn on **2-Step Verification**. App Passwords only appear after this is on.
2. Open <https://myaccount.google.com/apppasswords>.
3. Enter an app name (for example `PhishGuard`) and click **Create**.
4. Copy the 16-character password (for example `abcd efgh ijkl mnop`).
5. In Gmail, open **Settings → See all settings → Forwarding and POP/IMAP** and make sure **IMAP access** is enabled.
6. Fill in `.env`:
   ```env
   EMAIL_USER=your.name@gmail.com
   EMAIL_APP_PASSWORD=abcdefghijklmnop
   ```

> If Google says *"We couldn't verify it's you"*, sign in once from your usual browser or phone, complete the security check, and then try again.

### `GOOGLE_SAFE_BROWSING_KEY` (optional, free)

1. Open <https://console.cloud.google.com> and create or select a project.
2. Go to **APIs & Services → Library**, search for **Safe Browsing API** and click **Enable**.
3. Go to **APIs & Services → Credentials → Create credentials → API key**.
4. *(Recommended)* Click the key, then under **API restrictions** choose **Restrict key** and select **Safe Browsing API**.
5. Copy the key, which starts with `AIza`, into `.env` as `GOOGLE_SAFE_BROWSING_KEY=AIza...`.

Without this key, the Threat Intel agent skips the Safe Browsing check and everything else still works.

## Getting Started (Local)

**Requirements:** Python 3.14 (the version the project was built and tested with), Git and Git LFS.

```bash
# 1. Clone (Git LFS downloads the DistilBERT model weights)
git lfs install
git clone https://github.com/Amin-0513/PhishGuard.git
cd PhishGuard

# 2. Create a virtual environment
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements-docker.txt

# 4. Add your keys
cp .env.example .env      # Windows: copy .env.example .env
# then edit .env (see "Getting the API Keys")

# 5. Check configuration
python -m phishguard.config --check

# 6. Run
streamlit run app.py
```

Open <http://localhost:8501>. The inbox monitor starts automatically, and new emails appear on the **Real-Time Email** page.

Run the tests with:

```bash
pytest -q tests
```

## Getting Started (Docker)

**Requirements:** [Docker Desktop](https://www.docker.com/products/docker-desktop/), with Docker Compose included.

```bash
git lfs install
git clone https://github.com/Amin-0513/PhishGuard.git
cd PhishGuard
cp .env.example .env        # then fill in your keys
docker compose up -d --build
```

Open <http://localhost:8501>.

The stack runs three containers:

| Container | Purpose |
|---|---|
| `phishguard-app` | Streamlit dashboard on port 8501 |
| `phishguard-worker` | Gmail inbox monitor. Runs continuously, even when the dashboard is closed |
| `phishguard-tunnel` | Cloudflare quick tunnel that gives a public `https://*.trycloudflare.com` link |

Useful commands:

```bash
docker compose ps                                  # status
docker compose logs -f worker                      # inbox monitor logs
docker compose logs tunnel | grep trycloudflare    # public link (Windows: findstr trycloudflare)
docker compose restart                             # apply config.yaml changes
docker compose up -d --build                       # rebuild after code changes
docker compose down                                # stop everything
```

> Anyone with the Cloudflare link can open the dashboard. Share it only with people you trust, or remove the `tunnel` service from `docker-compose.yml` if you don't need public access.

## Model Files (Large File Handling)

The DistilBERT weights (`models/phish_link/distilbert/model.safetensors`, about 268 MB) are larger than GitHub's 100 MB file limit, so they are stored with **Git LFS**.

- Run `git lfs install` **before** cloning, or run `git lfs pull` inside the repository afterwards.
- If the model file is only a few hundred bytes, the LFS download failed. Run `git lfs pull`.
- If the LFS quota is exhausted, download the model from the repository's **Releases** page and place it in `models/phish_link/distilbert/`.
- To keep the repository small, the phishing dataset (161 MB of Parquet files) and the intermediate training checkpoints in `training/models/` are **not** committed. The dataset can be downloaded from [Hugging Face](https://huggingface.co/datasets/phreshphish/phreshphish), and the deployed models are in `models/`.

## Configuration

All settings live in [`config.yaml`](config.yaml), including the LLM models, risk weights, thresholds, which agents are enabled, and the start date for email monitoring. Secrets are never stored there; they are read from `.env`.

## Project Structure

```
PhishGuard/
├── app.py                    # Dashboard (home page)
├── pages/                    # Analyze Email · Reports · Real-Time Email
├── phishguard/
│   ├── agents/               # LangGraph multi-agent investigation + LLM client
│   ├── features/             # Header, link and content analysis
│   ├── ingest/               # Email parser
│   ├── ml/                   # Model loaders (SVM + DistilBERT)
│   ├── tools/                # WHOIS, Safe Browsing, safe page fetch
│   ├── stage1.py             # Fast ML scan
│   ├── risk.py               # Risk scoring
│   ├── pipeline.py           # End-to-end analysis
│   ├── worker.py             # Real-time Gmail monitor
│   └── store.py              # SQLite storage
├── models/                   # Trained models (DistilBERT via Git LFS)
├── training/                 # Training notebooks
├── docs/images/              # Training graphs
├── tests/
├── config.yaml
├── Dockerfile
└── docker-compose.yml
```

## Limitations and Future Work

- Only Gmail is supported for now. Outlook support is planned.
- Image-based and QR-code phishing is not yet detected.
- Attachments are checked by file type only. Sandbox scanning is planned.
- The Groq free tier has daily limits. The system falls back to a smaller model when the limit is reached.

## License

This project was developed as a Final Year Project for academic use.
