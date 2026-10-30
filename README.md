# TRUSTLENS 🛡️
### Catch the Impersonation. Protect Your Digital Identity.

TRUSTLENS is a cybersecurity message analysis platform designed to identify suspicious messages, phishing attempts, impersonation, fraudulent payment requests and other social engineering threats.

It analyses submitted messages, identifies suspicious indicators, assigns a risk classification and provides evidence-based explanations and safe verification recommendations.

## ✨ Features

### 1. Message Scanner
- Analyse suspicious messages.
- Supports SMS, Email and WhatsApp.
- English, Hindi and Hinglish detection.
- Identifies suspicious urgency, credential requests and financial fraud indicators.
- Inspects suspicious URLs and deceptive domains locally without opening them.

### 2. Explainable Threat Detection
- Risk classification: Low, Medium, High and Critical.
- Numerical risk score displayed out of 10.
- Evidence highlighting suspicious message content.
- Explanations for detected threat indicators.
- Safe verification recommendations.

### 3. Interactive Dashboard
- Total messages scanned.
- Threats detected and safe messages.
- Risk distribution charts.
- Threat category statistics.
- Recent scan activity.
- Latest detected threats.

### 4. Scan History
- View previously analysed messages.
- Search and inspect previous scan records.

### 5. Feedback and Human Review
- Challenge potentially incorrect classifications.
- Submit false-positive and false-negative feedback.
- Persist challenges against their original scan.
- Review submissions through a restricted review interface.
- Track Pending, Reviewed and Resolved statuses.

### 6. Synthetic Dataset and Evaluation
- Curated synthetic dataset containing benign and suspicious messages.
- Multiple languages and communication channels.
- Evaluation script reporting confusion matrix, accuracy, precision, recall, F1-score and false-positive rate.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Database | SQLite |
| Detection | Rule-based heuristic analysis |
| Charts | JavaScript chart visualisations |
| Development Environment | Visual Studio Code |

## 📁 Project Structure

```text
TRUSTLENS_Dashboard/
│
├── Backend/
│   ├── app.py
│   ├── database.py
│   ├── detector.py
│   ├── seed_data.py
│   ├── evaluate_detector.py
│   ├── test_detector.py
│   ├── test_dashboard.py
│   ├── test_feedback.py
│   ├── test_score_flow.py
│   │
│   └── data/
│       └── synthetic_messages.jsonl
│
├── index.html
├── scanner.html
├── scanner.js
├── scanner.css
├── history.html
├── threat.html
├── feedback.html
├── feedback.js
├── review.html
├── review.js
├── settings.html
├── styles.css
├── script.js
│
├── README.md
└── .gitignore
```

*Note: This structure describes the intended project layout. Update it if the final repository differs.*

## 🚀 Getting Started

### Prerequisites
- Python installed.
- Visual Studio Code or another code editor.
- Git (optional, for version control).

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

```bash
cd TRUSTLENS_Dashboard
```

### 2. Install dependencies

```bash
py -3 -m pip install Flask
```

If a `requirements.txt` file is provided, install the listed dependencies using:

```bash
py -3 -m pip install -r requirements.txt
```

### 3. Start the Flask backend

```bash
cd Backend
py app.py
```

The application should be available at:

```text
http://127.0.0.1:5000
```

Open the dashboard in your browser.

### 4. Run automated tests

From the main project directory:

```bash
py -3 -m unittest discover -s Backend -p "test_*.py" -v
```

### 5. Run detector evaluation

From the main project directory:

```bash
py -3 Backend/evaluate_detector.py
```

## 📊 Benchmark Results

The current synthetic evaluation reports:

| Metric | Result |
|---|---:|
| Total examples | 74 |
| True Positives | 37 |
| True Negatives | 36 |
| False Positives | 1 |
| False Negatives | 0 |
| Accuracy | 98.6% |
| Precision | 97.4% |
| Recall | 100% |
| F1-score | 98.7% |
| False-positive rate | 2.7% |

**Important:** These results represent a small, manually curated synthetic benchmark used during detector development. They do not establish real-world detection accuracy or effectiveness.

The detection system uses heuristic rules, not a trained machine-learning model.

## 🔐 Security and Privacy

- Submitted URLs are inspected locally and are not automatically opened.
- TRUSTLENS does not automatically reply to suspicious messages or initiate payments.
- Never submit real passwords, OTPs, banking PINs or other confidential information.
- Scan messages and feedback may be stored in the local SQLite database.
- The review interface uses restricted access.
- This project is a hackathon prototype and is not hardened for production deployment.

## ⚠️ Limitations

- Detection relies on predefined heuristic rules and patterns.
- New and unknown phishing techniques may not be detected.
- Trusted-domain comparisons have limited coverage.
- Sender information is user-supplied and is not independently authenticated.
- Synthetic benchmark performance may differ significantly from real-world performance.
- The application is not a replacement for professional cybersecurity tools.

## 🎯 Project Objective

The objective of TRUSTLENS is to make suspicious digital communications easier to identify and understand through explainable detection, multilingual support, safe verification guidance and human feedback.

## 👥 Team

Developed as a four-member team for a cybersecurity hackathon.

## 📜 Disclaimer

TRUSTLENS is developed for educational, defensive cybersecurity and demonstration purposes. All benchmark messages and illustrative suspicious domains are synthetic examples.

