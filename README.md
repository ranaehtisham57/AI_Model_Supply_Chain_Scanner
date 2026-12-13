# 🛡️ ModelGuard
### AI Model Supply Chain Security Scanner

**Identify potential security risks in public Hugging Face model repositories through automated metadata analysis, security indicators, and rule-based risk assessment.**

---

## 📌 Overview

ModelGuard is a Python-based security scanning application designed to analyze public machine learning model repositories hosted on Hugging Face.

Modern AI development increasingly depends on externally hosted models and their associated files. However, model repositories may contain potentially risky serialization formats, executable scripts, missing documentation, and incomplete security information.

ModelGuard collects repository metadata, extracts security-relevant features, evaluates configurable security rules, and generates a heuristic risk assessment.

It also provides a Streamlit dashboard where users can scan repositories, review previous assessments, and download security reports.

## 🎯 Objectives

- Analyze public Hugging Face model repositories.
- Identify potentially risky model serialization formats.
- Detect script files and missing repository documentation.
- Extract security-relevant repository metadata and features.
- Evaluate security indicators using a rule-based engine.
- Calculate a risk score and assign a risk level.
- Maintain persistent scan history using SQLite.
- Generate downloadable JSON and CSV security reports.

## ✨ Key Features

### 1. Repository Scanning
- Accepts Hugging Face repository IDs.
- Validates repository identifiers.
- Retrieves public repository metadata.
- Supports metadata caching to reduce unnecessary API requests.
- Includes retry handling for temporary collection failures.

### 2. Security Feature Extraction

Analyzes repository information and file structures to identify indicators such as:

- Pickle-capable serialization files.
- Safetensors files.
- Python scripts.
- Notebooks.
- Other supported model file formats.
- README documentation availability.
- Repository metadata.

### 3. Rule-Based Security Engine

ModelGuard currently implements five security rules:

| Rule ID | Security Indicator | Severity | Score |
|---|---|---|---:|
| R001 | Pickle-capable serialization detected | Medium | +20 |
| R002 | Safetensors format detected | Informational | +0 |
| R003 | README missing | Low | +5 |
| R004 | Script files detected | Low | +5 |
| R005 | Security status unavailable | Informational | +0 |

All five rules are enabled in the current implementation.

### 4. Risk Assessment

The risk scoring engine calculates a heuristic score based on detected security indicators.

| Risk Score | Risk Level |
|---|---|
| 0–19 | Low |
| 20–39 | Moderate |
| 40–69 | High |
| 70–100 | Critical |

Scores are capped at 100.

**Important:** These scores are heuristic indicators, not probabilities of compromise or proof that a repository is malicious.

### 5. Interactive Dashboard

The Streamlit dashboard provides:

- Total repositories scanned.
- High-risk model count.
- Total security findings.
- Failed scan count.
- Recent scanning activity.

Dashboard statistics use the latest successful assessment for each repository.

### 6. Persistent Scan History

- Stores successful and failed scan records.
- Maintains historical risk assessments.
- Allows users to inspect previous scans.
- Uses SQLite for persistent local storage.

### 7. Security Reports

Generates two report formats:

**JSON**
- Repository metadata.
- Extracted security features.
- Rule evaluation results.
- Security findings.
- Risk assessment.
- Report generation timestamp.

**CSV**
- Repository information.
- File statistics.
- Rule evaluation summary.
- Risk score and level.
- Security findings.

Reports can be previewed and downloaded through the Streamlit interface.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Hugging Face Repository ID] --> B[Input Validation]
    B --> C[Hub Client]
    C --> D[SQLite Metadata Cache]
    D --> E[Metadata Processing]
    E --> F[Feature Extraction]
    F --> G[Rule-Based Security Engine]
    G --> H[Risk Scoring Engine]
    H --> I[Report Generator]
    H --> J[Scan History]
    I --> K[JSON and CSV Reports]
    J --> L[Streamlit Dashboard]
    K --> L
```

### Processing Pipeline

1. User submits a Hugging Face repository ID.
2. Input handler validates the repository identifier.
3. Hub client retrieves repository metadata.
4. Cache store reuses fresh metadata when available.
5. Metadata processor standardizes collected information.
6. Feature extractor identifies security-relevant characteristics.
7. Rule engine evaluates configured security rules.
8. Risk scorer calculates the final heuristic assessment.
9. Report generator creates JSON and CSV reports.
10. Scan history stores the assessment for future inspection.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive web interface |
| Hugging Face Hub | Repository metadata collection |
| SQLite | Metadata caching and scan history |
| Pandas | Data handling and CSV processing |
| JSON | Configuration and report storage |
| CSV | Structured report generation |
| Pytest | Automated testing |
| Git & GitHub | Version control and collaboration |

---

## 📂 Project Structure

```text
AI_Model_Supply_Chain_Scanner/
│
├── config/
│   ├── official_publishers.json
│   ├── known_model_names.json
│   └── scanner_rules.json
│
├── data/
│   ├── cache/
│   ├── raw/
│   └── processed/
│
├── src/
│   └── ai_model_scanner/
│       ├── __init__.py
│       ├── input_handler.py
│       ├── hub_client.py
│       ├── cache_store.py
│       ├── metadata_processor.py
│       ├── feature_extractor.py
│       ├── rule_engine.py
│       ├── risk_scorer.py
│       ├── report_generator.py
│       └── cli.py
│
├── tests/
│
├── reports/
│
├── logs/
│
├── app.py
├── requirements.txt
├── pyproject.toml
├── README.md
└── .gitignore
```

---

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later (Python 3.13 was used during development).
- Git.
- Internet connection.
- Hugging Face account (optional, for authenticated API access).

### 1. Clone the Repository

```bash
git git clone https://github.com/ranaehtisham57/AI_Model_Supply_Chain_Scanner.git
```

```bash
cd AI_Model_Supply_Chain_Scanner
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\Activate.ps1
```

On Linux or macOS:

```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Hugging Face Access (Optional)

For authenticated access, configure your Hugging Face token.

PowerShell:

```powershell
$env:HF_TOKEN="your_hugging_face_token"
```

Keep tokens private. Never commit credentials to GitHub.

### 5. Launch ModelGuard

```bash
streamlit run app.py
```

Open the local URL provided by Streamlit in your browser.

---

## 🧪 Testing

Run the automated test suite:

```bash
pytest -v
```

The tests cover the scanner's core components, including:

- Input validation.
- Metadata collection and caching.
- Metadata processing.
- Feature extraction.
- Rule evaluation.
- Risk scoring.
- Report generation.
- Scan history persistence.

---

## 🔐 Security Considerations and Limitations

ModelGuard is designed as a metadata-based, rule-driven security assessment tool.

Its current implementation:

- Does not download or execute model artifacts as part of its metadata scanning pipeline.
- Does not perform dynamic malware analysis.
- Does not guarantee that a repository is safe.
- Does not prove that a repository is malicious.
- Uses file extensions and repository metadata as security indicators.
- Cannot establish the safety of a safetensors file solely from its presence.
- May not identify every form of malicious or compromised model artifact.

A pickle-capable file is a potential security concern because certain pickle-based deserialization workflows can execute code. Its presence alone does not prove that the repository is malicious.

Security assessments should be treated as preliminary indicators and supplemented with deeper artifact analysis where appropriate.

---

## 🚀 Future Improvements

Potential future development directions:

- Advanced model artifact analysis.
- Static inspection of potentially dangerous code.
- More comprehensive supply-chain security indicators.
- Improved publisher verification.
- Dependency and provenance analysis.
- Advanced detection techniques.
- Enhanced report analytics.
- Production deployment with persistent storage.

---

## 👨‍💻 Development

ModelGuard was developed as a Python-based AI security engineering project, combining repository metadata collection, automated feature extraction, rule-based analysis, persistent storage, and interactive reporting.

Contributions, suggestions, and improvements are welcome.

---

## 📜 Disclaimer

ModelGuard is an educational and research-oriented security assessment tool. Its findings are heuristic and should not be interpreted as definitive malware detection, certification, or a guarantee of model safety.

**Use it as an additional security assessment layer, not as a replacement for comprehensive security auditing.**

---

<p align="center">
  **ModelGuard — Bringing Security Awareness to the AI Model Supply Chain.** 🛡️
</p>