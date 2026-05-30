# AML Platform - Anti-Money Laundering Detection System

An AI-powered Anti-Money Laundering platform with RAG (Retrieval-Augmented Generation), adversarial red team testing, and explainable ML for transaction monitoring.

## Features

- **Transaction Monitoring** with ML + rule-based hybrid scoring
- **Red Team Simulation** (smurfing, layering, velocity, round-tripping, geographic attacks)
- **Blue Team Defense** with adaptive detection thresholds
- **RAG-powered Compliance** - query AML regulations using natural language
- **Explainable AI** - SHAP/LIME explanations for every flagged transaction
- **SAR Generation** - automated Suspicious Activity Report drafting
- **Streamlit Dashboard** - real-time monitoring and analytics

## Prerequisites

1. **Python 3.9+**
2. **XAMPP** (for MySQL database)
   - Download from https://www.apachefriends.org/
   - Start Apache and MySQL services from XAMPP Control Panel

## Setup Instructions

### 1. Start MySQL (XAMPP)

Open XAMPP Control Panel and start the **MySQL** service.

### 2. Create Database

Open phpMyAdmin (http://localhost/phpmyadmin) and run:

```sql
CREATE DATABASE IF NOT EXISTS aml_platform;
```

Or the database will be auto-created on first run.

### 3. Install Python Dependencies

```bash
# Create virtual environment (recommended)
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 4. Configure Environment (Optional)

Create a `.env` file in the project root to override defaults:

```
AML_DB_HOST=localhost
AML_DB_USER=root
AML_DB_PASSWORD=
AML_DB_NAME=aml_platform
```

### 5. Run the Platform

```bash
python main.py
```

## Project Structure

```
.
├── config.py              # Central configuration
├── requirements.txt       # Python dependencies
├── main.py               # Entry point
├── data/                 # Data loading & preprocessing
├── red_team/             # Adversarial attack simulation
├── blue_team/            # Adaptive defense mechanisms
├── rag/                  # RAG pipeline for compliance queries
├── explainability/       # SHAP/LIME model explanations
├── sar/                  # Suspicious Activity Report generation
├── dashboard/            # Streamlit dashboard
├── models/               # Trained model artifacts
├── logs/                 # Application logs
├── utils/                # Shared utilities
│   └── db_utils.py       # Database connection & init
├── config/               # Configuration modules
├── tests/                # Unit & integration tests
└── reports/              # Generated reports & SARs
```

## Configuration

Key parameters in `config.py`:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `ADAPTATION_THRESHOLD` | 0.70 | Blue team adaptation trigger |
| `RULE_WEIGHT` | 0.3 | Weight for rule-based scoring |
| `ML_WEIGHT` | 0.7 | Weight for ML-based scoring |
| `BATCH_SIZE` | 1000 | Transaction processing batch size |

## License

Academic / Research use only.
