"""
AML Platform Configuration
"""
import os
from pathlib import Path

# ============================================================
# Database Settings (XAMPP MySQL)
# ============================================================
DB_HOST = os.getenv("AML_DB_HOST", "localhost")
DB_USER = os.getenv("AML_DB_USER", "root")
DB_PASSWORD = os.getenv("AML_DB_PASSWORD", "")
DB_NAME = os.getenv("AML_DB_NAME", "aml_platform")
DB_PORT = int(os.getenv("AML_DB_PORT", "3307"))

DATABASE_URL = f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

# ============================================================
# AML Detection Thresholds
# ============================================================
ADAPTATION_THRESHOLD = 0.70
RULE_WEIGHT = 0.3
ML_WEIGHT = 0.7

# Combined score threshold for flagging transactions
FLAG_THRESHOLD = (RULE_WEIGHT + ML_WEIGHT) / 2  # 0.50

# ============================================================
# Red Team Attack Strategies
# ============================================================
ATTACK_STRATEGIES = [
    "SMURFING",
    "LAYERING",
    "VELOCITY",
    "ROUND_TRIPPING",
    "GEOGRAPHIC",
]

# ============================================================
# ML / Batch Settings
# ============================================================
BATCH_SIZE = 1000
RANDOM_STATE = 42
TEST_SIZE = 0.2
CV_FOLDS = 5

# ============================================================
# RAG Settings
# ============================================================
CHROMA_PERSIST_DIR = str(Path(__file__).parent / "rag" / "chroma_db")
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
RAG_TOP_K = 5

# ============================================================
# File Paths
# ============================================================
BASE_DIR = Path(__file__).parent
LOG_DIR = str(BASE_DIR / "logs")
REPORT_DIR = str(BASE_DIR / "reports")
MODEL_DIR = str(BASE_DIR / "models")
DATA_DIR = str(BASE_DIR / "data")

# Ensure directories exist
for d in [LOG_DIR, REPORT_DIR, MODEL_DIR, DATA_DIR]:
    os.makedirs(d, exist_ok=True)

LOG_FILE = os.path.join(LOG_DIR, "aml_platform.log")

# ============================================================
# Dashboard
# ============================================================
DASHBOARD_PORT = 8501
DASHBOARD_THEME = "dark"

# ============================================================
# SAR (Suspicious Activity Report)
# ============================================================
SAR_OUTPUT_DIR = str(BASE_DIR / "reports" / "sar")
os.makedirs(SAR_OUTPUT_DIR, exist_ok=True)

# ============================================================
# Explainability
# ============================================================
SHAP_MAX_DISPLAY = 20
LIME_NUM_FEATURES = 10
