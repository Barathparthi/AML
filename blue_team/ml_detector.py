"""
ML Fraud Detector - Machine learning based transaction scoring.
"""
import os
import sys
import logging
import pickle
from datetime import datetime

import numpy as np
import pandas as pd
from sqlalchemy import text
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import RANDOM_STATE, TEST_SIZE, MODEL_DIR
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)

MODEL_PATH = os.path.join(MODEL_DIR, "ml_model.pkl")


class MLFraudDetector:
    """
    Trains and applies an ML model for fraud detection.
    Adds ml_score column to transactions table.
    """

    FEATURE_COLS = [
        "amount", "hour_of_day", "day_of_week", "is_weekend",
        "amount_log", "currency_mismatch", "geo_mismatch", "payment_risk_score",
    ]

    def __init__(self):
        self.engine = get_engine()
        self.model = None
        self._ensure_columns()
        logger.info("MLFraudDetector initialized")

    def _ensure_columns(self):
        """Add ml_score column if it doesn't exist."""
        with self.engine.connect() as conn:
            try:
                conn.execute(text("ALTER TABLE transactions ADD COLUMN ml_score FLOAT DEFAULT 0"))
            except Exception:
                pass
            conn.commit()

    def _build_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract ML features from raw transaction data."""
        features = pd.DataFrame()
        features["amount"] = df["amount"]
        features["hour_of_day"] = pd.to_datetime(df["timestamp"]).dt.hour
        features["day_of_week"] = pd.to_datetime(df["timestamp"]).dt.dayofweek
        features["is_weekend"] = (features["day_of_week"] >= 5).astype(int)
        features["amount_log"] = np.log1p(df["amount"])
        features["currency_mismatch"] = 0
        features["geo_mismatch"] = 0
        features["payment_risk_score"] = 0
        return features

    def train(self):
        """
        Train ML model on transactions where is_suspicious is known
        and attack_strategy IS NULL (original base suspicious).
        Saves model to models/ml_model.pkl.
        """
        logger.info("Training ML model")

        query = """
            SELECT transaction_id, timestamp, amount, is_suspicious
            FROM transactions
            WHERE attack_strategy IS NULL
            AND is_suspicious IN (0, 1)
        """
        df = pd.read_sql(query, self.engine)
        logger.info(f"Loaded {len(df)} labeled transactions for training")

        if df.empty:
            logger.warning("No training data available")
            return None

        X = self._build_features(df)
        y = df["is_suspicious"].astype(int)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y
        )

        self.model = RandomForestClassifier(
            n_estimators=100, max_depth=10, random_state=RANDOM_STATE, n_jobs=-1
        )
        self.model.fit(X_train, y_train)

        y_pred = self.model.predict(X_test)
        report = classification_report(y_test, y_pred, output_dict=True)
        logger.info(f"Model trained. Precision: {report['1']['precision']:.3f}, Recall: {report['1']['recall']:.3f}")

        with open(MODEL_PATH, "wb") as f:
            pickle.dump(self.model, f)
        logger.info(f"Model saved to {MODEL_PATH}")

        return report

    def load_model(self):
        """Load a previously trained model from disk."""
        if os.path.exists(MODEL_PATH):
            with open(MODEL_PATH, "rb") as f:
                self.model = pickle.load(f)
            logger.info("Model loaded from disk")
            return True
        logger.warning("No saved model found")
        return False

    def predict_for_batch(self, batch_ids: list):
        """
        Predict fraud probability for given transaction IDs.
        Updates ml_score column in transactions table.

        Args:
            batch_ids: List of transaction_id values.

        Returns:
            DataFrame with transaction_id and ml_score.
        """
        if not batch_ids:
            return pd.DataFrame()

        if self.model is None:
            self.load_model()
        if self.model is None:
            logger.error("No model available for prediction")
            return pd.DataFrame()

        placeholders = ",".join([str(i) for i in batch_ids])
        query = f"""
            SELECT transaction_id, timestamp, amount
            FROM transactions
            WHERE transaction_id IN ({placeholders})
        """
        df = pd.read_sql(query, self.engine)

        X = self._build_features(df)
        probs = self.model.predict_proba(X)[:, 1]

        results = pd.DataFrame({
            "transaction_id": df["transaction_id"].values,
            "ml_score": probs,
        })

        with self.engine.connect() as conn:
            for _, row in results.iterrows():
                conn.execute(text(
                    "UPDATE transactions SET ml_score = :ml_score WHERE transaction_id = :txn_id"
                ), {"ml_score": float(row["ml_score"]), "txn_id": int(row["transaction_id"])})
            conn.commit()

        logger.info(f"ML scoring complete for {len(results)} transactions")
        return results
