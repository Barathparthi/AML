"""
Risk Fusion Engine - Combines rule and ML scores into final risk assessment.
"""
import os
import sys
import logging
from datetime import datetime

import numpy as np
import pandas as pd
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import RULE_WEIGHT, ML_WEIGHT, ADAPTATION_THRESHOLD
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)


class RiskFusionEngine:
    """
    Combines rule_score and ml_score into final risk_score.
    Maintains detection_history for moving average analysis.
    """

    def __init__(self):
        self.engine = get_engine()
        self._ensure_tables()
        logger.info("RiskFusionEngine initialized")

    def _ensure_tables(self):
        """Create detection_history table if it doesn't exist."""
        with self.engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS detection_history (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    transaction_id INT NOT NULL,
                    risk_score FLOAT NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """))
            conn.commit()
        logger.info("Detection history table ensured")

    def compute_for_batch(self, batch_ids: list):
        """
        Combine rule_score and ml_score into risk_score for given transactions.
        Sets is_suspicious = (risk_score > 70).
        Inserts into detection_history.

        Args:
            batch_ids: List of transaction_id values.

        Returns:
            DataFrame with results.
        """
        if not batch_ids:
            return pd.DataFrame()

        placeholders = ",".join([str(i) for i in batch_ids])
        query = f"""
            SELECT transaction_id, risk_score as rule_score,
                   COALESCE(ml_score, 0) as ml_score
            FROM transactions
            WHERE transaction_id IN ({placeholders})
        """
        df = pd.read_sql(query, self.engine)
        logger.info(f"Fusing scores for {len(df)} transactions")

        df["risk_score"] = (
            df["rule_score"] * RULE_WEIGHT + df["ml_score"] * ML_WEIGHT * 100
        ).clip(0, 100).round(4)

        df["is_suspicious"] = (df["risk_score"] > 70).astype(int)

        with self.engine.connect() as conn:
            for _, row in df.iterrows():
                conn.execute(text("""
                    UPDATE transactions
                    SET risk_score = :risk_score,
                        is_suspicious = :is_suspicious
                    WHERE transaction_id = :transaction_id
                """), {
                    "risk_score": float(row["risk_score"]),
                    "is_suspicious": int(row["is_suspicious"]),
                    "transaction_id": int(row["transaction_id"]),
                })

                conn.execute(text("""
                    INSERT INTO detection_history (transaction_id, risk_score, timestamp)
                    VALUES (:txn_id, :risk_score, NOW())
                """), {
                    "txn_id": int(row["transaction_id"]),
                    "risk_score": float(row["risk_score"]),
                })
            conn.commit()

        logger.info(f"Risk fusion complete. Suspicious: {df['is_suspicious'].sum()}/{len(df)}")
        return df

    def should_adapt_red_team(self) -> bool:
        """
        Query last 50 risk scores from detection_history.
        Returns True if average > ADAPTATION_THRESHOLD * 100.
        """
        query = """
            SELECT risk_score FROM detection_history
            ORDER BY timestamp DESC
            LIMIT 50
        """
        df = pd.read_sql(query, self.engine)

        if df.empty:
            logger.info("No detection history yet")
            return False

        avg = df["risk_score"].mean()
        threshold = ADAPTATION_THRESHOLD * 100
        should_adapt = avg > threshold

        logger.info(f"Adaptation check: avg={avg:.2f}, threshold={threshold}, adapt={should_adapt}")
        return should_adapt

    def get_detection_stats(self):
        """Return summary statistics of recent detections."""
        query = """
            SELECT
                COUNT(*) as total_detections,
                AVG(risk_score) as avg_risk,
                MAX(risk_score) as max_risk,
                MIN(risk_score) as min_risk
            FROM detection_history
            WHERE timestamp > DATE_SUB(NOW(), INTERVAL 1 HOUR)
        """
        df = pd.read_sql(query, self.engine)
        return df.to_dict("records")[0] if not df.empty else {}
