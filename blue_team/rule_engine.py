"""
Rule Engine - Rule-based transaction scoring for AML detection.
"""
import os
import sys
import logging
from datetime import datetime

import pandas as pd
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)


class RuleEngine:
    """
    Applies rule-based scoring to transactions.
    Adds rule_score and triggered_rules columns to transactions table.
    """

    HIGH_AMOUNT_THRESHOLD = 10000
    RAPID_TX_WINDOW_SECONDS = 60
    HIGH_RISK_MERCHANT_IDS = []

    def __init__(self):
        self.engine = get_engine()
        self._ensure_columns()
        logger.info("RuleEngine initialized")

    def _ensure_columns(self):
        """Add rule_score and triggered_rules columns if they don't exist."""
        with self.engine.connect() as conn:
            try:
                conn.execute(text("ALTER TABLE transactions ADD COLUMN rule_score FLOAT DEFAULT 0"))
            except Exception:
                pass
            try:
                conn.execute(text("ALTER TABLE transactions ADD COLUMN rule_score_triggered TEXT"))
            except Exception:
                pass
            conn.commit()
        logger.info("Rule columns ensured")

    def detect_for_batch(self, batch_ids: list):
        """
        Apply rules to given transaction IDs and update transactions table.

        Args:
            batch_ids: List of transaction_id values to score.

        Returns:
            DataFrame with results.
        """
        if not batch_ids:
            logger.warning("Empty batch_ids")
            return pd.DataFrame()

        placeholders = ",".join([str(i) for i in batch_ids])
        query = f"""
            SELECT t.transaction_id, t.timestamp, t.account_id, t.amount,
                   t.merchant_id, t.is_suspicious, m.risk_tier, m.country as merchant_country
            FROM transactions t
            LEFT JOIN merchants m ON t.merchant_id = m.merchant_id
            WHERE t.transaction_id IN ({placeholders})
        """
        df = pd.read_sql(query, self.engine)
        logger.info(f"Loaded {len(df)} transactions for rule scoring")

        results = []
        for _, row in df.iterrows():
            score, rules = self._score_transaction(row)
            results.append({
                "transaction_id": int(row["transaction_id"]),
                "rule_score": score,
                "triggered_rules": "|".join(rules) if rules else None,
            })

        results_df = pd.DataFrame(results)

        with self.engine.connect() as conn:
            for _, r in results_df.iterrows():
                triggered = r["triggered_rules"]
                if pd.isna(triggered):
                    triggered = None
                conn.execute(text("""
                    UPDATE transactions
                    SET risk_score = :rule_score,
                        triggered_rules = :triggered_rules
                    WHERE transaction_id = :transaction_id
                """), {
                    "rule_score": float(r["rule_score"]),
                    "triggered_rules": triggered,
                    "transaction_id": int(r["transaction_id"]),
                })
            conn.commit()

        logger.info(f"Rule scoring complete for {len(results)} transactions")
        return results_df

    def _score_transaction(self, row) -> tuple:
        """Score a single transaction. Returns (score, list_of_triggered_rules)."""
        score = 0.0
        rules = []

        if row["amount"] > self.HIGH_AMOUNT_THRESHOLD:
            score += 30
            rules.append("HIGH_AMOUNT")

        if row.get("risk_tier") == "high":
            score += 25
            rules.append("HIGH_RISK_MERCHANT")

        if row.get("risk_tier") == "medium":
            score += 10
            rules.append("MEDIUM_RISK_MERCHANT")

        if row.get("merchant_country") and row.get("merchant_country") in ["Panama", "Cayman Islands"]:
            score += 20
            rules.append("OFFSHORE_JURISDICTION")

        hour = row["timestamp"].hour if hasattr(row["timestamp"], "hour") else 0
        if hour < 6 or hour > 22:
            score += 10
            rules.append("UNUSUAL_HOUR")

        if row.get("is_suspicious"):
            score += 15
            rules.append("PREVIOUSLY_FLAGGED")

        score = min(score, 100)
        return score, rules
