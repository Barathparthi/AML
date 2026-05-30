"""
Explainability Generator - Build human-readable explanations for flagged transactions.
"""
import os
import sys
import json
import logging
from datetime import datetime

import pandas as pd
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)


class ExplainabilityGenerator:
    """
    Generates explanations for transaction risk scores.
    Stores explanations in the explanations table.
    """

    RULE_DESCRIPTIONS = {
        "HIGH_AMOUNT": "Transaction amount exceeds the high-value threshold of $10,000.",
        "HIGH_RISK_MERCHANT": "Merchant is classified as high-risk (e.g., casino, crypto exchange).",
        "MEDIUM_RISK_MERCHANT": "Merchant is classified as medium-risk.",
        "OFFSHORE_JURISDICTION": "Merchant is located in a high-risk offshore jurisdiction.",
        "UNUSUAL_HOUR": "Transaction occurred during unusual hours (before 6 AM or after 10 PM).",
        "PREVIOUSLY_FLAGGED": "Transaction was previously flagged by upstream systems.",
    }

    ATTACK_DESCRIPTIONS = {
        "SMURFING": "Transaction structure suggests smurfing - breaking large amounts into smaller deposits below reporting thresholds.",
        "LAYERING": "Funds appear to be layered through multiple accounts to obscure origin.",
        "VELOCITY": "Transaction timing indicates rapid-fire pattern inconsistent with normal behavior.",
        "ROUND_TRIPPING": "Funds appear to be round-tripping through different channels to create illusion of legitimate activity.",
        "GEOGRAPHIC": "Transaction involves cross-border movement to/from high-risk jurisdictions.",
    }

    def __init__(self):
        self.engine = get_engine()
        self._ensure_table()
        logger.info("ExplainabilityGenerator initialized")

    def _ensure_table(self):
        """Create explanations table if it doesn't exist."""
        with self.engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS explanations (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    transaction_id INT NOT NULL UNIQUE,
                    risk_score FLOAT NOT NULL,
                    rule_explanations TEXT,
                    ml_explanations TEXT,
                    attack_explanation TEXT,
                    final_narrative TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """))
            conn.commit()
        logger.info("Explanations table ensured")

    def generate_for_transaction(self, transaction_id: int) -> dict:
        """
        Query transaction details and build explanation dict.
        Stores explanation in MySQL.

        Args:
            transaction_id: The transaction to explain.

        Returns:
            Explanation dictionary.
        """
        logger.info(f"Generating explanation for transaction {transaction_id}")

        query = """
            SELECT transaction_id, timestamp, account_id, amount, merchant_id,
                   is_suspicious, attack_strategy, risk_score, triggered_rules,
                   ml_score
            FROM transactions
            WHERE transaction_id = :txn_id
        """
        df = pd.read_sql(query, self.engine, params={"txn_id": transaction_id})

        if df.empty:
            logger.warning(f"Transaction {transaction_id} not found")
            return {}

        txn = df.iloc[0]

        rule_exps = self._build_rule_explanations(txn)
        ml_exp = self._build_ml_explanation(txn)
        attack_exp = self._build_attack_explanation(txn)
        narrative = self._build_narrative(txn, rule_exps, ml_exp, attack_exp)

        explanation = {
            "transaction_id": int(txn["transaction_id"]),
            "risk_score": float(txn["risk_score"]) if pd.notna(txn["risk_score"]) else 0,
            "rule_explanations": rule_exps,
            "ml_explanations": ml_exp,
            "attack_explanation": attack_exp,
            "final_narrative": narrative,
        }

        self._store_explanation(explanation)
        return explanation

    def _build_rule_explanations(self, txn) -> list:
        """Build list of rule explanations from triggered_rules."""
        triggered = txn.get("triggered_rules")
        if pd.isna(triggered) or not triggered:
            return []

        rules = str(triggered).split("|")
        explanations = []
        for rule in rules:
            rule = rule.strip()
            if rule in self.RULE_DESCRIPTIONS:
                explanations.append({
                    "rule": rule,
                    "description": self.RULE_DESCRIPTIONS[rule],
                })
            else:
                explanations.append({
                    "rule": rule,
                    "description": f"Rule triggered: {rule}",
                })
        return explanations

    def _build_ml_explanation(self, txn) -> dict:
        """Build ML score explanation."""
        ml_score = txn.get("ml_score")
        if pd.isna(ml_score):
            return {"score": 0, "confidence": "low", "note": "ML model not applied"}

        ml_score = float(ml_score)
        if ml_score > 0.7:
            confidence = "high"
        elif ml_score > 0.4:
            confidence = "medium"
        else:
            confidence = "low"

        return {
            "score": round(ml_score, 4),
            "confidence": confidence,
            "note": f"ML model predicts {ml_score*100:.1f}% fraud probability",
        }

    def _build_attack_explanation(self, txn) -> str:
        """Build attack strategy explanation."""
        strategy = txn.get("attack_strategy")
        if pd.isna(strategy) or not strategy:
            return None
        return self.ATTACK_DESCRIPTIONS.get(str(strategy), f"Attack strategy: {strategy}")

    def _build_narrative(self, txn, rule_exps, ml_exp, attack_exp) -> str:
        """Build a human-readable narrative summary."""
        risk = float(txn["risk_score"]) if pd.notna(txn["risk_score"]) else 0
        amount = float(txn["amount"]) if pd.notna(txn["amount"]) else 0
        is_suspicious = txn.get("is_suspicious", False)

        parts = []
        parts.append(f"Transaction #{int(txn['transaction_id'])} for ${amount:,.2f} was assessed with a risk score of {risk:.1f}/100.")

        if is_suspicious:
            parts.append("This transaction has been FLAGGED as suspicious.")
        else:
            parts.append("This transaction is classified as normal.")

        if rule_exps:
            rule_names = [r["rule"] for r in rule_exps]
            parts.append(f"Rule-based analysis triggered: {', '.join(rule_names)}.")

        if ml_exp and ml_exp.get("score", 0) > 0:
            parts.append(f"ML model confidence: {ml_exp['score']*100:.1f}%.")

        if attack_exp:
            parts.append(f"Attack pattern detected: {attack_exp}")

        return " ".join(parts)

    def _store_explanation(self, explanation: dict):
        """Store explanation in the explanations table."""
        with self.engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO explanations
                    (transaction_id, risk_score, rule_explanations, ml_explanations,
                     attack_explanation, final_narrative)
                VALUES
                    (:txn_id, :risk_score, :rule_exps, :ml_exps, :attack_exp, :narrative)
                ON DUPLICATE KEY UPDATE
                    risk_score = :risk_score,
                    rule_explanations = :rule_exps,
                    ml_explanations = :ml_exps,
                    attack_explanation = :attack_exp,
                    final_narrative = :narrative
            """), {
                "txn_id": explanation["transaction_id"],
                "risk_score": explanation["risk_score"],
                "rule_exps": json.dumps(explanation["rule_explanations"]),
                "ml_exps": json.dumps(explanation["ml_explanations"]),
                "attack_exp": explanation["attack_explanation"],
                "narrative": explanation["final_narrative"],
            })
            conn.commit()
        logger.info(f"Explanation stored for transaction {explanation['transaction_id']}")

    def get_explanation(self, transaction_id: int) -> dict:
        """
        Retrieve explanation by transaction_id.

        Args:
            transaction_id: The transaction to retrieve.

        Returns:
            Explanation dictionary or empty dict if not found.
        """
        query = """
            SELECT transaction_id, risk_score, rule_explanations, ml_explanations,
                   attack_explanation, final_narrative, created_at
            FROM explanations
            WHERE transaction_id = :txn_id
        """
        df = pd.read_sql(query, self.engine, params={"txn_id": transaction_id})

        if df.empty:
            return {}

        row = df.iloc[0]
        return {
            "transaction_id": int(row["transaction_id"]),
            "risk_score": float(row["risk_score"]),
            "rule_explanations": json.loads(row["rule_explanations"]) if row["rule_explanations"] else [],
            "ml_explanations": json.loads(row["ml_explanations"]) if row["ml_explanations"] else {},
            "attack_explanation": row["attack_explanation"],
            "final_narrative": row["final_narrative"],
            "created_at": str(row["created_at"]),
        }


if __name__ == "__main__":
    gen = ExplainabilityGenerator()
    txn_id = 1
    explanation = gen.generate_for_transaction(txn_id)
    print(f"\nExplanation for transaction {txn_id}:")
    print(f"Risk Score: {explanation.get('risk_score', 'N/A')}")
    print(f"Narrative: {explanation.get('final_narrative', 'N/A')}")
