"""
Red Team Playbook - Adversarial attack simulation for AML evasion.
"""
import os
import sys
import random
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import ATTACK_STRATEGIES, RANDOM_STATE
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)


class RedTeamPlaybook:
    """
    Manages adversarial attack strategies against AML detection.
    Maintains state in MySQL and modifies transactions directly.
    """

    def __init__(self):
        self.engine = get_engine()
        random.seed(RANDOM_STATE)
        np.random.seed(RANDOM_STATE)
        self._create_state_tables()
        self._ensure_current_strategy()
        logger.info("RedTeamPlaybook initialized")

    def _create_state_tables(self):
        """Create red_team_state and red_team_log tables if they don't exist."""
        with self.engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS red_team_state (
                    id INT PRIMARY KEY DEFAULT 1,
                    current_strategy VARCHAR(50) NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS red_team_log (
                    log_id INT AUTO_INCREMENT PRIMARY KEY,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    from_strategy VARCHAR(50),
                    to_strategy VARCHAR(50) NOT NULL
                )
            """))
            conn.commit()
        logger.info("Red team state tables ensured")

    def _ensure_current_strategy(self):
        """Initialize current strategy if red_team_state is empty."""
        with self.engine.connect() as conn:
            count = conn.execute(text("SELECT COUNT(*) FROM red_team_state")).scalar()
            if count == 0:
                strategy = ATTACK_STRATEGIES[0]
                conn.execute(text(
                    "INSERT INTO red_team_state (id, current_strategy, updated_at) VALUES (1, :s, NOW())"
                ), {"s": strategy})
                conn.commit()
                logger.info(f"Initialized red_team_state with strategy: {strategy}")

    def get_current_strategy(self):
        """Return the current attack strategy name."""
        with self.engine.connect() as conn:
            row = conn.execute(text("SELECT current_strategy FROM red_team_state WHERE id=1")).fetchone()
        return row[0] if row else ATTACK_STRATEGIES[0]

    def switch_strategy(self):
        """Advance to the next attack strategy and log the switch."""
        current = self.get_current_strategy()
        idx = ATTACK_STRATEGIES.index(current)
        next_strategy = ATTACK_STRATEGIES[(idx + 1) % len(ATTACK_STRATEGIES)]

        with self.engine.connect() as conn:
            conn.execute(text(
                "UPDATE red_team_state SET current_strategy=:s, updated_at=NOW() WHERE id=1"
            ), {"s": next_strategy})
            conn.execute(text(
                "INSERT INTO red_team_log (from_strategy, to_strategy) VALUES (:f, :t)"
            ), {"f": current, "t": next_strategy})
            conn.commit()

        logger.info(f"Strategy switched: {current} -> {next_strategy}")
        return next_strategy

    def apply_attack(self, batch_df: pd.DataFrame) -> pd.DataFrame:
        """
        Apply the current attack strategy to suspicious transactions.
        Updates the transactions table directly.

        Args:
            batch_df: DataFrame with transaction_id and is_suspicious columns.

        Returns:
            Updated DataFrame with attack modifications.
        """
        strategy = self.get_current_strategy()
        logger.info(f"Applying attack strategy: {strategy}")

        suspicious = batch_df[batch_df["is_suspicious"] == 1].copy()
        if suspicious.empty:
            logger.info("No suspicious transactions to attack")
            return batch_df

        updates = []
        for _, row in suspicious.iterrows():
            txn_id = int(row["transaction_id"])
            update = self._apply_strategy(strategy, row)
            update["transaction_id"] = txn_id
            updates.append(update)

        with self.engine.connect() as conn:
            for u in updates:
                conn.execute(text("""
                    UPDATE transactions
                    SET attack_strategy = :strategy,
                        amount = :amount,
                        timestamp = :timestamp,
                        merchant_id = :merchant_id,
                        is_suspicious = 1,
                        risk_score = :risk_score,
                        triggered_rules = :triggered_rules
                    WHERE transaction_id = :transaction_id
                """), u)
            conn.commit()

        logger.info(f"Applied {strategy} to {len(updates)} transactions")
        return batch_df

    def _apply_strategy(self, strategy: str, row) -> dict:
        """Compute field modifications for a given strategy."""
        base = {
            "strategy": strategy,
            "amount": float(row.get("amount", 1000)),
            "timestamp": row.get("timestamp", datetime.now()),
            "merchant_id": int(row.get("merchant_id", 1)) if pd.notna(row.get("merchant_id")) else 1,
            "risk_score": 0.9,
            "triggered_rules": None,
        }

        if strategy == "SMURFING":
            base["amount"] = round(base["amount"] * 0.1, 2)
            base["triggered_rules"] = "SMURFING: structuring below threshold"

        elif strategy == "LAYERING":
            base["merchant_id"] = self._random_merchant_id()
            base["risk_score"] = 0.85
            base["triggered_rules"] = "LAYERING: layered through high-risk merchant"

        elif strategy == "VELOCITY":
            offset = timedelta(seconds=random.randint(1, 30))
            base["timestamp"] = base["timestamp"] - offset if isinstance(base["timestamp"], datetime) else datetime.now() - offset
            base["amount"] = round(base["amount"] * random.uniform(0.5, 1.5), 2)
            base["triggered_rules"] = "VELOCITY: rapid-fire transaction pattern"

        elif strategy == "ROUND_TRIPPING":
            base["amount"] = round(base["amount"] * random.uniform(0.95, 1.05), 2)
            base["merchant_id"] = self._random_merchant_id()
            base["triggered_rules"] = "ROUND_TRIPPING: funds returned through different channel"

        elif strategy == "GEOGRAPHIC":
            base["merchant_id"] = self._random_merchant_id()
            base["amount"] = round(base["amount"] * random.uniform(1.5, 3.0), 2)
            base["triggered_rules"] = "GEOGRAPHIC: cross-border high-risk jurisdiction"

        return base

    def _random_merchant_id(self):
        """Get a random merchant_id from the merchants table."""
        with self.engine.connect() as conn:
            result = conn.execute(text("SELECT merchant_id FROM merchants ORDER BY RAND() LIMIT 1")).fetchone()
        return result[0] if result else 1
