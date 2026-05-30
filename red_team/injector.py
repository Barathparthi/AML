"""
Red Team Injector - Inject adversarial attacks into normal transactions.
"""
import os
import sys
import logging

import pandas as pd
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.db_utils import get_engine
from red_team.playbook import RedTeamPlaybook

logger = logging.getLogger(__name__)


def inject_attacks(batch_size: int = 1000):
    """
    Query normal transactions, apply red team attacks, update MySQL.

    Args:
        batch_size: Number of normal transactions to convert to suspicious.

    Returns:
        DataFrame of modified transactions.
    """
    engine = get_engine()
    playbook = RedTeamPlaybook()

    logger.info(f"Injecting attacks into {batch_size} normal transactions")

    query = f"""
        SELECT transaction_id, timestamp, account_id, amount, merchant_id,
               is_suspicious, attack_strategy, risk_score, triggered_rules
        FROM transactions
        WHERE is_suspicious = 0
        ORDER BY transaction_id DESC
        LIMIT {batch_size}
    """
    batch_df = pd.read_sql(query, engine)
    logger.info(f"Queried {len(batch_df)} normal transactions")

    if batch_df.empty:
        logger.warning("No normal transactions found to attack")
        return batch_df

    with engine.connect() as conn:
        ids = batch_df["transaction_id"].tolist()
        placeholders = ",".join([str(i) for i in ids])
        conn.execute(text(f"""
            UPDATE transactions
            SET is_suspicious = 1
            WHERE transaction_id IN ({placeholders})
        """))
        conn.commit()
    logger.info(f"Marked {len(ids)} transactions as suspicious")

    modified = playbook.apply_attack(batch_df)

    logger.info(f"Attack injection complete: {len(modified)} transactions modified")
    return modified


if __name__ == "__main__":
    df = inject_attacks(500)
    print(f"Injected attacks into {len(df)} transactions")
    strategy = RedTeamPlaybook().get_current_strategy()
    print(f"Current strategy: {strategy}")
