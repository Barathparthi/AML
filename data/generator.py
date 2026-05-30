"""
Synthetic Data Generator for AML Platform.
Generates accounts, merchants, and transactions directly in MySQL.
"""
import os
import sys
import random
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from sqlalchemy import text, Column, Integer, String, Float, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.orm import declarative_base, sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import ATTACK_STRATEGIES, RANDOM_STATE
from utils.db_utils import get_engine

logger = logging.getLogger(__name__)
Base = declarative_base()

COUNTRIES = [
    "US", "UK", "Germany", "France", "Japan", "China", "India",
    "Brazil", "Nigeria", "UAE", "Switzerland", "Singapore", "Panama",
    "Cayman Islands", "Luxembourg", "Ireland", "Netherlands", "Canada",
    "Australia", "South Korea",
]

MERCHANT_CATEGORIES = [
    "Retail", "Electronics", "Jewelry", "Real Estate", "Casino",
    "Money Transfer", "Crypto Exchange", "Travel", "Luxury Goods",
    "Automotive", "Healthcare", "Education", "Food & Beverage",
    "Gas Station", "Convenience Store", "Online Marketplace",
]

RISK_TIERS = ["low", "medium", "high"]


class SyntheticDataGenerator:
    """
    Generates synthetic AML training data directly in MySQL.
    Tables: accounts, merchants, transactions.
    """

    def __init__(self, auto_create: bool = True):
        self.engine = get_engine()
        self._Session = sessionmaker(bind=self.engine)
        random.seed(RANDOM_STATE)
        np.random.seed(RANDOM_STATE)
        logger.info("SyntheticDataGenerator initialized")
        if auto_create:
            self.create_tables()

    def create_tables(self):
        """Create accounts, merchants, and transactions tables. Drops if exist."""
        logger.info("Creating database tables")

        with self.engine.connect() as conn:
            conn.execute(text("DROP TABLE IF EXISTS transactions"))
            conn.execute(text("DROP TABLE IF EXISTS merchants"))
            conn.execute(text("DROP TABLE IF EXISTS accounts"))
            conn.commit()

        DDL = [
            """
            CREATE TABLE accounts (
                account_id INT AUTO_INCREMENT PRIMARY KEY,
                customer_id VARCHAR(50) NOT NULL,
                country VARCHAR(50) NOT NULL,
                avg_transaction FLOAT DEFAULT 0,
                velocity_limit FLOAT DEFAULT 10000,
                created_date DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE merchants (
                merchant_id INT AUTO_INCREMENT PRIMARY KEY,
                category VARCHAR(100) NOT NULL,
                country VARCHAR(50) NOT NULL,
                risk_tier VARCHAR(20) NOT NULL DEFAULT 'low'
            )
            """,
            """
            CREATE TABLE transactions (
                transaction_id INT AUTO_INCREMENT PRIMARY KEY,
                timestamp DATETIME NOT NULL,
                account_id INT NOT NULL,
                amount FLOAT NOT NULL,
                merchant_id INT,
                is_suspicious BOOLEAN DEFAULT FALSE,
                attack_strategy VARCHAR(50),
                risk_score FLOAT DEFAULT 0,
                triggered_rules TEXT,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id),
                FOREIGN KEY (merchant_id) REFERENCES merchants(merchant_id)
            )
            """,
        ]

        with self.engine.connect() as conn:
            for ddl in DDL:
                conn.execute(text(ddl))
            conn.commit()

        logger.info("Tables created: accounts, merchants, transactions")

    def generate_accounts(self, n: int = 5000):
        """Insert n random accounts into accounts table."""
        logger.info(f"Generating {n} accounts")

        customers = [f"CUST-{i:06d}" for i in range(1, n + 1)]
        countries = np.random.choice(COUNTRIES, size=n).tolist()
        avg_txns = np.random.lognormal(mean=6, sigma=1.5, size=n).round(2).tolist()
        vel_limits = np.random.choice([5000, 10000, 25000, 50000, 100000], size=n).tolist()
        base_date = datetime(2020, 1, 1)
        dates = [base_date + timedelta(days=random.randint(0, 1500)) for _ in range(n)]

        rows = [
            {"customer_id": customers[i], "country": countries[i],
             "avg_transaction": avg_txns[i], "velocity_limit": vel_limits[i],
             "created_date": dates[i]}
            for i in range(n)
        ]

        df = pd.DataFrame(rows)
        df.to_sql("accounts", self.engine, if_exists="append", index=False, chunksize=1000)
        logger.info(f"Inserted {n} accounts")

    def generate_merchants(self, n: int = 200):
        """Insert n merchants into merchants table."""
        logger.info(f"Generating {n} merchants")

        categories = np.random.choice(MERCHANT_CATEGORIES, size=n).tolist()
        countries = np.random.choice(COUNTRIES, size=n).tolist()
        risk_tiers = np.random.choice(RISK_TIERS, size=n, p=[0.5, 0.3, 0.2]).tolist()

        rows = [
            {"category": categories[i], "country": countries[i], "risk_tier": risk_tiers[i]}
            for i in range(n)
        ]

        df = pd.DataFrame(rows)
        df.to_sql("merchants", self.engine, if_exists="append", index=False)
        logger.info(f"Inserted {n} merchants")

    def generate_normal_transaction(self):
        """Create and insert one legitimate transaction. Returns the row dict."""
        with self.engine.connect() as conn:
            max_id = conn.execute(text("SELECT MAX(account_id) FROM accounts")).scalar() or 5000
            max_mid = conn.execute(text("SELECT MAX(merchant_id) FROM merchants")).scalar() or 200

        account_id = random.randint(1, max_id)
        merchant_id = random.randint(1, max_mid)
        amount = round(np.random.lognormal(mean=4, sigma=1.5), 2)
        amount = max(1.0, min(amount, 50000))
        timestamp = datetime.now() - timedelta(seconds=random.randint(0, 86400))

        row = {
            "timestamp": timestamp,
            "account_id": account_id,
            "amount": amount,
            "merchant_id": merchant_id,
            "is_suspicious": False,
            "attack_strategy": None,
            "risk_score": round(random.uniform(0, 0.3), 4),
            "triggered_rules": None,
        }

        with self.engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO transactions (timestamp, account_id, amount, merchant_id,
                    is_suspicious, attack_strategy, risk_score, triggered_rules)
                VALUES (:timestamp, :account_id, :amount, :merchant_id,
                    :is_suspicious, :attack_strategy, :risk_score, :triggered_rules)
            """), row)
            conn.commit()

        return row

    def generate_suspicious_base(self):
        """Create and insert one suspicious transaction (is_suspicious=1, attack_strategy=NULL)."""
        with self.engine.connect() as conn:
            max_id = conn.execute(text("SELECT MAX(account_id) FROM accounts")).scalar() or 5000
            max_mid = conn.execute(text("SELECT MAX(merchant_id) FROM merchants")).scalar() or 200

        account_id = random.randint(1, max_id)
        merchant_id = random.randint(1, max_mid)
        amount = round(np.random.lognormal(mean=7, sigma=2), 2)
        amount = max(100.0, min(amount, 500000))
        timestamp = datetime.now() - timedelta(seconds=random.randint(0, 86400))

        row = {
            "timestamp": timestamp,
            "account_id": account_id,
            "amount": amount,
            "merchant_id": merchant_id,
            "is_suspicious": True,
            "attack_strategy": None,
            "risk_score": round(random.uniform(0.5, 1.0), 4),
            "triggered_rules": None,
        }

        with self.engine.connect() as conn:
            conn.execute(text("""
                INSERT INTO transactions (timestamp, account_id, amount, merchant_id,
                    is_suspicious, attack_strategy, risk_score, triggered_rules)
                VALUES (:timestamp, :account_id, :amount, :merchant_id,
                    :is_suspicious, :attack_strategy, :risk_score, :triggered_rules)
            """), row)
            conn.commit()

        return row

    def generate_batch(self, batch_size: int = 10000):
        """Insert a batch: 90% normal, 10% suspicious base transactions."""
        logger.info(f"Generating batch of {batch_size} transactions (90/10 split)")
        normal_count = int(batch_size * 0.9)
        suspicious_count = batch_size - normal_count

        rows = []
        for _ in range(normal_count):
            rows.append(self.generate_normal_transaction())
        for _ in range(suspicious_count):
            rows.append(self.generate_suspicious_base())

        logger.info(f"Batch inserted: {normal_count} normal, {suspicious_count} suspicious")
        return rows

    def get_batch(self, batch_size: int = 1000):
        """Query the latest batch_size transactions from transactions table."""
        logger.info(f"Fetching latest {batch_size} transactions")

        query = f"""
            SELECT transaction_id, timestamp, account_id, amount, merchant_id,
                   is_suspicious, attack_strategy, risk_score, triggered_rules
            FROM transactions
            ORDER BY transaction_id DESC
            LIMIT {batch_size}
        """
        df = pd.read_sql(query, self.engine)
        logger.info(f"Retrieved {len(df)} transactions")
        return df


if __name__ == "__main__":
    gen = SyntheticDataGenerator()
    gen.create_tables()
    gen.generate_accounts(5000)
    gen.generate_merchants(200)
    gen.generate_batch(10000)
    batch = gen.get_batch(100)
    print(f"Got {len(batch)} transactions")
    print(batch.head())
