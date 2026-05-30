"""
Database utilities for AML Platform
"""
import logging
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker, declarative_base

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import DATABASE_URL, DB_HOST, DB_USER, DB_PASSWORD, DB_NAME

logger = logging.getLogger(__name__)

# SQLAlchemy base for ORM models
Base = declarative_base()

# Global engine and session factory
_engine = None
_SessionFactory = None


def get_engine():
    """
    Returns a SQLAlchemy engine connected to the MySQL database.
    Creates the engine on first call (singleton pattern).
    """
    global _engine
    if _engine is None:
        try:
            _engine = create_engine(
                DATABASE_URL,
                pool_size=5,
                max_overflow=10,
                pool_recycle=3600,
                echo=False,
            )
            logger.info(f"Database engine created for {DB_HOST}/{DB_NAME}")
        except Exception as e:
            logger.error(f"Failed to create database engine: {e}")
            raise
    return _engine


def get_session():
    """
    Returns a new SQLAlchemy session.
    """
    global _SessionFactory
    if _SessionFactory is None:
        _SessionFactory = sessionmaker(bind=get_engine())
    return _SessionFactory()


def init_db():
    """
    Initialize database: create database if not exists and create all tables.
    Tables will be added incrementally in future phases.
    """
    engine = get_engine()

    # First, ensure the database exists
    try:
        # Connect without database to create it if needed
        temp_url = f"mysql+pymysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:3307/"
        temp_engine = create_engine(temp_url, echo=False)

        with temp_engine.connect() as conn:
            conn.execute(text(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}`"))
            conn.commit()
        temp_engine.dispose()
        logger.info(f"Database '{DB_NAME}' ensured to exist")
    except Exception as e:
        logger.warning(f"Could not verify database existence (may already exist): {e}")

    # Create all tables defined in Base
    try:
        Base.metadata.create_all(engine)
        logger.info("All tables created/verified successfully")
    except Exception as e:
        logger.error(f"Failed to create tables: {e}")
        raise

    return True


def test_connection():
    """
    Test database connectivity.
    Returns True if connection is successful, False otherwise.
    """
    try:
        engine = get_engine()
        with engine.connect() as conn:
            result = conn.execute(text("SELECT 1"))
            result.fetchone()
        logger.info("Database connection test passed")
        return True
    except Exception as e:
        logger.error(f"Database connection test failed: {e}")
        return False
