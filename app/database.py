"""Database engine, sessions, health checks, and schema initialization."""

from contextlib import contextmanager
from pathlib import Path
from typing import Generator

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.config import settings

_connect_args: dict = {}
if settings.DATABASE_URL.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}

_engine_kwargs: dict = {"pool_pre_ping": True}
if settings.DATABASE_URL.startswith("postgresql"):
    _engine_kwargs.update(
        {
            "pool_size": 10,
            "max_overflow": 20,
            "pool_timeout": 30,
            "pool_recycle": 1800,
        }
    )

engine = create_engine(settings.DATABASE_URL, connect_args=_connect_args, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


@contextmanager
def get_db_session() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_health() -> bool:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def migrate_security_columns() -> None:
    """Backward-compatible development repair for databases predating Alembic."""
    if not inspect(engine).has_table("users"):
        return

    columns = {column["name"] for column in inspect(engine).get_columns("users")}
    is_postgres = engine.dialect.name == "postgresql"
    timestamp_type = "TIMESTAMP WITH TIME ZONE" if is_postgres else "DATETIME"
    false_literal = "FALSE" if is_postgres else "0"
    statements = []
    if "failed_login_attempts" not in columns:
        statements.append("ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0")
    if "locked_until" not in columns:
        statements.append(f"ALTER TABLE users ADD COLUMN locked_until {timestamp_type} NULL")
    if "is_mfa_enabled" not in columns:
        statements.append(f"ALTER TABLE users ADD COLUMN is_mfa_enabled BOOLEAN NOT NULL DEFAULT {false_literal}")
    if "updated_at" not in columns:
        statements.append(f"ALTER TABLE users ADD COLUMN updated_at {timestamp_type} NULL")
    if "tokens_valid_after" not in columns:
        statements.append(f"ALTER TABLE users ADD COLUMN tokens_valid_after {timestamp_type} NULL")

    if statements:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
            if "updated_at" not in columns:
                connection.execute(text("UPDATE users SET updated_at = CURRENT_TIMESTAMP WHERE updated_at IS NULL"))


def run_production_migrations() -> None:
    root = Path(__file__).resolve().parents[1]
    alembic_config = Config(str(root / "alembic.ini"))
    alembic_config.set_main_option("script_location", str(root / "migrations"))
    alembic_config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)
    command.upgrade(alembic_config, "head")


def migrate_legacy_secrets() -> None:
    """Encrypt legacy plaintext MFA secrets before the app serves requests.

    ``decrypt_secret`` rejects unencrypted values, so an existing database that
    still stores plaintext secrets must be migrated during startup. The
    migration is idempotent and transactional: on failure nothing is committed
    and startup aborts (fail closed) so operators can fix the root cause.
    """
    # Imported lazily to avoid a circular import (crypto -> models -> database).
    from app.crypto import migrate_legacy_mfa_secrets

    db = SessionLocal()
    try:
        migrate_legacy_mfa_secrets(db)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_database() -> None:
    """Use reviewed Alembic migrations in production; preserve local dev compatibility."""
    if settings.ENVIRONMENT.lower() in {"production", "prod"}:
        run_production_migrations()
    else:
        Base.metadata.create_all(bind=engine)
        migrate_security_columns()

    # Migrate legacy plaintext MFA material after the schema exists and before
    # the application starts accepting requests.
    migrate_legacy_secrets()
