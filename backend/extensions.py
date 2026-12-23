"""Database session management and sliding-window rate limiter."""

from collections import defaultdict, deque
from contextlib import contextmanager
import threading
import time
from typing import Dict, Tuple

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import declarative_base, scoped_session, sessionmaker

Base = declarative_base()

_engine = None
SessionLocal = scoped_session(sessionmaker(autocommit=False, autoflush=False))


def init_engine(database_url: str):
    """Initialize SQLAlchemy engine and bind scoped session."""
    global _engine
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    _engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )

    if database_url.startswith("sqlite"):
        @event.listens_for(_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    SessionLocal.remove()
    SessionLocal.configure(bind=_engine)
    return _engine


def get_engine():
    return _engine


def _ensure_user_columns():
    """Add new approval/registration columns to existing DBs cleanly if missing."""
    if _engine is None:
        return
    insp = inspect(_engine)
    if "users" not in insp.get_table_names():
        return
    existing = {c["name"] for c in insp.get_columns("users")}
    ddl = {
        "full_name": "VARCHAR(120) NOT NULL DEFAULT ''",
        "requested_role_id": "INTEGER NULL",
        "status": "VARCHAR(20) NOT NULL DEFAULT 'APPROVED'",
        "registered_ip": "VARCHAR(64) NULL",
        "reviewed_by": "INTEGER NULL",
        "reviewed_at": "DATETIME NULL",
        "rejection_reason": "VARCHAR(500) NULL",
    }
    with _engine.begin() as conn:
        for col_name, col_type in ddl.items():
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {col_type}"))


def create_all_tables():
    """Create all ORM-mapped tables and apply lightweight column upgrades."""
    import backend.models  # noqa: F401
    if _engine is None:
        raise RuntimeError("Database engine not initialized.")
    Base.metadata.create_all(bind=_engine)
    _ensure_user_columns()


@contextmanager
def db_session():
    """Context manager yielding a SQLAlchemy session with commit/rollback safety."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter per bucket key."""

    def __init__(self):
        self._buckets: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def is_allowed(self, key: str, limit: int, window_seconds: int) -> Tuple[bool, int]:
        """Return (allowed, remaining_count) for the given key within window_seconds."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False, 0
            dq.append(now)
            return True, max(0, limit - len(dq))

    def reset(self):
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()
