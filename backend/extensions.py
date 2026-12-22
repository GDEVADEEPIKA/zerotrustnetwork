"""Database session management and sliding-window rate limiter."""

from collections import defaultdict, deque
from contextlib import contextmanager
import threading
import time
from typing import Dict, Tuple

from sqlalchemy import create_engine, event, inspect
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


def create_all_tables():
    """Create all ORM-mapped tables."""
    import backend.models  # noqa: F401
    if _engine is None:
        raise RuntimeError("Database engine not initialized.")
    inspector = inspect(_engine)
    if inspector.has_table("users"):
        columns = {c["name"] for c in inspector.get_columns("users")}
        if "trust_score" not in columns:
            raise RuntimeError(
                "Your database is from the old version. Delete backend/ztna_dev.db, "
                "then run: python -m backend.seed"
            )
    Base.metadata.create_all(bind=_engine)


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
