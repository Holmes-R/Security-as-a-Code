"""Bounded, fork-aware PostgreSQL pool with explicit commit/rollback on every checkout."""

import os
import threading
import time
from contextlib import contextmanager

from psycopg import Error

from .config import current_settings
from .history import connect


class PoolTimeout(Exception):
    pass


class Pool:
    def __init__(
        self, dsn, size=8, timeout=5, statement_timeout_ms=30000, factory=connect
    ):
        self.dsn = dsn
        self.size = size
        self.timeout = timeout
        self.statement_timeout_ms = statement_timeout_ms
        self.factory = factory
        self.condition = threading.Condition()
        self.idle = []
        self.total = 0
        self.closed = False

    def acquire(self):
        end = time.monotonic() + self.timeout
        with self.condition:
            while True:
                if self.closed:
                    raise PoolTimeout("pool closed")
                if self.idle:
                    return self.idle.pop()
                if self.total < self.size:
                    self.total += 1
                    break
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise PoolTimeout("database pool exhausted")
                self.condition.wait(remaining)
        conn = None
        try:
            conn = self.factory(self.dsn)
            conn.execute(
                "SELECT set_config('statement_timeout',%s,false),set_config('lock_timeout',%s,false),set_config('idle_in_transaction_session_timeout',%s,false)",
                (str(self.statement_timeout_ms), "5000", "240000"),
            )
            conn.commit()
            return conn
        except BaseException:
            if conn is not None:
                conn.close()
            with self.condition:
                self.total -= 1
                self.condition.notify()
            raise

    def release(self, conn):
        with self.condition:
            if self.closed or conn.closed:
                conn.close()
                self.total -= 1
            else:
                self.idle.append(conn)
            self.condition.notify()

    @contextmanager
    def connection(self):
        conn = self.acquire()
        try:
            conn.execute("SELECT 1")
            yield conn
            conn.commit()
        except BaseException:
            try:
                conn.rollback()
            except (Error, OSError):
                conn.close()
            raise
        finally:
            self.release(conn)

    def close(self):
        with self.condition:
            self.closed = True
            for conn in self.idle:
                conn.close()
                self.total -= 1
            self.idle = []
            self.condition.notify_all()


_pools = {}
_guard = threading.Lock()


@contextmanager
def connection(dsn):
    cfg = current_settings()
    key = (os.getpid(), dsn, cfg.pool_size, cfg.pool_timeout, cfg.statement_timeout_ms)
    with _guard:
        if key not in _pools:
            _pools[key] = Pool(
                dsn, cfg.pool_size, cfg.pool_timeout, cfg.statement_timeout_ms
            )
        pool = _pools[key]
    from .telemetry import span
    with span('database.transaction'), pool.connection() as conn:
        yield conn


def close_pools():
    with _guard:
        for pool in _pools.values():
            pool.close()
        _pools.clear()
