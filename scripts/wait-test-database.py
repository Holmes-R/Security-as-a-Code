"""Wait for the same TCP database connection used by disposable tests."""
import os
import time

import psycopg


def wait(dsn, attempts=30):
    for attempt in range(attempts):
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                conn.execute("SELECT 1").fetchone()
            return
        except psycopg.OperationalError:
            if attempt + 1 == attempts:
                raise SystemExit("Disposable PostgreSQL TCP readiness failed") from None
            time.sleep(1)


if __name__ == "__main__":
    wait(os.environ["APPSEC_TEST_DATABASE_URL"])
