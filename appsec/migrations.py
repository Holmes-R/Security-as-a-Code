"""Ordered, checksummed forward migrations, including adoption of verified M1–M5 schemas."""

from pathlib import Path

from .core import InputError, digest

ROOT = Path(__file__).parent / "migrations"


def upgrade(conn):
    with conn.transaction():
        conn.execute("SET LOCAL lock_timeout='5s'")
        conn.execute("SELECT pg_advisory_xact_lock(7823452)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS appsec_schema_versions(version integer PRIMARY KEY)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS appsec_migration_checksums(version integer PRIMARY KEY,sha256 text NOT NULL)"
        )
        for path in sorted(ROOT.glob("[0-9][0-9][0-9]_*.sql")):
            version = int(path.name[:3])
            data = path.read_bytes()
            checksum = digest(data)
            row = conn.execute(
                "SELECT sha256 FROM appsec_migration_checksums WHERE version=%s",
                (version,),
            ).fetchone()
            if row:
                if row[0] != checksum:
                    raise InputError(
                        "migration checksum mismatch; restore original migration"
                    )
                continue
            applied = conn.execute(
                "SELECT 1 FROM appsec_schema_versions WHERE version=%s", (version,)
            ).fetchone()
            if not applied:
                conn.execute(data.decode())
            conn.execute(
                "INSERT INTO appsec_migration_checksums VALUES (%s,%s)",
                (version, checksum),
            )


def verify(conn):
    rows = dict(
        conn.execute("SELECT version,sha256 FROM appsec_migration_checksums").fetchall()
    )
    expected = {
        int(p.name[:3]): digest(p.read_bytes())
        for p in ROOT.glob("[0-9][0-9][0-9]_*.sql")
    }
    if rows != expected:
        raise InputError("database migration required or checksum mismatch")
