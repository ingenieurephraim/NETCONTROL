"""Small, fail-closed PostgreSQL transaction boundary for tenant-scoped work.

This module is a foundation for the staged runtime migration. Existing NETCONTROL
stores remain SQLite until every module has been migrated and verified.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Any


def _require_database_url(database_url: str | None) -> str:
    value = (database_url or "").strip()
    if not value:
        raise RuntimeError("NETCONTROL_DATABASE_URL is required for PostgreSQL operations")
    if not value.startswith(("postgresql://", "postgres://")):
        raise ValueError("NETCONTROL_DATABASE_URL must be a PostgreSQL URL")
    return value


@contextmanager
def tenant_transaction(database_url: str | None, tenant_id: str) -> Iterator[Any]:
    """Open one transaction and set tenant context locally before yielding.

    The tenant ID must come from the authenticated server-side session, never
    from an untrusted request body or query parameter. SET LOCAL semantics are
    implemented with set_config(..., true), so context resets at transaction end.
    """
    url = _require_database_url(database_url)
    scope = (tenant_id or "").strip()
    if not scope:
        raise ValueError("A verified tenant_id is required for PostgreSQL operations")
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError("Install psycopg[binary]>=3.2,<4 for PostgreSQL operations") from exc

    with psycopg.connect(url) as connection:
        # psycopg's connection context commits on success and rolls back on error.
        connection.execute(
            "SELECT set_config('netcontrol.tenant_id', %s, true)", (scope,)
        )
        yield connection
