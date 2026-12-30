"""Optional real-PostgreSQL tests; set NETCONTROL_TEST_POSTGRES_URL to a disposable DB."""
from __future__ import annotations

import os
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pytest

psycopg = pytest.importorskip("psycopg")

DATABASE_URL = os.getenv("NETCONTROL_TEST_POSTGRES_URL", "").strip()
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="NETCONTROL_TEST_POSTGRES_URL is not configured")


def _schema_url(url: str, schema: str) -> str:
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query["options"] = f"-csearch_path={schema}"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


@pytest.fixture
def isolated_auth_db():
    schema = "nc_test_" + uuid.uuid4().hex
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute(f'CREATE SCHEMA "{schema}"')
    scoped_url = _schema_url(DATABASE_URL, schema)
    try:
        with psycopg.connect(scoped_url) as conn:
            conn.execute("""CREATE TABLE tenants (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE users (
                id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
                email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, seller_id TEXT)""")
            for table, column in (("tenants", "id"), ("users", "tenant_id")):
                conn.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
                conn.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
                conn.execute(
                    f"CREATE POLICY tenant_scope ON \"{table}\" "
                    f"USING ({column} = NULLIF(current_setting('netcontrol.tenant_id', true), '')) "
                    f"WITH CHECK ({column} = NULLIF(current_setting('netcontrol.tenant_id', true), ''))"
                )
        yield scoped_url
    finally:
        with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
            conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def test_real_postgres_rls_isolates_users_between_tenants(isolated_auth_db):
    from netcontrol_host.postgres_auth import PostgresAuthRepository

    repo = PostgresAuthRepository(isolated_auth_db)
    repo.create_tenant("tenant-a", "A", "2026-01-01")
    repo.create_tenant("tenant-b", "B", "2026-01-01")
    repo.create_user(tenant_id="tenant-a", user_id="user-a", email="a@example.test",
                     password_hash="hash-a", role="owner", created_at="2026-01-01")
    repo.create_user(tenant_id="tenant-b", user_id="user-b", email="b@example.test",
                     password_hash="hash-b", role="owner", created_at="2026-01-01")

    assert repo.get_user(tenant_id="tenant-a", user_id="user-a")["email"] == "a@example.test"
    assert repo.get_user(tenant_id="tenant-a", user_id="user-b") is None
    assert [row["id"] for row in repo.list_users(tenant_id="tenant-a")] == ["user-a"]


def test_real_postgres_rls_denies_queries_without_tenant_context(isolated_auth_db):
    with psycopg.connect(isolated_auth_db) as conn:
        assert conn.execute("SELECT id FROM tenants").fetchall() == []
