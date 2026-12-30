from __future__ import annotations

import sys
import types

import pytest

from netcontrol_host.postgres_runtime import tenant_transaction


def test_requires_postgres_url_before_importing_driver():
    with pytest.raises(RuntimeError, match="NETCONTROL_DATABASE_URL"):
        with tenant_transaction(None, "tenant-1"):
            pass
    with pytest.raises(ValueError, match="PostgreSQL URL"):
        with tenant_transaction("sqlite:///local.db", "tenant-1"):
            pass


def test_requires_verified_tenant_context():
    with pytest.raises(ValueError, match="verified tenant_id"):
        with tenant_transaction("postgresql://db.example/netcontrol", ""):
            pass


def test_sets_tenant_context_inside_transaction_and_closes_connection(monkeypatch):
    events = []

    class FakeConnection:
        def __enter__(self):
            events.append("connection_enter")
            return self

        def __exit__(self, exc_type, exc, tb):
            events.append("commit" if exc_type is None else "rollback")
            events.append("connection_exit")

        def execute(self, query, params):
            events.append((query, params))
            return self

    fake = types.SimpleNamespace(connect=lambda url: (events.append(("connect", url)) or FakeConnection()))
    monkeypatch.setitem(sys.modules, "psycopg", fake)

    with tenant_transaction("postgresql://db.example/netcontrol", "tenant-42") as conn:
        assert isinstance(conn, FakeConnection)
        events.append("work")

    assert events == [
        ("connect", "postgresql://db.example/netcontrol"),
        "connection_enter",
        ("SELECT set_config('netcontrol.tenant_id', %s, true)", ("tenant-42",)),
        "work",
        "commit",
        "connection_exit",
    ]


def test_rolls_back_on_exception(monkeypatch):
    events = []

    class FakeConnection:
        def __enter__(self): return self
        def __exit__(self, exc_type, exc, tb): events.append("rollback" if exc_type else "commit")
        def execute(self, query, params): events.append((query, params))

    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda url: FakeConnection()))
    with pytest.raises(RuntimeError, match="failure"):
        with tenant_transaction("postgresql://db.example/netcontrol", "tenant-1"):
            raise RuntimeError("failure")
    assert events[-1] == "rollback"
