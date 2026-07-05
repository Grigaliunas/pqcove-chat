from __future__ import annotations

from pqcchat.network.local_address import suggest_local_ip
from pqcchat.shell.interactive import CLIENT_PORT, NODE_PORT, lazy_counterparty_name, lazy_role_port


def test_lazy_counterparty_name() -> None:
    assert lazy_counterparty_name("alice") == "Bob"
    assert lazy_counterparty_name("Bob") == "Alice"


def test_lazy_role_port() -> None:
    assert lazy_role_port("node") == NODE_PORT == 7443
    assert lazy_role_port("client") == CLIENT_PORT == 7444


def test_suggest_local_ip_returns_string() -> None:
    assert suggest_local_ip()
