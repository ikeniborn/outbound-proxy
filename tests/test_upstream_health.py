"""Verify hourly measurements separately from operator and failover checks."""

import socket
import subprocess
from types import SimpleNamespace

from test_native_tls import Target, Upstream, issue_certificate, serving
from test_store import URI, operations

from outbound_proxy import health


def test_authenticated_connect_and_rejection(tmp_path, monkeypatch):
    cert, key = issue_certificate(tmp_path, "upstream", ["localhost", "example.com"])
    monkeypatch.setattr(health, "ping", lambda host: "timeout")
    with serving(Target, cert, key) as target, serving(Upstream, cert, key, target.server_address) as proxy:
        uri = f"https://fixture:fixture-pass@localhost:{proxy.server_address[1]}"
        ok = health.measure(uri, cert)
        assert ok["connect"] >= 0 and ok["tcp"] >= 0 and ok["icmp"] == "timeout"
        rejected = health.measure(uri.replace("fixture-pass", "wrong"), cert)
        assert rejected["connect"] == "failed" and rejected["tcp"] >= 0
        mismatch = health.measure(uri.replace("localhost", "127.0.0.1"), cert)
        assert mismatch["connect"] == "failed"
        assert [authorized for _, authorized in proxy.observations] == [True, False]
        assert "fixture" not in repr([ok, rejected, mismatch])


def test_tcp_timeout_preserves_icmp(monkeypatch):
    def timeout(*args, **kwargs):
        raise socket.timeout()

    monkeypatch.setattr(health, "dial", timeout)
    monkeypatch.setattr(health, "ping", lambda host: 7.1)
    assert health.measure(URI, None) == {"tcp": "timeout", "connect": "failed", "icmp": 7.1}


def test_ping_results(monkeypatch):
    def run(*args, **kwargs):
        return SimpleNamespace(stdout=b"64 bytes from localhost: time=0.052 ms", returncode=0)

    monkeypatch.setattr(subprocess, "run", run)
    assert health.ping("localhost") == 0.052

    def blocked(*args, **kwargs):
        raise PermissionError()

    monkeypatch.setattr(subprocess, "run", blocked)
    assert health.ping("localhost") is None


def test_hourly_monitor_preserves_state_and_invalidates_changed_credentials(tmp_path, monkeypatch):
    ops = operations(tmp_path)
    ops.native.host = SimpleNamespace(ca=None)
    ops.run("add", "first", URI)
    ops.run("use", "first")
    before = ops.run("status")
    calls = []
    clock = [100]
    monkeypatch.setattr(health, "monotonic", lambda: clock[0])

    def measure(uri, ca):
        assert not getattr(ops._local, "locked", False)
        calls.append(uri)
        return {"connect": len(calls), "tcp": 2, "icmp": None}

    monkeypatch.setattr(health, "measure", measure)
    monitor = health.Monitor(ops)
    assert monitor.snapshot()[0]["health"] is None
    monitor.check_due()
    clock[0] += 3599
    monitor.check_due()
    assert calls == [URI]
    monitor.check_due(force=True)
    assert calls == [URI, URI]
    clock[0] += 1
    monitor.check_due()
    assert calls == [URI, URI, URI]
    assert monitor.snapshot()[0]["health"]["connect"] == 3
    assert "secret" not in repr(monitor.snapshot())
    assert ops.run("status") == before
    ops.run("update", "first", URI.replace("secret", "updated"))
    assert monitor.snapshot()[0]["health"] is None
    monitor.check_due()
    assert monitor.snapshot()[0]["health"]["connect"] == 4


def test_connect_timeout_keeps_tcp_result(tmp_path, monkeypatch):
    cert, key = issue_certificate(tmp_path, "upstream", ["localhost"])

    def timeout(*args):
        raise socket.timeout()

    monkeypatch.setattr(health, "connect", timeout)
    monkeypatch.setattr(health, "ping", lambda host: None)
    with serving(Upstream, cert, key) as proxy:
        result = health.measure(f"https://fixture:fixture-pass@localhost:{proxy.server_address[1]}", cert)
        assert result["connect"] == "timeout" and result["tcp"] >= 0
