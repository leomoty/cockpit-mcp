"""End-to-end tests for cockpit_mcp against a real cockpit-ws.

Run by .github/workflows/ci.yml, which provisions cockpit-ws and a throwaway
user (see tests/ci_setup.sh) and sets:

    COCKPIT_URL=https://127.0.0.1:9090
    COCKPIT_USER=runner
    COCKPIT_PASSWORD=ci-password
    COCKPIT_TLS_INSECURE=1

The suite is skipped when COCKPIT_URL is not set, so a bare `pytest` on a
developer machine does nothing instead of failing.

What is NOT covered here, because CI cannot: `superuser` escalation (needs
interactive polkit) and `host=` (needs a second cockpit-managed machine).
"""

import asyncio
import functools
import http.server
import os
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

if not os.environ.get("COCKPIT_URL"):
    pytest.skip("COCKPIT_URL not set; these tests need a live cockpit-ws",
                allow_module_level=True)

import cockpit_mcp  # noqa: E402  (needs COCKPIT_* env at import time)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):  # keep pytest output clean
        pass


@pytest.fixture(scope="module")
def loopback_http_server(tmp_path_factory):
    """An HTTP server bound to 127.0.0.1 in the test process — the same
    machine cockpit-ws runs on, so cockpit_fetch_from_host reaches it the
    same way it would reach a loopback-only service."""
    docroot = tmp_path_factory.mktemp("www")
    (docroot / "hello.txt").write_text("hello from loopback\n")
    handler = functools.partial(_QuietHandler, directory=str(docroot))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _flat_values(v):
    if isinstance(v, (int, float)):
        return [v]
    if isinstance(v, list):
        return [x for item in v for x in _flat_values(item)]
    return []


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# cockpit_run
# ---------------------------------------------------------------------------

def test_run_captures_stdout_and_exit_status():
    r = cockpit_mcp.cockpit_run(["echo", "hello from ci"])
    assert r["problem"] is None
    assert r["exit_status"] == 0
    assert "hello from ci" in r["output"]


def test_run_reports_nonzero_exit_status():
    r = cockpit_mcp.cockpit_run(["sh", "-c", "echo oops; exit 3"])
    assert r["exit_status"] == 3
    assert "oops" in r["output"]


def test_run_sends_stdin():
    r = cockpit_mcp.cockpit_run(["cat"], stdin="piped-through-cockpit")
    assert r["exit_status"] == 0
    assert "piped-through-cockpit" in r["output"]


def test_run_is_argv_not_shell():
    # `;` must reach the program literally, not start a second command
    r = cockpit_mcp.cockpit_run(["echo", "a; touch /tmp/should-not-exist"])
    assert r["exit_status"] == 0
    assert "touch" in r["output"]


# ---------------------------------------------------------------------------
# cockpit_read_file
# ---------------------------------------------------------------------------

def test_read_file():
    r = cockpit_mcp.cockpit_read_file("/etc/hostname")
    assert r["problem"] is None
    assert r["content"].strip()


def test_read_file_missing_path_returns_no_content():
    # The bridge reports a missing file by closing the channel with no data
    # and no 'problem' field; the important part is that no content leaks.
    r = cockpit_mcp.cockpit_read_file("/nonexistent/for/cockpit-mcp-ci")
    assert r["content"] == ""


# ---------------------------------------------------------------------------
# cockpit_fetch_from_host
# ---------------------------------------------------------------------------

def test_fetch_from_host_reaches_loopback(loopback_http_server):
    port = loopback_http_server
    r = cockpit_mcp.cockpit_fetch_from_host(
        address="127.0.0.1", port=port, path="/hello.txt")
    assert r["problem"] is None
    assert r["status"] == 200
    assert "hello from loopback" in r["body"]


def test_fetch_from_host_404_is_a_response_not_a_problem(loopback_http_server):
    r = cockpit_mcp.cockpit_fetch_from_host(
        address="127.0.0.1", port=loopback_http_server, path="/nope")
    assert r["status"] == 404
    assert r["problem"] is None


# ---------------------------------------------------------------------------
# cockpit_metrics
# ---------------------------------------------------------------------------

def test_metrics_collects_samples():
    metrics = [
        {"name": "cpu.basic.user", "derive": "rate"},
        {"name": "memory.used"},
    ]
    r = cockpit_mcp.cockpit_metrics(metrics=metrics, interval_ms=200, samples=2)
    assert r["problem"] is None
    # The channel announces itself with a meta object (source/interval/
    # timestamp/metrics), which the client exposes separately; samples are
    # exactly the data frames requested.
    assert isinstance(r["meta"], dict) and "metrics" in r["meta"]
    assert len(r["samples"]) == 2
    for sample in r["samples"]:
        assert isinstance(sample, list)
        assert any(isinstance(v, (int, float)) for v in _flat_values(sample))


def test_metrics_defaults_work():
    r = cockpit_mcp.cockpit_metrics(interval_ms=200, samples=1)
    assert r["problem"] is None
    assert len(r["samples"]) == 1


def test_metrics_unknown_name_reports_problem():
    r = cockpit_mcp.cockpit_metrics(
        metrics=[{"name": "no.such.metric"}], interval_ms=200, samples=2)
    # Either the bridge reports a problem on close, or it never produces a
    # sample; both mean the bad name did not silently pass as data.
    assert r["problem"] is not None or r["samples"] == []


# ---------------------------------------------------------------------------
# cockpit_dbus_call
# ---------------------------------------------------------------------------

def test_dbus_list_names():
    r = cockpit_mcp.cockpit_dbus_call(
        service="org.freedesktop.DBus",
        path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus",
        method="ListNames",
    )
    assert r["problem"] is None
    reply = r["reply"]
    assert reply is not None and "reply" in reply

    def _flat(v):
        if isinstance(v, str):
            return [v]
        if isinstance(v, list):
            return [x for item in v for x in _flat(item)]
        return []

    assert "org.freedesktop.DBus" in _flat(reply["reply"])


# ---------------------------------------------------------------------------
# auth
# ---------------------------------------------------------------------------

def test_bad_password_raises_auth_error():
    c = cockpit_mcp.CockpitClient(
        os.environ["COCKPIT_URL"], os.environ["COCKPIT_USER"], "definitely-wrong",
        tls_insecure=True)
    with pytest.raises(cockpit_mcp.CockpitAuthError):
        c.connect()


# ---------------------------------------------------------------------------
# reconnect: _guard retries once on a dead session
# ---------------------------------------------------------------------------

def test_tool_call_recovers_after_session_dies():
    # First call establishes the shared session.
    assert cockpit_mcp.cockpit_run(["echo", "before"])["exit_status"] == 0

    # Kill the session out from under the ops object, without touching the
    # cockpit-ws process (which would be racy in CI).
    client = cockpit_mcp.ops.client
    assert client is not None
    client._running = False
    try:
        client.sock.close()
    except OSError:
        pass

    r = cockpit_mcp.cockpit_run(["echo", "after"])
    assert r["exit_status"] == 0
    assert "after" in r["output"]


# ---------------------------------------------------------------------------
# MCP layer smoke test: the tools are registered and callable through MCPServer
# ---------------------------------------------------------------------------

def test_mcp_lists_all_tools():
    tools = asyncio.run(cockpit_mcp.mcp.list_tools())
    names = {t.name for t in tools}
    assert {
        "cockpit_run",
        "cockpit_read_file",
        "cockpit_fetch_from_host",
        "cockpit_metrics",
        "cockpit_dbus_call",
    } <= names


def test_mcp_call_tool_through_server():
    result = asyncio.run(cockpit_mcp.mcp.call_tool(
        "cockpit_run", {"command": ["echo", "via-mcp"]}))
    assert not result.is_error
    text = "".join(c.text for c in result.content)
    assert "via-mcp" in text
