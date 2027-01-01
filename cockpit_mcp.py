#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["mcp>=2.3,<3"]
# ///
"""
cockpit-mcp — an MCP server that attaches to a *remote* cockpit-ws over its
WebSocket channel protocol.

References (these are the ground truth for everything below):
  - Channel protocol:  https://github.com/cockpit-project/cockpit/blob/main/doc/protocol.md
  - Auth flow:         https://github.com/cockpit-project/cockpit/blob/main/doc/authentication.md
  - Original walkthrough of the protocol: cockpit-project.org/blog/protocol-for-web-access-to-system-apis.html

How it logs in (the headless-client dance, all on ONE TLS socket):
  1. TLS connect to https://<host>:9090
  2. GET /cockpit/login with "Authorization: Basic base64(user:pass)"
     -> 200 + "Set-Cookie: cockpit=..."
  3. On the SAME socket: GET /cockpit/socket with Upgrade: websocket,
     Cookie + Sec-WebSocket-Protocol: cockpit1, no Origin header.
     GOTCHA: the cookie is bound to the originating TLS session. If you open
     a second connection for the WebSocket you get
     {"command":"init","problem":"no-session"}. Hence: one socket, keep-alive,
     preserve any bytes already pipelined behind the 101 response.
  4. cockpit-ws sends a control "init" containing "channel-seed" (e.g. "1:");
     every channel id we invent must be prefixed with that seed.
  5. We reply with {"command":"init","version":1} and start opening channels.

Mapping to MCP:
  - stream channel   -> cockpit_run   (spawn argv, stdin, wait for close)
  - fsread1 channel  -> cockpit_read_file
  - dbus-json3       -> cockpit_dbus_call
  - metrics1 channel -> cockpit_metrics (source=internal, reads /proc)
  - http-stream2     -> cockpit_fetch_from_host (HTTP from the managed
                        machine; loopback-only services reachable)
  - superuser option -> elevated variants (root via pkexec on the target)

Run (mcp >= 2.x — MCPServer replaced FastMCP in v2):
  export COCKPIT_URL=https://your-server:9090
  export COCKPIT_USER=admin
  export COCKPIT_PASSWORD=...           # see security note at bottom
  export COCKPIT_TLS_INSECURE=1         # ONLY if the box has a self-signed cert
  uv run cockpit_mcp.py                 # stdio MCP server (PEP 723 header installs mcp)
"""

import asyncio
import base64
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
from queue import Empty, Queue
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer

PROTOCOL_DOC = "doc/protocol.md in cockpit-project/cockpit"


class CockpitError(RuntimeError):
    pass


class CockpitAuthError(CockpitError):
    """Authentication rejected (401/403). Not transient — must not be retried,
    or we feed PAM faillock / cockpit's throttling and lock the account."""


# Debug logging goes to stderr AND to cockpit_mcp.log next to this script.
# Opt-in: set COCKPIT_DEBUG=1 in the connector env to enable.
DEBUG = os.environ.get("COCKPIT_DEBUG", "") == "1"
LOGFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cockpit_mcp.log")


def dbg(msg: str) -> None:
    if DEBUG:
        line = (f"[cockpit-mcp {os.getpid()} "
                f"{os.environ.get('COCKPIT_URL', '?')}] {msg}")
        print(line, file=sys.stderr, flush=True)
        try:
            with open(LOGFILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


# --------------------------------------------------------------------------
# Buffer that lets us do HTTP head/body reads and then raw WS reads on one
# socket, without losing bytes that arrived past the last header block.
# --------------------------------------------------------------------------
class _SockBuffer:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def _fill(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise CockpitError("connection closed by cockpit-ws")
        self.buf += chunk

    def read_until(self, delim: bytes) -> bytes:
        while delim not in self.buf:
            self._fill()
        out, _, self.buf = self.buf.partition(delim)
        return out

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _read_http_response(buf: _SockBuffer) -> tuple[int, dict, bytes]:
    """Minimal HTTP/1.1 response reader (Content-Length + chunked)."""
    head = buf.read_until(b"\r\n\r\n").decode("latin-1")
    lines = head.split("\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()

    body = b""
    if "content-length" in headers:
        body = buf.read_exact(int(headers["content-length"]))
    elif headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size = int(buf.read_until(b"\r\n").split(b";")[0], 16)
            if size == 0:
                buf.read_until(b"\r\n")
                break
            body += buf.read_exact(size)
            buf.read_until(b"\r\n")
    return status, headers, body


# --------------------------------------------------------------------------
# CockpitClient: one socket, one reader thread, per-channel queues
# --------------------------------------------------------------------------
class CockpitClient:
    def __init__(self, url: str, user: str, password: str, tls_insecure: bool = False):
        p = urlparse(url)
        self.host = p.hostname or "localhost"
        self.port = p.port or (443 if p.scheme == "https" else 9090)
        self.tls = p.scheme == "https"
        self.scheme = p.scheme or "https"
        # Path prefix for reverse proxies (e.g. COCKPIT_URL=https://proxy/cockpit
        # -> requests go to /cockpit/cockpit/login). Leave empty for bare hosts.
        self.base = p.path.rstrip("/")
        # Netloc for the Origin header on websocket upgrades.
        netloc = p.netloc.split("@")[-1] if "@" in p.netloc else p.netloc
        # Browsers omit the port from Origin when it's the default (443/80);
        # cockpit-ws validates the origin string, so we must match exactly.
        hostname = urlparse(url).hostname or "localhost"
        default_port = (self.scheme == "https" and self.port == 443) or \
                       (self.scheme == "http" and self.port == 80)
        if default_port:
            self.origin = f"{self.scheme}://{hostname}"
        else:
            self.origin = f"{self.scheme}://{netloc}"
        self.netloc = p.netloc
        self.user = user
        self.password = password
        self.tls_insecure = tls_insecure
        # Host header like a browser sends it: omit the port when it's the
        # default (443/80). cockpit-ws validates WebSocket handshakes against
        # Host/Origin, and a default port in Host matches nothing real
        # browsers produce — behind a proxy on 443 that means "invalid
        # WebSocket request".
        if (self.scheme == "https" and self.port == 443) or \
                (self.scheme == "http" and self.port == 80):
            self.host_header = hostname
        else:
            self.host_header = f"{self.host}:{self.port}"

        self.seed = ""              # channel-seed from the server init
        self._counter = 0
        self._chan: dict[str, Queue] = {}
        self._lock = threading.Lock()
        self._connected = threading.Event()

    # ---------------- handshake ----------------

    def connect(self) -> None:
        # Short connect timeout; the socket is set back to BLOCKING mode right
        # after, so the reader thread never trips over a leftover timeout.
        dbg(f"connecting to {self.host}:{self.port} (tls={self.tls})")
        # The 10s timeout covers connect AND the whole login/upgrade/init
        # handshake: a stall becomes socket.timeout -> retried once by _guard
        # -> a real error (~25s worst case), comfortably inside the MCP
        # client's 60s tool timeout. Blocking mode returns after handshake.
        raw = socket.create_connection((self.host, self.port), timeout=10)
        if self.tls:
            ctx = ssl.create_default_context()
            if self.tls_insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock = raw
        self.buf = _SockBuffer(raw)

        # 1) login, keep-alive — follow up to 3 redirects on the same socket
        #    (reverse proxies often redirect to a trailing slash or canonical path)
        dbg("sending GET /cockpit/login")
        basic = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        path = f"{self.base}/cockpit/login"
        for _redirect in range(4):
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {self.host_header}\r\n"
                f"Authorization: Basic {basic}\r\n"
                f"Connection: keep-alive\r\nAccept: */*\r\n\r\n"
            )
            raw.sendall(req.encode())
            status, headers, _body = _read_http_response(self.buf)
            dbg(f"login response: HTTP {status}")
            if status != 200 and _body:
                # cockpit-ws explains a 500 ("Internal error in login
                # process") only in the body; it is the cheap clue.
                dbg(f"login response body: {_body[:500]!r}")
            if status in (301, 302, 303, 307, 308):
                loc = headers.get("location", "")
                if loc.startswith("http"):
                    from urllib.parse import urlparse as _up
                    if _up(loc).netloc != self.netloc:
                        raise CockpitError(
                            f"login redirected to a different host: {loc} "
                            "(proxy rewrote the target?)"
                        )
                    loc = _up(loc).path
                if not loc:
                    raise CockpitError("login redirect without a Location header")
                path = loc
                continue
            break
        if status != 200:
            if status in (401, 403):
                raise CockpitAuthError(
                    f"login failed: HTTP {status} (check credentials / PAM / 2FA)"
                )
            raise CockpitError(
                f"login failed: HTTP {status} (check credentials / PAM / 2FA)"
            )
        cookie_full = headers.get("set-cookie", "")
        self.cookie = cookie_full.split(";")[0]  # "cockpit=..."
        dbg(f"login response headers: {headers}")
        if "=" not in self.cookie:
            raise CockpitError("no cockpit= session cookie in login response")

        # 2) WebSocket upgrade on the SAME socket (cookie is TLS-session bound).
        #    Origin is derived from COCKPIT_URL because cockpit validates the
        #    Origin header on upgrades (see "Origins" in cockpit.conf) — behind
        #    a reverse proxy it must match the allowlisted public origin.
        dbg("sending websocket upgrade on /cockpit/socket")
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        origin = self.origin
        req = (
            f"GET {self.base}/cockpit/socket HTTP/1.1\r\n"
            f"Host: {self.host_header}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: cockpit1\r\n"
            f"Origin: {origin}\r\n"
            f"Cookie: {self.cookie}\r\n\r\n"
        )
        raw.sendall(req.encode())
        status, headers, body = _read_http_response(self.buf)
        dbg(f"upgrade response: HTTP {status} (v2)")
        if status != 101:
            dbg(f"upgrade response headers: {headers}")
            if body:
                dbg(f"upgrade response body: {body[:500]!r}")
            raise CockpitError(f"websocket upgrade failed: HTTP {status}")

        # 3) reader thread + client init
        dbg("websocket established, waiting for cockpit init")
        self._running = True
        threading.Thread(target=self._reader, daemon=True).start()
        if not self._connected.wait(10):
            raise CockpitError("timed out waiting for cockpit-ws init message")
        dbg(f"got init, channel-seed={self.seed!r}")
        self.control({})  # send {"command":"init","version":1}
        # Handshake complete: switch to blocking mode for the session.
        raw.settimeout(None)

    # ---------------- websocket framing ----------------

    def _ws_send(self, text: str) -> None:
        payload = text.encode()
        mask = secrets.token_bytes(4)
        hdr = bytearray([0x81])  # FIN + text opcode; client frames MUST be masked
        n = len(payload)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        hdr += mask
        hdr += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(hdr)

    def _ws_recv(self) -> str:
        while True:
            b1, b2 = self.buf.read_exact(2)
            opcode = b1 & 0x0F
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self.buf.read_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.buf.read_exact(8))[0]
            payload = self.buf.read_exact(n)
            if opcode == 0x9:                      # ping -> pong
                m = secrets.token_bytes(4)
                pong = bytearray([0x8A, 0x80 | len(payload)]) + m + bytes(
                    b ^ m[i % 4] for i, b in enumerate(payload))
                self.sock.sendall(pong)
                continue
            if opcode == 0x8:                      # close
                raise CockpitError("websocket closed by cockpit-ws")
            if opcode == 0x1:
                return payload.decode("utf-8", "replace")
            # ignore binary/continuation; text-only sketch

    # ---------------- protocol layer ----------------

    def control(self, ctl: dict) -> None:
        """Send a control message (empty channel id)."""
        msg = {"command": "init", "version": 1}
        msg.update(ctl)
        self._ws_send("\n" + json.dumps(msg))

    def open(self, options: dict) -> str:
        with self._lock:
            self._counter += 1
            cid = f"{self.seed}mcp{self._counter}"
        opts = {"command": "open", "channel": cid, **options}
        self._ws_send("\n" + json.dumps(opts))
        self._chan[cid] = Queue()
        return cid

    def send(self, cid: str, data: str) -> None:
        self._ws_send(f"{cid}\n{data}")

    def done(self, cid: str) -> None:
        """Signal EOF on the channel's stdin (stream channels)."""
        self._ws_send("\n" + json.dumps({"command": "done", "channel": cid}))

    def close(self, cid: str) -> None:
        self._ws_send("\n" + json.dumps({"command": "close", "channel": cid}))

    def _reader(self) -> None:
        try:
            while self._running:
                frame = self._ws_recv()
                chan, _, payload = frame.partition("\n")
                if chan == "":
                    ctl = json.loads(payload)
                    if ctl.get("command") == "init":
                        self.seed = ctl.get("channel-seed", "")
                        self._connected.set()
                    else:
                        # Route every other control message to the channel it
                        # targets (close, done, http 'response', etc.). Some
                        # controls (init, channel-seed renegotiation) have no
                        # channel and are dropped.
                        q = self._chan.get(ctl.get("channel"))
                        if q:
                            q.put(("control", ctl))
                else:
                    q = self._chan.get(chan)
                    if q:
                        q.put(("data", payload))
        except Exception:
            for q in self._chan.values():
                q.put(("control", {"command": "close",
                                   "problem": "disconnected"}))

    def _collect(self, cid: str, timeout: float) -> tuple[list[str], dict]:
        """Drain a channel until its close message. Returns (frames, close_ctl).
        Non-close control messages (e.g. 'done' on stream channels) are
        ignored; callers that need per-frame control messages (metrics,
        dbus replies) drain the channel queue directly instead."""
        frames, ctl = [], {}
        while True:
            try:
                kind, item = self._chan[cid].get(timeout=timeout)
            except Empty:
                self.close(cid)
                raise CockpitError(f"timeout waiting for channel {cid}")
            if kind == "data":
                frames.append(item)
            elif kind == "control" and item.get("command") == "close":
                ctl = item
                self._chan.pop(cid, None)
                return frames, ctl
            # any other control message: keep waiting


# --------------------------------------------------------------------------
# High-level operations (each maps one cockpit channel type to a Python call)
# --------------------------------------------------------------------------

class CockpitOps:
    def __init__(self, url: str, user: str, password: str, tls_insecure: bool = False):
        self.cfg = (url, user, password, tls_insecure)
        self.client: CockpitClient | None = None
        # Reentrant: reconnect() calls ensure() while holding the lock, so a
        # plain Lock would deadlock the worker thread on the first failed op.
        self.lock = threading.RLock()
        self._call_counter = 1

    def ensure(self) -> CockpitClient:
        with self.lock:
            if self.client is None:
                c = CockpitClient(*self.cfg)
                c.connect()
                self.client = c
            return self.client

    def reconnect(self) -> CockpitClient:
        with self.lock:
            try:
                if self.client:
                    self.client._running = False
                    self.client.sock.close()
            except Exception:
                pass
            self.client = None
            return self.ensure()

    def run(self, command: list[str], stdin: str | None = None,
            superuser: str | None = None, timeout: float = 60,
            host: str | None = None) -> dict:
        """Spawn a process via a 'stream' channel. NOT a shell string: argv only.
        host: optional cockpit-managed machine (cockpit does the SSH)."""
        c = self.ensure()
        opts: dict = {"payload": "stream", "spawn": command}
        if superuser:
            opts["superuser"] = superuser  # "require" | "try" -> root via pkexec
        if host:
            opts["host"] = host
        cid = c.open(opts)
        if stdin:
            c.send(cid, stdin)
            c.done(cid)  # stdin EOF so the command sees an empty pipe end
        frames, ctl = c._collect(cid, timeout)
        out = {"output": "\n".join(frames)}
        out["exit_status"] = ctl.get("exit-status")
        out["problem"] = ctl.get("problem")  # e.g. "access-denied"
        return out

    def read_file(self, path: str, timeout: float = 30,
                  host: str | None = None) -> dict:
        """fsread1 channel: read a file's content as text frames."""
        c = self.ensure()
        opts: dict = {"payload": "fsread1", "path": path}
        if host:
            opts["host"] = host
        cid = c.open(opts)
        frames, ctl = c._collect(cid, timeout)
        return {"path": path, "content": "\n".join(frames),
                "problem": ctl.get("problem")}

    def metrics(self, metrics_list: list[dict] | None = None,
                interval_ms: int = 1000, samples: int = 5,
                timeout: float = 30, host: str | None = None) -> dict:
        """metrics1 channel (source=internal, no PCP needed): collect `samples`
        data frames at `interval_ms` spacing, then close.

        Metric descriptions: {"name": "<id>", "derive": "rate"} for counters
        (cpu/disk/network), {"name": "<id>"} for gauges (mem/load). Channel
        contract is doc-derived — bridge advertises 'metrics1',
        message shapes from cockpit's published metrics documentation:
        open metrics1 source=internal interval=N metrics=[{...}]
        Each data frame is a JSON array matching the metrics description.
        """
        c = self.ensure()
        if metrics_list is None:
            metrics_list = [
                {"name": "cpu.basic.user", "derive": "rate"},
                {"name": "cpu.basic.system", "derive": "rate"},
                {"name": "memory.used"},
                {"name": "memory.free"},
            ]
        opts: dict = {"payload": "metrics1", "source": "internal",
                      "interval": interval_ms, "metrics": metrics_list}
        if host:
            opts["host"] = host
        cid = c.open(opts)
        frames = []
        meta = None
        problem = None
        try:
            while len(frames) < samples:
                try:
                    kind, item = c._chan[cid].get(timeout=timeout)
                except Empty:
                    raise CockpitError(
                        f"metrics timeout ({len(frames)}/{samples} samples)")
                if kind == "control":
                    if item.get("command") == "close":
                        problem = item.get("problem") or "closed-early"
                        break
                    continue  # meta/other controls
                try:
                    frame = json.loads(item)
                except json.JSONDecodeError:
                    continue
                if isinstance(frame, dict):
                    # the channel announces itself with a single meta object
                    # (source/interval/timestamp/metrics); not a sample
                    meta = frame
                    continue
                frames.append(frame)
        finally:
            c.close(cid)
            c._chan.pop(cid, None)
        return {"metrics": metrics_list, "interval_ms": interval_ms,
                "meta": meta, "samples": frames, "problem": problem}

    def fetch(self, address: str = "127.0.0.1", path: str = "/", port: int = 80,
              method: str = "GET", headers: dict | None = None,
              tls: bool = False, timeout: float = 30,
              host: str | None = None) -> dict:
        """HTTP request issued FROM the managed machine via cockpit's native
        http-stream2 channel (HttpChannel). Verified contract from the
        installed bridge source:
          open: {"payload": "http-stream2", "address", "port", "method",
                 "path", "headers"?, "tls"? (dict, e.g. {"validate": false})}
          flow: send body frames -> 'done' -> bridge sends 'response'
                control (status/reason/headers) -> body data frames ->
                bridge 'done' -> close
        Loopback-only services on the host are reachable (address defaults
        to localhost-on-that-machine)."""
        c = self.ensure()
        opts: dict = {"payload": "http-stream2", "address": address,
                      "port": port, "method": method, "path": path}
        if headers:
            opts["headers"] = headers
        if tls:
            opts["tls"] = {"validate": False}
        if host:
            opts["host"] = host
        cid = c.open(opts)
        c.done(cid)  # no request body: signal EOF so the request is sent
        status, reason, resp_headers, frames = None, None, {}, []
        while True:
            try:
                kind, item = c._chan[cid].get(timeout=timeout)
            except Empty:
                c.close(cid)
                c._chan.pop(cid, None)
                raise CockpitError(f"http fetch timed out ({method} {path})")
            if kind == "control":
                cmd = item.get("command")
                if cmd == "response":
                    status, reason = item.get("status"), item.get("reason")
                    resp_headers = item.get("headers") or {}
                elif cmd in ("done", "close"):
                    # bridge finished the body (done) or closed the channel
                    c._chan.pop(cid, None)
                    return {"status": status, "reason": reason,
                            "headers": resp_headers, "body": "".join(frames),
                            "problem": item.get("problem")}
                # other controls: keep waiting
            else:
                frames.append(item)

    def dbus_call(self, service: str, path: str, interface: str, method: str,
                  args: list | None = None, timeout: float = 30) -> dict:
        """dbus-json3 channel. Verified message shapes:
          open : {"payload": "dbus-json3", "name": service}
          call : {"call": [path, interface, method, args], "id": N}
          reply: {"reply": [...], "id": N}  /  {"error": [name, info], "id": N}
        Channels do NOT close after a call, so drain frames until the reply."""
        c = self.ensure()
        cid = c.open({"payload": "dbus-json3", "name": service})
        call_id = f"call{self._call_counter}"
        self._call_counter += 1
        call = {"call": [path, interface, method, args or []], "id": call_id}
        c.send(cid, json.dumps(call))
        # Drain frames until a reply/error with our id shows up.
        reply = None
        while True:
            try:
                kind, item = c._chan[cid].get(timeout=timeout)
            except Empty:
                c.close(cid)
                c._chan.pop(cid, None)
                raise CockpitError(f"dbus call timed out ({service}/{method})")
            if kind == "control":
                if item.get("command") == "close":
                    c._chan.pop(cid, None)
                    problem = item.get("problem") or "disconnected"
                    return {"reply": None, "problem": problem}
                continue  # other control messages: keep waiting
            try:
                msg = json.loads(item)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == call_id and ("reply" in msg or "error" in msg):
                reply = msg
                break
        # dbus-json3 channels are reusable: leave the channel open for later
        # calls rather than tearing it down. (Frees on client disconnect.)
        return {"reply": reply, "problem": None}


# --------------------------------------------------------------------------
# MCP server (mcp 2.x: MCPServer, formerly FastMCP)
# --------------------------------------------------------------------------

CONFIG = {
    "url": os.environ.get("COCKPIT_URL", "https://localhost:9090"),
    "user": os.environ.get("COCKPIT_USER", ""),
    "password": os.environ.get("COCKPIT_PASSWORD", ""),
    "tls_insecure": os.environ.get("COCKPIT_TLS_INSECURE", "") == "1",
}
ops = CockpitOps(**CONFIG)
mcp = MCPServer("cockpit")


def _guard(fn, *args, **kwargs):
    """Wrap an op call, transparently reconnecting after the session dies
    (idle timeout, ws restart -> 'no-session'). Retries exactly ONCE so a
    dead server fails fast with a real error instead of looping forever
    until the MCP client's tool timeout kills the call."""
    try:
        return fn(*args, **kwargs)
    except CockpitAuthError as e:
        dbg(f"auth rejected, NOT retrying ({e})")
        raise
    except (CockpitError, OSError, ssl.SSLError) as e:
        dbg(f"op failed ({type(e).__name__}: {e}); reconnecting and retrying once")
        ops.reconnect()
        return fn(*args, **kwargs)


@mcp.tool()
def cockpit_run(command: list[str], stdin: str | None = None,
                superuser: str | None = None, timeout: int = 60,
                host: str | None = None) -> dict:
    """Run a command on the cockpit host (argv list, NOT a shell string).
    superuser: null | 'try' | 'require' — require escalates to root via pkexec
    (needs an interactive polkit auth, so usually denied for headless clients).
    host: optional other machine known to cockpit (it does the SSH)."""
    return _guard(ops.run, command, stdin, superuser, timeout, host)


@mcp.tool()
def cockpit_read_file(path: str, host: str | None = None) -> dict:
    """Read a file on the cockpit host via cockpit's fsread1 channel."""
    return _guard(ops.read_file, path, host)


@mcp.tool()
def cockpit_fetch_from_host(address: str = "127.0.0.1", path: str = "/",
                            port: int = 80, method: str = "GET",
                            headers: dict | None = None, tls: bool = False,
                            timeout: int = 30, host: str | None = None) -> dict:
    """HTTP request issued FROM the managed machine via cockpit's native
    http-stream2 channel. Reach loopback-only services on that machine
    (127.0.0.1:PORT) that are not exposed to the network. Returns status,
    reason, headers, body."""
    return _guard(ops.fetch, address, path, port, method, headers, tls,
                  timeout, host)


@mcp.tool()
def cockpit_metrics(metrics: list[dict] | None = None, interval_ms: int = 1000,
                    samples: int = 5, host: str | None = None) -> dict:
    """Collect system metrics via cockpit's metrics1 channel (source=internal,
    reads /proc — no PCP needed). metrics: list of descriptions, e.g.
    [{"name": "cpu.basic.user", "derive": "rate"}, {"name": "memory.used"}].
    Counters (cpu/disk/network) need "derive": "rate"; gauges don't.
    Valid metric names come from the bridge's samples.py registry — 
    e.g. cpu.basic.*, memory.*, disk.all.*, network.interface.*,
    cgroup.*, mount.*. Returns `samples` frames, one per interval_ms."""
    return _guard(ops.metrics, metrics, interval_ms, samples, 30, host)


@mcp.tool()
def cockpit_dbus_call(service: str, path: str, interface: str, method: str,
                      args: list | None = None) -> dict:
    """Call a D-Bus method on the system bus through cockpit's dbus-json3
    bridge. E.g. service org.freedesktop.systemd1 ...
    Bus names are visible via org.freedesktop.DBus.ListNames."""
    return _guard(ops.dbus_call, service, path, interface, method, args)


if __name__ == "__main__":
    # mcp 2.x: transport config moved onto run(); "stdio" takes no extra kwargs
    mcp.run(transport="stdio")
