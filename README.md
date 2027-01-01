# cockpit-mcp

An experimental MCP (Model Context Protocol) server that attaches to a **remote [cockpit-project/cockpit](https://github.com/cockpit-project/cockpit)**
instance (`cockpit-ws`) over its WebSocket channel protocol, exposing the
managed machine's capabilities as MCP tools: run commands, read files, make
HTTP requests from the machine, collect system metrics, and call D-Bus
methods.

Everything here speaks cockpit's native channel protocol — no SSH, no agents,
no daemons installed on the target. If the machine runs Cockpit, this works.

## How it connects

The server performs cockpit's headless login dance on a single TLS socket:

1. `GET /cockpit/login` with `Authorization: Basic` → receives the `cockpit=`
   session cookie
2. WebSocket upgrade on `/cockpit/socket` with
   `Sec-WebSocket-Protocol: cockpit1` — **on the same socket**, because the
   cookie is bound to the originating TLS session (a second connection gets
   `no-session`)
3. Exchanges the `init` control messages and receives a `channel-seed`,
   which prefixes every channel id
4. Opens channels per tool call (`stream`, `fsread1`, `dbus-json3`,
   `metrics1`, `http-stream2`) and translates results into MCP tool responses

Works both direct to `:9090` and behind reverse proxies (path prefixes in
`COCKPIT_URL` are honored, same-socket redirects are followed). Behind a
proxy on a default port (443/80), the client sends browser-style `Host` and
`Origin` headers — **port omitted** — because cockpit-ws validates the
WebSocket handshake against these, and a default port in either header
produces `403 "Received invalid WebSocket request"`. Verified working behind
Caddy; other proxies need to forward `Upgrade`/`Connection` headers and keep
the login request and WebSocket upgrade on the same upstream connection.

## Setup

No virtual environment to manage: the script carries its own dependency
metadata (PEP 723), so [uv](https://docs.astral.sh/uv/) creates and caches the
environment for you.

```bash
uv run cockpit_mcp.py
```

uv reads the `# /// script` header at the top of the file, resolves `mcp>=2.3`,
and runs it. The environment lives in uv's cache, not in the project directory —
delete `.venv/` if you have one left over. The MCP client's command is then
`uv run <path>\cockpit_mcp.py` (uv must be on PATH, or use `uv.exe`'s full
path).

The server reads its configuration from environment variables:

| Variable | Required | Meaning |
|---|---|---|
| `COCKPIT_URL` | yes | e.g. `https://europa.lan:9090` or `https://proxy.example.com/cockpit` |
| `COCKPIT_USER` | yes | cockpit/PAM username |
| `COCKPIT_PASSWORD` | yes | the password |
| `COCKPIT_TLS_INSECURE` | no | `1` to skip TLS verification (self-signed certs) |
| `COCKPIT_DEBUG` | no | `1` enables logging to `cockpit_mcp.log` next to the script (and stderr) — opt-in, off by default |

## Tools

| Tool | Cockpit channel | What it does |
|---|---|---|
| `cockpit_run` | `stream` | Spawn a process (argv list, never a shell string), capture output + exit status. Optional `stdin`, `superuser` (`"require"`/`"try"` → pkexec, usually denied headless), and `host` for other cockpit-known machines. |
| `cockpit_read_file` | `fsread1` | Read a file's contents. Optional `host`. |
| `cockpit_fetch_from_host` | `http-stream2` | HTTP request issued **from the managed machine** — loopback-only services (`127.0.0.1:PORT`) are reachable even when not exposed to the network. Returns status, reason, headers, body. Contract verified against the bridge source (channels/http_channel.py): `port` and `method`/`path` are required; `tls` maps to `{"validate": false}`. Optional `host`. |
| `cockpit_metrics` | `metrics1` (`source=internal`) | Collect N samples at `interval_ms` spacing, no PCP needed. Custom metric list or sensible defaults. Optional `host`. |
| `cockpit_dbus_call` | `dbus-json3` | Call a D-Bus method on the system bus. Enumerate bus names via `service=org.freedesktop.DBus, method=ListNames`. |

Notes:

- **No journal tool**: the `journal` payload channel was removed from
  cockpit's Python bridge. Use
  `cockpit_run(["journalctl", "--output=json", "--no-pager", ...])` instead —
  structured journald output with the same field filters (`_SYSTEMD_UNIT=...`,
  `PRIORITY=...`).
- **Valid metric names** come from the bridge's `samples.py` registry, such as:
  `cpu.basic.*` (rate), `memory.*`, `disk.all.*` /
  `disk.dev.*`, `network.interface.*` (rate), `cgroup.*`, `mount.*`,
  `block.device.*`, `cpu.temperature`. Counters need `"derive": "rate"`;
  gauges don't.
- **Superuser**: `superuser: "require"` goes through pkexec and needs an
  interactive polkit authentication, which headless MCP clients can't
  provide — it returns `access-denied`. Privileged work currently needs
  another route (SSH session, or a polkit rule on the server if you accept
  passwordless admin for all cockpit sessions).

## Tests

`tests/test_e2e.py` exercises every tool against a real `cockpit-ws` — the
login/upgrade handshake, all five channel types, the auth path, and the
reconnect retry. It needs a live server and is **skipped** when `COCKPIT_URL`
is not set, so a bare `pytest` does nothing locally.

CI (`.github/workflows/ci.yml`) provisions the server: on `ubuntu-latest` it
installs `cockpit-ws` + `cockpit-bridge` from the distribution's own
pockets, sets a
password on the runner account, starts `cockpit.socket`, then runs the
suite with `COCKPIT_TLS_INSECURE=1` (self-signed cert). The login user is
the runner's own `runner` account on purpose: `cockpit-session` takes
HOME from `/etc/passwd` while the systemd user manager inherits it from
the machine's environment (`/home/runner`), so any *other* user gets a
bridge that cannot read its own config and every login returns 500.

To reproduce locally, run `bash tests/ci_setup.sh` in an Ubuntu VM or
container, then:

```bash
COCKPIT_URL=https://127.0.0.1:9090 COCKPIT_USER=runner COCKPIT_PASSWORD=ci-password \
COCKPIT_TLS_INSECURE=1 COCKPIT_DEBUG=1 \
uv run --with pytest --with mcp pytest -q tests
```

Not covered, because CI cannot: `superuser` escalation (needs interactive
polkit) and `host=` (needs a second cockpit-managed machine).

## Troubleshooting

All handshake stages log to `cockpit_mcp.log` next to the script (and to
stderr) when `COCKPIT_DEBUG=1` is set in the connector env. That file is the
first thing to check. Without the flag, the server logs nothing.

| Symptom | Log shows | Likely cause |
|---|---|---|
| Tool call times out after ~25 s | `login response: HTTP 401` | Wrong credentials — check for stray quotes around the password in the connector config |
| Timeout | `login response: HTTP 200`, `upgrade response: HTTP 400` | WebSocket subprotocol rejected — this build sends `cockpit1`, which is correct for current cockpit; check for a proxy mangling the upgrade |
| Fast failure | `problem: "not-supported"` | The payload type or metric name doesn't exist on that bridge — check `cockpit-bridge --version` and the `samples.py` registry |
| Hanging without log lines past `connecting` | stops after the connect line | Network/firewall or proxy stall — the handshake-wide socket timeout converts this into a real error within ~10 s |

The client retries a failed operation exactly once (session may have died
from idle timeout); auth failures (401/403) are **never** retried, to avoid
feeding PAM faillock.

## Design notes

- **One-shot tools, long-lived protocol**: cockpit channels like `metrics1`
  are designed to stay open; MCP tools are request/response. Long-lived
  channels are sampled and closed per call rather than leaked.
- **argv, not shell strings**: `cockpit_run` passes an argv array through
  cockpit's `spawn`, preserving cockpit's no-shell-injection posture.
- **Everything is verified, not assumed**: channel contracts in this server
  were validated against cockpit 375's installed bridge source and live
  calls, after several documented protocol drifts (removed `journal`
  channel, renamed metric names, browser-style `Host`/`Origin` needed
  behind proxies). When upgrading cockpit, re-check
  `cockpit-bridge --version` and the payload registry.

## Security

This server holds a credential that can execute arbitrary commands on the
target machine as your user, and cockpit is the gateway to system
administration. Keep it on a machine you control, prefer a dedicated
limited account over an admin one, and don't point it at production boxes casually.

## License

MIT — see [LICENSE](LICENSE).
