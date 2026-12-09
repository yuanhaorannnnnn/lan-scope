# LAN Scope

**Local-loopback browser console for subnet discovery, LAN download monitoring, and interactive SSH.**

[Capabilities](#capabilities) · [Quickstart](#quickstart) · [Security Boundaries](#security-boundaries) · [Verification & Layout](#verification--layout)

> [!WARNING]
> Only run LAN Scope on networks you administer. Its local view exposes discovered hostnames, open ports, latency, and active SSH/download status from your LAN.

---

## Capabilities

| Module | Endpoints / Files | What it does |
|---|---|---|
| **Subnet discovery** | `GET /scan?mode=full\|ssh\|quick` · `GET /config` | Auto-detects the local IPv4 `/24` prefix (fallback `192.168.1.x`), probes HTTP/SSH ports concurrently, and resolves hostnames via rDNS / mDNS |
| **Download monitor** | `GET /downloads/scan` · `POST /downloads/agent/deploy` · [download-agent.py](download-agent.py) | Aggregates active downloads from LAN hosts running `download-agent.py` (port `19877`), with optional SSH deployment |
| **Interactive SSH console** | `POST /ssh/open\|close` · `GET /ssh/read\|exec\|tab` | Manages browser-driven SSH terminal sessions through `pexpect`, cleaned up on exit |
| **Single-page UI** | [lan-scope.html](lan-scope.html) | Served directly by [lan-scope.py](lan-scope.py) with no frontend build step |

---

## Quickstart

Requires **Python 3** and one external dependency (`pexpect`):

```bash
python3 -m pip install pexpect
python3 lan-scope.py
```

Open `http://127.0.0.1:19876` in your browser (`Ctrl+C` stops the server and closes active SSH sessions).

---

## Security Boundaries

- **Loopback bind only**: `lan-scope.py` binds exclusively to `127.0.0.1:19876` and rejects non-local requests.
- **No multi-user auth or TLS**: Designed strictly for single-operator local inspection; do not expose port `19876` to untrusted networks or reverse proxies without external access control.
- **Explicit SSH actions**: Interactive terminals and `download-agent.py` deployment operate only when explicitly triggered by the local operator.

---

## Verification & Layout

```bash
python3 -m unittest -v test_security.py
```

```text
lan-scope.py        # Loopback HTTP backend, concurrent scanner, SSH session manager
lan-scope.html      # Browser dashboard UI
download-agent.py   # Lightweight LAN host agent (port 19877)
test_security.py    # Local access and SSH handling security checks
```
