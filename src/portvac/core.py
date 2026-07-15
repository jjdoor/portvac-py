"""portvac core - pure listener parsing & selection. No fs, no network, no OS
calls, no clock. Everything that touches the OS lives in cli.py.

A "listener" is a normalized dict:
    {"port": int, "pid": int|None, "name": str|None,
     "address": str, "protocol": "tcp", "family": "ipv4"|"ipv6"}

The parsers turn the raw stdout of platform tools (lsof / ss / netstat) into
this shape so the rest of the tool - and the tests - never care which OS
produced it. Mirrors src/core.js byte-for-behaviour.
"""

import re

SIGNALS = {"HUP": 1, "INT": 2, "QUIT": 3, "KILL": 9, "USR1": 10, "USR2": 12, "TERM": 15}


def normalize_port(value) -> int:
    """Coerce a port argument into an int 0-65535. Raises ValueError on garbage."""
    if isinstance(value, bool):  # guard: bool is an int subclass
        raise ValueError(f"invalid port: {value!r}")
    if isinstance(value, int):
        if value < 0 or value > 65535:
            raise ValueError(f"invalid port: {value} (use 0-65535)")
        return value
    s = str(value).strip()
    if not re.fullmatch(r"\d+", s):
        raise ValueError(f'invalid port: "{value}" (use 0-65535)')
    n = int(s)
    if n < 0 or n > 65535:
        raise ValueError(f'invalid port: "{value}" (use 0-65535)')
    return n


def parse_signal(value) -> str:
    """Normalize a signal to a canonical uppercase name (no SIG prefix).

    Accepts "TERM", "SIGTERM", "15". Default (None/"") is "TERM".
    """
    if value is None or value == "":
        return "TERM"
    s = str(value).strip().upper()
    if s.startswith("SIG"):
        s = s[3:]
    if re.fullmatch(r"\d+", s):
        for name, num in SIGNALS.items():
            if num == int(s):
                return name
        raise ValueError(f"unsupported signal: {value!r}")
    if s in SIGNALS:
        return s
    raise ValueError(f'unsupported signal: "{value}" (try TERM, KILL, INT, QUIT, HUP)')


# ----- address helpers ------------------------------------------------------

_ADDR_PORT_RE = re.compile(r"^(.*):(\d+)$")


def _split_address_port(addr_port):
    m = _ADDR_PORT_RE.match(addr_port)
    if not m:
        return None
    return m.group(1), int(m.group(2))


def _family_of(address):
    # anything bracketed or containing multiple colons is IPv6; a bare "*" is
    # reported as ipv4 (lsof emits separate IPv4/IPv6 rows for it anyway)
    if address.startswith("[") or (":" in address and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", address)):
        return "ipv6"
    return "ipv4"


def _normalize_wildcard(address, family):
    if address == "*":
        return "[::]" if family == "ipv6" else "0.0.0.0"
    return address


# ----- parsers --------------------------------------------------------------

_LSOF_RE = re.compile(r"^(\S+)\s+(\d+)\s+\S+\s+\S+\s+(IPv4|IPv6)\s+\S+\s+\S+\s+\S+\s+(.+)$")


def parse_lsof(raw) -> list:
    """Parse `lsof -iTCP -sTCP:LISTEN -P -n` output (macOS / BSD / Linux)."""
    out = []
    lines = str(raw).split("\n")
    for line in lines[1:]:  # skip header
        t = line.strip()
        if not t:
            continue
        m = _LSOF_RE.match(t)
        if not m:
            continue
        family = m.group(3).lower()
        addr_part = re.sub(r"\s*\(LISTEN\)\s*$", "", m.group(4)).strip()
        sp = _split_address_port(addr_part)
        if not sp:
            continue
        address, port = sp
        out.append({
            "port": port,
            "pid": int(m.group(2)),
            "name": m.group(1),
            "address": _normalize_wildcard(address, family),
            "protocol": "tcp",
            "family": family,
        })
    return out


_SS_RE = re.compile(r"^LISTEN\s+\S+\s+\S+\s+(\S+)\s+\S+\s*(.*)$")
_SS_PROC_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def parse_ss(raw) -> list:
    """Parse `ss -tlnp` output (Linux). Process column is optional."""
    out = []
    for line in str(raw).split("\n")[1:]:  # skip header
        t = line.strip()
        if not t:
            continue
        m = _SS_RE.match(t)
        if not m:
            continue
        sp = _split_address_port(m.group(1))
        if not sp:
            continue
        address, port = sp
        family = _family_of(address)
        pid, name = None, None
        pm = _SS_PROC_RE.search(m.group(2))
        if pm:
            name, pid = pm.group(1), int(pm.group(2))
        out.append({
            "port": port,
            "pid": pid,
            "name": name,
            "address": _normalize_wildcard(address, family),
            "protocol": "tcp",
            "family": family,
        })
    return out


_NETSTAT_LINUX_RE = re.compile(r"^tcp\S*\s+\S+\s+\S+\s+(\S+)\s+\S+\s+LISTEN\s+(\S+)$")


def parse_netstat_linux(raw) -> list:
    """Parse `netstat -tlnp` output (Linux)."""
    out = []
    for line in str(raw).split("\n"):  # match by pattern; header rows won't match
        t = line.strip()
        if not t:
            continue
        m = _NETSTAT_LINUX_RE.match(t)
        if not m:
            continue
        sp = _split_address_port(m.group(1))
        if not sp:
            continue
        address, port = sp
        family = _family_of(address)
        pid, name = None, None
        pm = re.match(r"^(\d+)/(.+)$", m.group(2))
        if pm:
            pid, name = int(pm.group(1)), pm.group(2)
        out.append({
            "port": port,
            "pid": pid,
            "name": name,
            "address": _normalize_wildcard(address, family),
            "protocol": "tcp",
            "family": family,
        })
    return out


_NETSTAT_WIN_RE = re.compile(r"^TCP\s+(\S+)\s+\S+\s+LISTENING\s+(\d+)$", re.IGNORECASE)


def parse_netstat_windows(raw) -> list:
    """Parse `netstat -ano` output (Windows). Process names stay None here."""
    out = []
    for line in str(raw).split("\n"):
        t = line.strip()
        if not t:
            continue
        m = _NETSTAT_WIN_RE.match(t)
        if not m:
            continue
        sp = _split_address_port(m.group(1))
        if not sp:
            continue
        address, port = sp
        family = _family_of(address)
        out.append({
            "port": port,
            "pid": int(m.group(2)),
            "name": None,
            "address": _normalize_wildcard(address, family),
            "protocol": "tcp",
            "family": family,
        })
    return out


def parse_listeners(raw, source) -> list:
    """Dispatch parser by source descriptor."""
    if source == "lsof":
        return parse_lsof(raw)
    if source == "ss":
        return parse_ss(raw)
    if source == "netstat-linux":
        return parse_netstat_linux(raw)
    if source == "netstat-windows":
        return parse_netstat_windows(raw)
    raise ValueError(f"unknown listener source: {source}")


def dedup_listeners(listeners) -> list:
    """Drop duplicate (port, pid, family) rows - lsof emits one per fd."""
    seen = set()
    out = []
    for l in listeners:
        key = (l["port"], l["pid"], l["family"])
        if key in seen:
            continue
        seen.add(key)
        out.append(l)
    return out


def select_by_port(listeners, port) -> list:
    """Listeners matching a port, sorted by pid (None last)."""
    p = normalize_port(port)
    return sorted(
        [l for l in listeners if l["port"] == p],
        key=lambda l: (l["pid"] is None, l["pid"] if l["pid"] is not None else 0),
    )


def unique_pids(listeners) -> list:
    """Collect unique pids from a set of listeners (for killing)."""
    seen = set()
    out = []
    for l in listeners:
        pid = l["pid"]
        if pid is not None and pid not in seen:
            seen.add(pid)
            out.append(pid)
    return sorted(out)


def format_table(listeners) -> str:
    """Format listeners as a fixed-width human table. Returns '' for empty."""
    if not listeners:
        return ""
    cols = ["port", "pid", "name", "address", "family"]
    rows = [{
        "port": str(l["port"]),
        "pid": str(l["pid"]) if l["pid"] is not None else "-",
        "name": l["name"] or "-",
        "address": l["address"] or "*",
        "family": (l["family"] or "").upper(),
    } for l in listeners]
    w = {c: len(c) for c in cols}
    for r in rows:
        for c in cols:
            w[c] = max(w[c], len(r[c]))
    head = "  ".join(c.upper().ljust(w[c]) for c in cols)
    sep = "  ".join("-" * w[c] for c in cols)
    body = "\n".join("  ".join(r[c].ljust(w[c]) for c in cols) for r in rows)
    return f"{head}\n{sep}\n{body}"
