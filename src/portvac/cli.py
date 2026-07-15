"""portvac command-line interface. Mirrors bin/cli.js behaviour-for-behaviour."""

import json
import os
import re
import shutil
import signal
import subprocess
import sys

from . import __version__ as VERSION
from . import core

# ---- tiny color helpers (no dep) ----
_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code, s):
    return f"\x1b[{code}m{s}\x1b[0m" if _COLOR else s


def red(s): return _c("31", s)
def green(s): return _c("32", s)
def yellow(s): return _c("33", s)
def dim(s): return _c("2", s)
def bold(s): return _c("1", s)
def cyan(s): return _c("36", s)


HELP = f"""{bold('portvac')} - see what's listening on a TCP port and free it. Cross-platform, zero deps.

{bold('Usage')}
  portvac                       List every TCP port currently listening
  portvac <port>                Show what's on <port>, then kill it (asks first)
  portvac <port> --list         Show what's on <port> only, don't kill
  portvac <port> -k             Kill without asking (great for scripts)
  portvac <port> -s KILL        Use KILL instead of the default TERM
  portvac --json [<port>]       Machine-readable output

{bold('Flags')}
  -k, --force         Kill without confirmation
  -l, --list          List only; never kill
  -s, --signal <SIG>  Signal to send (TERM, KILL, INT, QUIT, HUP). Default TERM
      --json          Emit JSON; suppresses colors and prompts
  -h, --help          Show this help
  -v, --version       Show version

{bold('Exit codes')}  0 ok · 1 nothing listening / aborted · 2 error

On macOS/BSD it shells out to {cyan('lsof')}; on Linux to {cyan('ss')} (falling back to
{cyan('netstat')}); on Windows to {cyan('netstat')} + {cyan('taskkill')}. Nothing is installed
and no data leaves your machine.
"""


def fail(msg):
    sys.stderr.write(red(f"portvac: {msg}\n"))
    sys.exit(2)


def flag(args, name):
    """Value after --name, or None."""
    if name in args:
        i = args.index(name)
        if i + 1 < len(args):
            return args[i + 1]
    return None


def has(args, name):
    return name in args


# ---- platform detection & listener collection -----------------------------

def detect_source() -> str:
    p = sys.platform
    if p in ("darwin", "freebsd", "openbsd"):
        return "lsof"
    if p == "win32":
        return "netstat-windows"
    # linux: prefer ss, fall back to netstat
    if shutil.which("ss"):
        return "ss"
    return "netstat-linux"


def _raw_listeners(source):
    if source == "lsof":
        return subprocess.run(["lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n"],
                              capture_output=True, text=True)
    if source == "ss":
        return subprocess.run(["ss", "-tlnp"], capture_output=True, text=True)
    if source == "netstat-linux":
        return subprocess.run(["netstat", "-tlnp"], capture_output=True, text=True)
    if source == "netstat-windows":
        return subprocess.run(["netstat", "-ano"], capture_output=True, text=True)
    raise ValueError(f"unknown source: {source}")


def _pid_name_map_windows():
    res = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True)
    m = {}
    if res.returncode != 0 or not res.stdout:
        return m
    for line in res.stdout.split("\n"):
        match = re.match(r'^"([^"]+)","(\d+)"', line)
        if match:
            m[int(match.group(2))] = match.group(1)
    return m


def get_listeners():
    """Collect + parse + dedup listeners. Returns (listeners, warning)."""
    source = detect_source()
    try:
        res = _raw_listeners(source)
    except FileNotFoundError as e:
        return [], f"could not run {source}: {e}. Is the tool installed?"
    raw = res.stdout or ""
    listeners = core.parse_listeners(raw, source)
    if source == "netstat-windows":
        names = _pid_name_map_windows()
        for l in listeners:
            l["name"] = names.get(l["pid"])
    listeners = core.dedup_listeners(listeners)
    return listeners, None


# ---- killing ---------------------------------------------------------------

_SIG_CONST = {
    "HUP": signal.SIGHUP,
    "INT": signal.SIGINT,
    "QUIT": signal.SIGQUIT,
    "KILL": signal.SIGKILL,
    "USR1": signal.SIGUSR1,
    "USR2": signal.SIGUSR2,
    "TERM": signal.SIGTERM,
}


def kill_pids(pids, signal_name):
    results = []
    if sys.platform == "win32":
        # Windows has no POSIX signals; /F forces termination.
        for pid in pids:
            r = subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                               capture_output=True, text=True)
            results.append({"pid": pid, "ok": r.returncode == 0,
                            "error": r.stderr.strip() or None})
        return results
    sig = _SIG_CONST[signal_name]
    for pid in pids:
        try:
            os.kill(pid, sig)
            results.append({"pid": pid, "ok": True, "error": None})
        except ProcessLookupError:
            results.append({"pid": pid, "ok": False, "error": "no such process"})
        except PermissionError:
            results.append({"pid": pid, "ok": False, "error": "permission denied"})
        except OSError as e:
            results.append({"pid": pid, "ok": False, "error": str(e)})
    return results


# ---- confirmation prompt ---------------------------------------------------

def confirm(question):
    if not sys.stdin.isatty():
        return False
    try:
        ans = input(question).strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


# ---- commands --------------------------------------------------------------

def cmd_list(args):
    listeners, warning = get_listeners()
    if warning:
        sys.stderr.write(yellow(f"{warning}\n"))
    if has(args, "--json"):
        sys.stdout.write(json.dumps({"listeners": listeners}, indent=2) + "\n")
        return 0
    if not listeners:
        sys.stdout.write(dim("no TCP ports are listening.\n"))
        return 0
    sys.stdout.write(core.format_table(listeners) + "\n")
    return 0


def cmd_port(port_arg, args):
    try:
        port = core.normalize_port(port_arg)
    except ValueError as e:
        fail(str(e))

    listeners, warning = get_listeners()
    if warning:
        sys.stderr.write(yellow(f"{warning}\n"))

    matches = core.select_by_port(listeners, port)

    if has(args, "--json"):
        sys.stdout.write(json.dumps({"port": port, "listeners": matches}, indent=2) + "\n")
        return 0 if matches else 1

    if not matches:
        sys.stdout.write(dim(f"nothing listening on port {port}.\n"))
        return 1

    sys.stdout.write(f"listening on port {bold(str(port))}:\n")
    sys.stdout.write(core.format_table(matches) + "\n")

    if has(args, "--list") or has(args, "-l"):
        return 0

    pids = core.unique_pids(matches)
    if not pids:
        sys.stderr.write(yellow(f"found listeners on {port} but no pid to kill (need root?)\n"))
        return 2

    signal_name = core.parse_signal(flag(args, "--signal") or flag(args, "-s"))
    force = has(args, "-k") or has(args, "--force")

    if not force:
        parts = []
        for p in pids:
            m = next((x for x in matches if x["pid"] == p), None)
            name = m["name"] if m and m["name"] else "?"
            parts.append(f"{cyan(name)} (pid {p})")
        who = ", ".join(parts)
        if not confirm(f"Kill {who} on port {port} with {signal_name}? [y/N] "):
            sys.stdout.write(dim("aborted. Use -k to skip the prompt.\n"))
            return 1

    results = kill_pids(pids, signal_name)
    failed = [r for r in results if not r["ok"]]
    for r in results:
        mark = green("✓") if r["ok"] else red("✗")
        tail = "" if r["ok"] else f" - {r['error']}"
        sys.stdout.write(f"{mark} pid {r['pid']} {'killed' if r['ok'] else 'failed'}{tail}\n")
    if failed:
        sys.stderr.write(yellow(
            f"{len(failed)} process(es) could not be killed (try -s KILL or run as root).\n"))
        return 2
    return 0


# ---- main ------------------------------------------------------------------

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        sys.stdout.write(HELP)
        return 0
    if argv and argv[0] in ("-v", "--version"):
        sys.stdout.write(VERSION + "\n")
        return 0

    try:
        # No args, or a flag-first form like `portvac --json` -> list everything.
        if not argv or argv[0].startswith("-"):
            return cmd_list(argv)
        first = argv[0]
        if first == "list":
            return cmd_list(argv[1:])
        if re.fullmatch(r"\d+", first):
            return cmd_port(first, argv[1:])
        fail(f"unknown argument: {first} (try --help)")
    except ValueError as e:
        fail(str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
