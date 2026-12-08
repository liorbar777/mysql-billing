#!/usr/bin/env python3
"""Local web UI for querying billing databases through Akeyless, like the terminal session.

Run:  python3 "~/Library/Application Support/MySQL Billing/wix-billing-ui.py"
Then open http://127.0.0.1:8765 (opens automatically; or use the Wix Billing Query app).

Pick a database with its button. One Akeyless tunnel and one MySQL login stay open
for the selected database. The tunnel opens on your first query, is reused for every
query on that database, and closes on Disconnect, when you pick another database
and run a query, after 30 minutes without queries, or when this server stops.
Sessions are read-only.

Listens on 127.0.0.1 only.
"""

import atexit
import hashlib
import hmac
import secrets
import csv
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8765

# Site-specific values (gateway, Akeyless profile, database targets) come from config.json
# next to this file. That file is not in the public repo: copy config.example.json and fill it in.
CONFIG_FILE = Path(__file__).resolve().parent / "config.json"
if not CONFIG_FILE.exists():
    sys.exit(f"Missing {CONFIG_FILE}. Copy config.example.json there and fill in your values.")
_CONFIG = json.loads(CONFIG_FILE.read_text())

PROFILE = _CONFIG["profile"]
ITEM_FILTER = _CONFIG["item_filter"]
CERT_ISSUER = _CONFIG["cert_issuer"]
GATEWAY_URL = _CONFIG["gateway_url"]
SSH_GATEWAY = _CONFIG["ssh_gateway"]
MYSQL_BIN_DIR = "/opt/homebrew/opt/mysql-client/bin"

# Each target is one Akeyless producer item: {"group", "label", "name"}.
TARGETS = _CONFIG["targets"]
TARGET_NAMES = {t["name"] for t in TARGETS}
DEFAULT_TARGET = TARGETS[0]["name"]

IDLE_CLOSE_SECONDS = 30 * 60
QUERY_TIMEOUT_SECONDS = 900
TUNNEL_READY_SECONDS = 60
MAX_ROWS_SHOWN = 10000
DEFAULT_ROW_LIMIT = 1000     # like classic SQL clients: plain SELECTs are capped by default
MAX_ROW_LIMIT = 10000
MAX_STATEMENTS = 10          # one result tab per statement, at most 10 per run

DEFAULT_SQL = "SELECT DATABASE() AS db_name, NOW() AS server_time;"

# Every table and column of the connected database, for listing and autocomplete.
SCHEMA_SQL = ("SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS "
              "WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION;")


def split_statements(text: str) -> list:
    """Split SQL on ';' outside quotes and comments. Comment-only pieces are dropped."""
    statements, buf, quote, i, n = [], [], None, 0, len(text)

    def flush():
        piece = "".join(buf).strip()
        without_comments = re.sub(r"(?s)/\*.*?\*/|--[^\n]*|#[^\n]*", "", piece).strip()
        if without_comments:
            statements.append(piece)
        buf.clear()

    while i < n:
        c = text[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote != "`" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
        elif c in "'\"`":
            quote = c
            buf.append(c)
            i += 1
        elif text.startswith("--", i) or c == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            buf.append(text[i:end])
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            buf.append(text[i:end])
            i = end
        elif c == ";":
            flush()
            i += 1
        else:
            buf.append(c)
            i += 1
    flush()
    return statements


class SessionError(Exception):
    pass


def apply_row_limit(sql: str, limit: int) -> tuple:
    """Add LIMIT to a single plain SELECT/WITH that has none. Returns (sql, applied).

    Anything else (several statements, an existing LIMIT, SHOW, DESCRIBE...) is left as written.
    """
    body = sql.strip().rstrip(";").strip()
    if not re.match(r"(?is)^(select|with)\b", body):
        return sql, False
    if ";" in body or re.search(r"(?i)\blimit\b", body):
        return sql, False
    # The newline keeps a trailing "-- comment" from swallowing the LIMIT.
    return f"{body}\nLIMIT {limit};", True


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def free_port() -> int:
    for _ in range(100):
        candidate = 20000 + int.from_bytes(os.urandom(2), "big") % 5000
        if not port_open(candidate):
            return candidate
    raise SessionError("No free local port found.")


def gateway_env() -> dict:
    env = dict(os.environ)
    env["AKEYLESS_GATEWAY_URL"] = GATEWAY_URL
    return env


def lookup_item(name: str) -> tuple:
    """Return (host, database name) for a producer item."""
    proc = subprocess.run(
        ["akeyless", "list-items", "--filter", ITEM_FILTER, "--type", "dynamic-secret",
         "--profile", PROFILE, "--json"],
        capture_output=True, text=True, timeout=120, env=gateway_env(),
    )
    if proc.returncode != 0:
        raise SessionError("Akeyless lookup failed: " + (proc.stderr or proc.stdout).strip())
    for item in json.loads(proc.stdout).get("items", []):
        if item.get("item_name") == name:
            details = item["item_general_info"]["secure_remote_access_details"]
            if details.get("host") and details.get("db_name"):
                return details["host"][0], details["db_name"]
    raise SessionError("This database is not in your Akeyless profile. Check access in the portal.")


def get_credentials(name: str) -> tuple:
    """Return a fresh temporary (user, password) for a producer item."""
    proc = subprocess.run(
        ["akeyless", "get-dynamic-secret-value", "--name", name, "--profile", PROFILE, "--json"],
        capture_output=True, text=True, timeout=120, env=gateway_env(),
    )
    if proc.returncode != 0:
        raise SessionError("Could not get a temporary credential: " + (proc.stderr or proc.stdout).strip())
    cred = json.loads(proc.stdout)
    user = cred.get("user") or cred.get("username")
    password = cred.get("password")
    if not user or not password:
        raise SessionError("Akeyless returned no usable credential.")
    return user, password


MYSQL_BATCH_ESCAPES = {ord("0"): 0, ord("b"): 8, ord("n"): 10, ord("r"): 13,
                       ord("t"): 9, ord("Z"): 26, ord("\\"): 92}


def unescape_batch(field: bytes) -> bytes:
    """Undo mysql --batch escaping (\\n, \\t, \\0, \\\\ ...) on one raw field."""
    out = bytearray()
    i = 0
    while i < len(field):
        c = field[i]
        if c == 0x5C and i + 1 < len(field):  # backslash
            nxt = field[i + 1]
            out.append(MYSQL_BATCH_ESCAPES.get(nxt, nxt))
            i += 2
        else:
            out.append(c)
            i += 1
    return bytes(out)


def render_field(raw: bytes) -> str:
    """Text values show as text. Binary values (invalid UTF-8 or control bytes) show as 0x hex."""
    value = unescape_batch(raw)
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return "0x" + value.hex()
    if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text):
        return "0x" + value.hex()
    return text


def parse_batch_output(raw: bytes, max_rows: int = MAX_ROWS_SHOWN) -> dict:
    """Parse `mysql --batch` output (tab-separated, values escaped) into columns and rows."""
    # Rows and fields are split on the raw bytes: mysql escapes tabs and newlines inside values.
    lines = [line for line in raw.split(b"\n") if line != b""]
    if not lines:
        return {"columns": [], "rows": [], "row_count": 0, "truncated": False, "csv": ""}

    records = [[render_field(f) for f in line.split(b"\t")] for line in lines]
    header, body = records[0], records[1:]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    writer.writerows(body)

    return {
        "columns": header,
        "rows": body[:max_rows],
        "row_count": len(body),
        "truncated": len(body) > max_rows,
        "csv": buf.getvalue(),
    }


CONNECTION_ERROR_MARKERS = ("Lost connection", "Can't connect", "gone away", "ERROR 2003", "ERROR 2013")


class TunnelSession:
    """One Akeyless tunnel and one MySQL login for the selected target, reused across queries."""

    def __init__(self):
        self.lock = threading.RLock()
        self.proc = None
        self.stdin_keepalive = None
        self.log_path = None
        self.port = None
        self.user = None
        self.password = None
        self.target = None      # producer item name of the open tunnel
        self.db_name = None     # database name of the open tunnel
        self.opened_at = None
        self.last_used = None
        self.running = None     # the mysql process of the query in progress, if any
        self.cancel_requested = False

    # ---- state ----------------------------------------------------------
    def _tunnel_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None and self.port is not None and port_open(self.port)

    def status(self) -> dict:
        connected = self._tunnel_alive()
        now = time.time()
        return {
            "connected": connected,
            "target": self.target if connected else None,
            "db_name": self.db_name if connected else None,
            "port": self.port if connected else None,
            "since_seconds": int(now - self.opened_at) if connected and self.opened_at else None,
            "idle_seconds": int(now - self.last_used) if connected and self.last_used else None,
            "idle_close_after_seconds": IDLE_CLOSE_SECONDS,
        }

    # ---- open / close ---------------------------------------------------
    def _open_locked(self, name: str):
        if self._tunnel_alive() and self.target == name:
            return
        self._close_locked()

        host, db_name = lookup_item(name)
        user, password = get_credentials(name)
        port = free_port()

        fd, log_path = tempfile.mkstemp(prefix="wix-billing-ui-", suffix=".log")
        os.close(fd)

        env = dict(os.environ)
        env.pop("AKEYLESS_GATEWAY_URL", None)  # same as db-akeyless-connect.sh before connect
        cmd = [
            "script", "-q", log_path,
            "akeyless", "connect", "-t", host, "-v", SSH_GATEWAY, "-n", name,
            f"-T=-L :{port}:{host}", "-c", CERT_ISSUER, "--profile", PROFILE,
        ]
        # `script` gives akeyless the pseudo-terminal ssh needs. Its stdin stays
        # open (a pipe we never write to), as it does in the terminal session.
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env, start_new_session=True,
        )

        deadline = time.time() + TUNNEL_READY_SECONDS
        while not port_open(port):
            if proc.poll() is not None:
                os.remove(log_path)
                raise SessionError("The Akeyless tunnel exited before it was ready.")
            if time.time() > deadline:
                self._kill_process(proc)
                os.remove(log_path)
                raise SessionError("The Akeyless tunnel did not come up in time.")
            time.sleep(1)

        self.proc = proc
        self.stdin_keepalive = proc.stdin
        self.log_path = log_path
        self.port = port
        self.user = user
        self.password = password
        self.target = name
        self.db_name = db_name
        self.opened_at = time.time()
        self.last_used = time.time()

    @staticmethod
    def _kill_process(proc):
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def _close_locked(self):
        if self.proc is not None:
            self._kill_process(self.proc)
        if self.port is not None:
            subprocess.run(["pkill", "-f", f"akeyless connect.*:{self.port}:"],
                           capture_output=True)
        if self.stdin_keepalive is not None:
            try:
                self.stdin_keepalive.close()
            except OSError:
                pass
        if self.log_path and os.path.exists(self.log_path):
            os.remove(self.log_path)
        self.proc = None
        self.stdin_keepalive = None
        self.log_path = None
        self.port = None
        self.user = None
        self.password = None
        self.target = None
        self.db_name = None
        self.opened_at = None
        self.last_used = None

    def disconnect(self) -> dict:
        with self.lock:
            self._close_locked()
            return self.status()

    def shutdown(self):
        # Called at exit: don't wait for a running query.
        self._close_locked()

    def close_if_idle(self):
        with self.lock:
            if self.proc is not None and self.last_used and time.time() - self.last_used > IDLE_CLOSE_SECONDS:
                self._close_locked()

    # ---- queries --------------------------------------------------------
    def _mysql(self, sql: str) -> tuple:
        """Run the query in a mysql client process. Returns (returncode, stdout, stderr).

        The process is stored in self.running so cancel() can stop it.
        """
        env = dict(os.environ)
        env["MYSQL_PWD"] = self.password
        env["PATH"] = MYSQL_BIN_DIR + os.pathsep + env.get("PATH", "")
        proc = subprocess.Popen(
            ["mysql", "--protocol=TCP", "-h", "127.0.0.1", "-P", str(self.port), "-u", self.user,
             self.db_name, "--batch", "-e", "SET SESSION TRANSACTION READ ONLY; " + sql],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        self.running = proc
        try:
            out_bytes, err_bytes = proc.communicate(timeout=QUERY_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        finally:
            self.running = None
        # Keep stdout as raw bytes: binary columns are rendered as hex by parse_batch_output.
        err = err_bytes.decode("utf-8", errors="replace")
        return proc.returncode, out_bytes, err

    def cancel(self) -> dict:
        """Stop the query in progress. The tunnel stays connected. Does not take the lock."""
        self.cancel_requested = True
        proc = self.running
        if proc is not None and proc.poll() is None:
            proc.kill()
            return {"cancelled": True}
        return {"cancelled": False}

    def query(self, name: str, sql: str, max_rows: int = MAX_ROWS_SHOWN) -> dict:
        with self.lock:
            # cancel_requested is reset once per request (in the handler), not per statement,
            # so a Stop pressed between statements still stops the rest.
            for attempt in (1, 2):
                if self.cancel_requested:
                    return {"stopped": True, "message": "Query stopped. The tunnel is still connected."}
                try:
                    self._open_locked(name)
                except SessionError as err:
                    return {"error": str(err)}
                except subprocess.TimeoutExpired:
                    return {"error": "Connecting to Akeyless timed out."}
                if self.cancel_requested:  # Stop pressed while the tunnel was opening
                    return {"stopped": True, "message": "Query stopped. The tunnel is still connected."}

                try:
                    returncode, out, err = self._mysql(sql)
                except subprocess.TimeoutExpired:
                    self._close_locked()
                    return {"error": f"Query timed out after {QUERY_TIMEOUT_SECONDS}s. The tunnel was closed."}

                self.last_used = time.time()
                if self.cancel_requested:
                    return {"stopped": True, "message": "Query stopped. The tunnel is still connected."}
                if returncode == 0:
                    result = parse_batch_output(out, max_rows)
                    result["db_name"] = self.db_name
                    return result

                stderr = err.strip()
                connection_lost = any(marker in stderr for marker in CONNECTION_ERROR_MARKERS)
                if attempt == 1 and connection_lost:
                    # The tunnel or login dropped: reopen once and retry.
                    self._close_locked()
                    continue
                return {"error": stderr or f"Query failed (exit {returncode})."}

        return {"error": "Query failed."}


SESSION = TunnelSession()


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MySQL Billing Query</title>
<style>
  :root {
    --bg: #f4f6fb; --panel: #ffffff; --fg: #1e2235; --muted: #6b7280; --line: #e2e6f0;
    --accent: #6366f1; --accent2: #06b6d4; --ok: #10b981; --warn: #f59e0b; --err: #ef4444;
    --zebra: #f8f9fe; --head: #eef0ff; --num: #4f46e5; --date: #0e7490; --code-bg: #fbfcff;
    --shadow: 0 8px 24px rgba(30,34,53,.08);
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg: #0b1020; --panel: #131a2e; --fg: #e5e9f5; --muted: #8b93a8; --line: #26304d;
      --accent: #818cf8; --accent2: #22d3ee; --ok: #34d399; --warn: #fbbf24; --err: #f87171;
      --zebra: #101729; --head: #1b2440; --num: #a5b4fc; --date: #67e8f9; --code-bg: #0e1526;
      --shadow: 0 8px 24px rgba(0,0,0,.4);
    }
  }
  :root[data-theme="dark"] {
    --bg: #0b1020; --panel: #131a2e; --fg: #e5e9f5; --muted: #8b93a8; --line: #26304d;
    --accent: #818cf8; --accent2: #22d3ee; --ok: #34d399; --warn: #fbbf24; --err: #f87171;
    --zebra: #101729; --head: #1b2440; --num: #a5b4fc; --date: #67e8f9; --code-bg: #0e1526;
    --shadow: 0 8px 24px rgba(0,0,0,.4);
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body { margin: 0; min-height: 100vh; background: var(--bg); color: var(--fg);
         font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; }
  header { padding: 22px 24px; color: #fff;
           background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 45%, #06b6d4 100%); }
  header .top { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
  header h1 { margin: 0; font-size: 20px; letter-spacing: .2px; }
  header p { margin: 4px 0 0; opacity: .9; font-size: 12.5px; }
  .lock { margin-left: 10px; padding: 6px 12px; border-radius: 999px; border: 1px solid rgba(255,255,255,.5);
          background: rgba(255,255,255,.15); color: #fff; font-size: 12.5px; font-weight: 600; cursor: pointer; }
  .lock:hover { background: rgba(255,255,255,.3); }
  .pill { display: inline-flex; align-items: center; gap: 8px; padding: 7px 14px; border-radius: 999px;
          background: rgba(255,255,255,.18); font-size: 12.5px; font-weight: 600; backdrop-filter: blur(4px); }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: #cbd5e1; box-shadow: 0 0 0 3px rgba(255,255,255,.25); }
  .dot.on { background: #34d399; box-shadow: 0 0 0 3px rgba(52,211,153,.35); }
  main { padding: 20px 24px 32px; max-width: 1400px; margin: 0 auto; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 14px; box-shadow: var(--shadow); padding: 16px; }
  .card + .card { margin-top: 16px; }
  .card h3 { margin: 0 0 10px; font-size: 13px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  .group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  .group:last-child { margin-bottom: 0; }
  .db-hint { display: inline-block; margin-bottom: 12px; padding: 6px 14px; border-radius: 999px; color: #fff;
             background: linear-gradient(135deg, #6366f1, #06b6d4); font-size: 12.5px; font-weight: 700;
             animation: db-hint-blink 1.1s steps(2, start) infinite; }
  .db-hint[hidden] { display: none !important; }
  .toast { position: fixed; top: 14px; left: 50%; transform: translateX(-50%); z-index: 100;
           padding: 9px 18px; border-radius: 999px; color: #fff; font-size: 13px; font-weight: 700;
           background: linear-gradient(135deg, #f59e0b, #ef4444); box-shadow: var(--shadow);
           animation: db-hint-blink 1s steps(2, start) infinite; }
  .toast[hidden] { display: none !important; }
  @keyframes db-hint-blink { 50% { opacity: .2; } }
  .tables-head { display: flex; align-items: center; gap: 10px; margin: 18px 0 10px; }
  .tables-toggle { flex: 1; display: flex; align-items: center; gap: 12px; padding: 11px 14px;
                   background: var(--head); border: 1px solid var(--line); border-radius: 10px;
                   color: var(--fg); font: 700 13px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                   text-transform: uppercase; letter-spacing: .6px; text-align: left; cursor: pointer; }
  .tables-toggle:hover { border-color: var(--accent); color: var(--accent); }
  .tables-toggle .chev { display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px;
                         border-radius: 50%; color: #fff; font-size: 12px; line-height: 1;
                         background: linear-gradient(135deg, #6366f1, #06b6d4); transition: transform .2s; }
  .tables-toggle[aria-expanded="false"] .chev { transform: rotate(-90deg); }
  .ac { position: absolute; z-index: 50; min-width: 240px; max-width: 440px; max-height: 280px; overflow: auto;
        padding: 4px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; box-shadow: var(--shadow);
        font: 12.5px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .ac-item { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 6px 10px;
             border-radius: 7px; cursor: pointer; color: var(--fg); }
  .ac-item.active { background: linear-gradient(135deg, rgba(99,102,241,.22), rgba(6,182,212,.22)); }
  .ac-kind { font: 600 10.5px -apple-system, BlinkMacSystemFont, sans-serif; padding: 2px 8px; border-radius: 999px;
             color: #fff; white-space: nowrap; }
  .ac-kind.table { background: #6366f1; }
  .ac-kind.column { background: #0891b2; }
  .ac-foot { padding: 6px 10px 4px; color: var(--muted); font: 11px -apple-system, BlinkMacSystemFont, sans-serif;
             border-top: 1px solid var(--line); margin-top: 4px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; color: var(--muted); font-size: 13px; }
  button.chip { padding: 4px 10px; font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                color: var(--num); background: var(--head); border: 1px solid var(--line); border-radius: 999px; }
  .group-name { min-width: 130px; font-size: 12.5px; font-weight: 700; color: var(--accent); }
  textarea { width: 100%; min-height: 150px; padding: 14px; border: 1px solid var(--line); border-radius: 10px;
             background: var(--code-bg); color: var(--fg); resize: vertical; outline: none;
             font: 13px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(99,102,241,.2); }
  .bar { display: flex; gap: 10px; align-items: center; margin-top: 12px; flex-wrap: wrap; }
  button { padding: 8px 16px; border-radius: 9px; border: 1px solid var(--line); background: var(--panel);
           color: var(--fg); cursor: pointer; font: inherit; font-weight: 600; transition: transform .05s, filter .15s; }
  button:hover:not(:disabled) { filter: brightness(1.06); }
  button:active:not(:disabled) { transform: translateY(1px); }
  button:disabled { opacity: .5; cursor: default; }
  button.db { padding: 6px 12px; font-size: 12.5px; font-weight: 600; }
  button.db.sel { border: none; color: #fff; background: linear-gradient(135deg, #6366f1, #06b6d4);
                  box-shadow: 0 4px 12px rgba(99,102,241,.35); }
  button.db.live:not(.sel) { border-color: var(--ok); color: var(--ok); }
  button.primary { border: none; color: #fff; background: linear-gradient(135deg, #6366f1, #06b6d4); }
  button.stop { border: none; color: #fff; background: linear-gradient(135deg, #ef4444, #f97316); }
  button.danger { color: var(--err); border-color: color-mix(in srgb, var(--err) 40%, var(--line)); }
  #status { color: var(--muted); font-size: 13px; }
  .limit { display: inline-flex; align-items: center; gap: 8px; color: var(--muted); font-size: 13px; }
  .limit input { width: 96px; padding: 6px 8px; border-radius: 8px; border: 1px solid var(--line);
                 background: var(--code-bg); color: var(--fg); font: inherit; }
  .hint { color: var(--muted); font-size: 12px; margin-left: auto; }
  #error { margin-top: 12px; padding: 12px 14px; border-radius: 10px; white-space: pre-wrap; display: none;
           color: var(--err); background: color-mix(in srgb, var(--err) 10%, transparent);
           border: 1px solid color-mix(in srgb, var(--err) 35%, transparent);
           font: 12.5px/1.5 ui-monospace, Menlo, Consolas, monospace; }
  #error.show { display: block; }
  .results-head { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
  .results-head h2 { margin: 0; font-size: 15px; }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
  .tabs[hidden] { display: none !important; }
  .qtab { display: inline-flex; align-items: center; gap: 8px; max-width: 280px; padding: 6px 6px 6px 12px;
          border-radius: 9px; border: 1px solid var(--line); background: var(--head); color: var(--fg);
          font: 12.5px/1.2 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; cursor: pointer; }
  .qtab:hover { border-color: var(--accent); }
  .qtab.active { border-color: transparent; color: #fff; background: linear-gradient(135deg, #6366f1, #06b6d4); }
  .qtab.err .qtitle { color: var(--err); }
  .qtab.active.err .qtitle { color: #fff; text-decoration: underline; }
  .qtitle { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .qclose { border: none; background: transparent; color: inherit; font-size: 15px; line-height: 1;
            padding: 0 4px; opacity: .75; cursor: pointer; }
  .qclose:hover { opacity: 1; }
  .count { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
           background: color-mix(in srgb, var(--ok) 16%, transparent); color: var(--ok); }
  .count.none { background: var(--head); color: var(--muted); }
  #filter { margin-left: auto; min-width: 220px; padding: 8px 12px; border-radius: 9px; border: 1px solid var(--line);
            background: var(--code-bg); color: var(--fg); outline: none; font: inherit; }
  #filter:focus { border-color: var(--accent2); box-shadow: 0 0 0 3px rgba(34,211,238,.2); }
  .table-wrap { overflow: auto; max-height: 60vh; border-radius: 10px; border: 1px solid var(--line);
                scrollbar-width: auto; scrollbar-color: var(--accent) var(--head); }
  /* Always-visible scrollbars, so wide results clearly scroll sideways */
  .table-wrap::-webkit-scrollbar { width: 12px; height: 12px; }
  .table-wrap::-webkit-scrollbar-track { background: var(--head); }
  .table-wrap::-webkit-scrollbar-thumb { background: var(--accent); border-radius: 999px; border: 2px solid var(--head); }
  .table-wrap::-webkit-scrollbar-corner { background: var(--head); }
  .hscroll { display: block; width: 100%; margin-top: 10px; accent-color: var(--accent); cursor: ew-resize; }
  .hscroll[hidden] { display: none !important; }
  table { border-collapse: separate; border-spacing: 0; width: 100%;
          font: 12.5px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  th, td { padding: 8px 12px; border-bottom: 1px solid var(--line); text-align: left; white-space: nowrap;
           max-width: 420px; overflow: hidden; text-overflow: ellipsis; }
  th { position: sticky; top: 0; z-index: 1; background: var(--head); color: var(--accent);
       font-weight: 700; text-transform: uppercase; font-size: 11px; letter-spacing: .6px; }
  th .th-tools { display: inline-flex; gap: 4px; margin-left: 8px; vertical-align: middle; }
  .col-btn { padding: 0 6px; height: 22px; min-width: 24px; font: 12px/1 -apple-system, BlinkMacSystemFont, sans-serif;
             text-transform: none; border-radius: 6px; color: var(--num); background: var(--panel);
             border: 1px solid var(--line); cursor: pointer; }
  .col-btn:hover { border-color: var(--accent); }
  .col-btn.on { background: var(--accent); border-color: var(--accent); color: #fff; }
  td.wrap { white-space: pre-wrap; word-break: break-word; max-width: 640px; overflow: visible; text-overflow: clip; }
  tbody tr:nth-child(even) td { background: var(--zebra); }
  tbody tr:hover td { background: color-mix(in srgb, var(--accent) 10%, transparent); }
  td.num { color: var(--num); text-align: right; font-variant-numeric: tabular-nums; }
  td.date { color: var(--date); }
  td.null { color: var(--muted); font-style: italic; }
  .empty { padding: 40px; text-align: center; color: var(--muted); }
  footer { margin-top: 14px; color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<div id="connecting" class="toast" hidden>● Connecting…</div>
<header>
  <div class="top">
    <div>
      <h1>MySQL Billing Query</h1>
      <p>Read-only sessions through Akeyless. One tunnel stays open for the selected database.</p>
    </div>
    <div class="pill"><span class="dot" id="dot"></span><span id="conn-text">Checking tunnel…</span></div>
    <button id="lock" class="lock" title="Log out of this page">🔒 Lock</button>
  </div>
</header>

<main>
  <section class="card">
    <h3>Database</h3>
    <div class="db-hint" id="db-hint">Choose a database to connect</div>
    <div id="targets"></div>
    <div class="tables-head">
      <button id="toggle-tables" class="tables-toggle" aria-expanded="true" title="Click to collapse or expand">
        <span class="chev" aria-hidden="true">▾</span>
        <span id="tables-title">Tables</span>
      </button>
      <button id="refresh-tables" class="db" hidden>↻ Refresh</button>
    </div>
    <div id="tables-body">
      <div class="chips" id="tables-list">Press a database to list its tables.</div>
    </div>
  </section>

  <section class="card" style="margin-top:16px">
    <textarea id="sql" spellcheck="false" aria-label="SQL query"></textarea>
    <div class="bar">
      <button id="run" class="primary">▶ Run</button>
      <button id="stop" class="stop" hidden>■ Stop query</button>
      <label class="limit" title="Plain SELECTs without a LIMIT are capped at this many rows">Max rows
      <input id="maxrows" type="text" inputmode="numeric" maxlength="5" value="1000"></label>
    <button id="disconnect" class="danger" disabled>Disconnect</button>
      <button id="download" disabled>⬇ Download CSV</button>
      <span id="status"></span>
      <span class="hint">Cmd/Ctrl+Enter runs · Esc stops</span>
    </div>
    <div id="error"></div>
  </section>

  <section class="card" style="margin-top:16px">
    <div class="tabs" id="tabs" hidden></div>
    <div class="results-head">
      <h2>Results</h2>
      <span class="count none" id="count">no results yet</span>
      <input id="filter" type="search" placeholder="Filter rows…" aria-label="Filter rows" disabled>
    </div>
    <div class="table-wrap"><table id="result"></table></div>
    <input type="range" id="hscroll" class="hscroll" min="0" max="100" value="0" hidden aria-label="Scroll columns sideways">
    <div class="empty" id="empty">Run a query to see rows here.</div>
  </section>
  <footer id="foot"></footer>
</main>

<script>
  const TARGETS = __TARGETS__;
  const DEFAULT_SQL = __DEFAULT_SQL__;
  const DEFAULT_TARGET = __DEFAULT_TARGET__;

  const sqlEl = document.getElementById("sql");
  const maxRowsEl = document.getElementById("maxrows");
  const MAX_ROWS_CEILING = 10000;

  // Digits only, at most 5 characters, and never above the ceiling.
  maxRowsEl.addEventListener("input", () => {
    let digits = maxRowsEl.value.replace(/\D/g, "").slice(0, 5);
    if (digits && Number(digits) > MAX_ROWS_CEILING) digits = String(MAX_ROWS_CEILING);
    maxRowsEl.value = digits;
  });
  const runBtn = document.getElementById("run");
  const stopBtn = document.getElementById("stop");
  const disconnectBtn = document.getElementById("disconnect");
  const dlBtn = document.getElementById("download");
  const statusEl = document.getElementById("status");
  const errorEl = document.getElementById("error");
  const table = document.getElementById("result");
  const countEl = document.getElementById("count");
  const filterEl = document.getElementById("filter");
  const emptyEl = document.getElementById("empty");
  const tableWrapEl = document.querySelector(".table-wrap");
  const hscrollEl = document.getElementById("hscroll");

  // Keeps the slider in step with the table: shown only when the table is wider than its box.
  function syncHscroll() {
    const max = tableWrapEl.scrollWidth - tableWrapEl.clientWidth;
    hscrollEl.hidden = max <= 0;
    if (max > 0) hscrollEl.value = Math.round((tableWrapEl.scrollLeft / max) * 100);
  }
  hscrollEl.addEventListener("input", () => {
    const max = tableWrapEl.scrollWidth - tableWrapEl.clientWidth;
    tableWrapEl.scrollLeft = (hscrollEl.value / 100) * max;
  });
  tableWrapEl.addEventListener("scroll", syncHscroll);
  window.addEventListener("resize", syncHscroll);
  const dot = document.getElementById("dot");
  const connText = document.getElementById("conn-text");
  const foot = document.getElementById("foot");
  const targetsEl = document.getElementById("targets");

  let lastCsv = null;
  let lastRows = [];
  let lastColumns = [];
  let lastRowCount = 0;
  let expandedCols = new Set();   // column indexes shown in full (wrapped)
  let currentShown = [];          // rows currently visible in the table (after the filter)
  let running = false;
  let connectedTarget = null;
  let selectedTarget = DEFAULT_TARGET;

  try {
    const saved = localStorage.getItem("billing-ui-target");
    if (saved && TARGETS.some(t => t.name === saved)) selectedTarget = saved;
  } catch (e) { /* storage unavailable: keep default */ }

  sqlEl.value = DEFAULT_SQL;

  function labelOf(name) {
    const t = TARGETS.find(x => x.name === name);
    return t ? (t.group + " · " + t.label) : name;
  }

  function fmt(secs) {
    if (secs == null) return "";
    if (secs < 60) return secs + "s";
    if (secs < 3600) return Math.floor(secs / 60) + "m " + (secs % 60) + "s";
    return Math.floor(secs / 3600) + "h " + Math.floor((secs % 3600) / 60) + "m";
  }

  function setStatus(text) { statusEl.textContent = text; }

  function showError(text) {
    errorEl.textContent = text;
    errorEl.classList.add("show");
  }
  function clearError() {
    errorEl.textContent = "";
    errorEl.classList.remove("show");
  }

  function buildTargets() {
    const groups = [];
    for (const t of TARGETS) {
      if (!groups.includes(t.group)) groups.push(t.group);
    }
    targetsEl.textContent = "";
    for (const g of groups) {
      const row = document.createElement("div");
      row.className = "group";
      const name = document.createElement("span");
      name.className = "group-name";
      name.textContent = g;
      row.appendChild(name);
      for (const t of TARGETS.filter(x => x.group === g)) {
        const btn = document.createElement("button");
        btn.className = "db";
        btn.dataset.name = t.name;
        btn.textContent = t.label;
        btn.title = t.name;
        btn.addEventListener("click", () => pickDatabase(t.name));
        row.appendChild(btn);
      }
      targetsEl.appendChild(row);
    }
    paintTargets();
  }

  function paintTargets() {
    for (const btn of targetsEl.querySelectorAll("button.db")) {
      const name = btn.dataset.name;
      btn.classList.toggle("sel", name === selectedTarget);
      btn.classList.toggle("live", name === connectedTarget && name !== selectedTarget);
    }
  }

  function selectTarget(name) {
    if (running) return;
    selectedTarget = name;
    try { localStorage.setItem("billing-ui-target", name); } catch (e) { /* ignore */ }
    paintTargets();
    setStatus(connectedTarget === name ? "" : "Selected " + labelOf(name) + ". Run to connect.");
  }

  function applyConnState(s) {
    connectedTarget = s.connected ? s.target : null;
    dot.classList.toggle("on", !!s.connected);
    if (s.connected) {
      connText.textContent = labelOf(s.target) + " · up " + fmt(s.since_seconds) + " · idle " + fmt(s.idle_seconds);
      foot.textContent = "Tunnel closes after " + fmt(s.idle_close_after_seconds) +
        " without queries, on Disconnect, or when you run a query on another database.";
    } else {
      connText.textContent = "Not connected (opens on your first query)";
      foot.textContent = "";
    }
    disconnectBtn.disabled = !s.connected || running;
    paintTargets();
  }

  async function refreshStatus() {
    try {
      const r = await fetch("/api/status");
      if (r.status === 401) { location.reload(); return; }
      applyConnState(await r.json());
    } catch (e) {
      connText.textContent = "UI server not reachable";
    }
  }

  // A 401 means the login expired: reload to show the login page.
  async function post(path, body) {
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    if (r.status === 401) {
      location.reload();
      return { error: "Your login expired. Log in again." };
    }
    return r.json();
  }

  function cellClass(value) {
    if (value === "NULL") return "null";
    if (/^-?\d+(\.\d+)?$/.test(value)) return "num";
    if (/^\d{4}-\d{2}-\d{2}/.test(value)) return "date";
    return "";
  }

  function renderRows(rows, filter) {
    table.textContent = "";
    if (!lastColumns.length) return;
    const shown = filter
      ? rows.filter(r => r.some(c => c.toLowerCase().includes(filter)))
      : rows;
    currentShown = shown;
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    lastColumns.forEach((col, ci) => {
      const th = document.createElement("th");
      const label = document.createElement("span");
      label.textContent = col;
      const tools = document.createElement("span");
      tools.className = "th-tools";

      const open = expandedCols.has(ci);
      const expandBtn = document.createElement("button");
      expandBtn.className = "col-btn" + (open ? " on" : "");
      expandBtn.textContent = open ? "⤡" : "⤢";
      expandBtn.title = open ? "Collapse column" : "Expand column values";
      expandBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        if (expandedCols.has(ci)) expandedCols.delete(ci);
        else expandedCols.add(ci);
        renderRows(lastRows, filterEl.value.trim().toLowerCase());
      });

      const copyBtn = document.createElement("button");
      copyBtn.className = "col-btn";
      copyBtn.textContent = "⧉";
      copyBtn.title = "Copy the values shown in this column";
      copyBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        copyText(currentShown.map(r => (r[ci] ?? "")).join("\n"), copyBtn);
      });

      tools.append(expandBtn, copyBtn);
      th.append(label, tools);
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const row of shown) {
      const tr = document.createElement("tr");
      row.forEach((cell, ci) => {
        const td = document.createElement("td");
        td.textContent = cell;
        td.title = cell;
        td.className = cellClass(cell) + (expandedCols.has(ci) ? " wrap" : "");
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    emptyEl.style.display = "none";
    countEl.textContent = filter
      ? shown.length + " of " + lastRows.length + " rows"
      : lastRowCount + " row" + (lastRowCount === 1 ? "" : "s");
    countEl.classList.remove("none");
    requestAnimationFrame(syncHscroll);
  }

  function copyText(text, btn) {
    const done = () => {
      btn.textContent = "✓";
      setTimeout(() => { btn.textContent = "⧉"; }, 1200);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      done();
    } catch (err) {
      showError("Copy failed: " + err);
    }
    ta.remove();
  }

  // ---- result tabs: one per statement, closable, at most MAX_TABS ----
  const MAX_TABS = 10;
  const tabsEl = document.getElementById("tabs");
  let tabs = [];
  let activeTabId = null;
  let tabSeq = 0;

  function tabTitle(sql, n) {
    const flat = sql.replace(/\s+/g, " ").trim();
    return n + ". " + (flat.length > 34 ? flat.slice(0, 34) + "…" : flat);
  }

  function addResults(results) {
    let firstNew = null;
    for (const r of results) {
      // At the limit, the oldest tab makes room for the new one.
      if (tabs.length >= MAX_TABS) removeTab(tabs[0].id);
      tabSeq += 1;
      const rows = r.rows || [];
      tabs.push({
        id: tabSeq,
        title: tabTitle(r.sql || "", tabSeq),
        sql: r.sql || "",
        columns: r.columns || [],
        rows,
        rowCount: r.row_count ?? rows.length,
        csv: r.csv || "",
        truncated: !!r.truncated,
        error: r.error || null,
        message: r.stopped ? (r.message || "Query stopped.") : "",
        autoLimit: r.auto_limit,
        capped: !!r.capped,
        dbName: r.db_name,
        expanded: new Set(),
      });
      if (firstNew === null) firstNew = tabSeq;
    }
    if (firstNew !== null) showTab(firstNew);
    renderTabBar();
  }

  function tabInfo(tab) {
    let msg = "Done on " + (tab.dbName || labelOf(selectedTarget));
    if (tab.truncated) msg += " · showing first " + tab.rows.length + "; download has all rows";
    if (tab.autoLimit) {
      msg += tab.capped
        ? " · capped at " + tab.autoLimit + " rows (raise Max rows or add your own LIMIT)"
        : " · auto LIMIT " + tab.autoLimit;
    }
    return msg;
  }

  function showTab(id) {
    const tab = tabs.find(t => t.id === id);
    if (!tab) return;
    activeTabId = id;
    lastColumns = tab.columns;
    lastRows = tab.rows;
    lastRowCount = tab.rowCount;
    lastCsv = tab.csv;
    expandedCols = tab.expanded;
    filterEl.value = "";
    clearError();
    table.textContent = "";
    emptyEl.style.display = "block";
    countEl.classList.add("none");
    if (tab.error) {
      showError(tab.error);
      countEl.textContent = "error";
      emptyEl.textContent = "This query did not return rows. See the error above.";
      filterEl.disabled = true;
      dlBtn.disabled = true;
    } else if (tab.message) {
      countEl.textContent = "stopped";
      emptyEl.textContent = tab.message;
      filterEl.disabled = true;
      dlBtn.disabled = true;
    } else if (!tab.columns.length) {
      countEl.textContent = "0 rows";
      emptyEl.textContent = "Query ran. It returned no rows.";
      filterEl.disabled = true;
      dlBtn.disabled = true;
    } else {
      emptyEl.style.display = "none";
      filterEl.disabled = false;
      dlBtn.disabled = !lastCsv;
      renderRows(lastRows, "");
    }
    if (tab.error) setStatus("Failed: " + tab.title);
    else setStatus(tabInfo(tab));
    renderTabBar();
  }

  function removeTab(id) {
    const idx = tabs.findIndex(t => t.id === id);
    if (idx < 0) return;
    tabs.splice(idx, 1);
    if (activeTabId === id) {
      const next = tabs[idx] || tabs[idx - 1];
      if (next) showTab(next.id);
      else clearResults();
    }
    renderTabBar();
  }

  function clearResults() {
    activeTabId = null;
    lastColumns = [];
    lastRows = [];
    lastRowCount = 0;
    lastCsv = null;
    expandedCols = new Set();
    table.textContent = "";
    filterEl.disabled = true;
    filterEl.value = "";
    dlBtn.disabled = true;
    countEl.textContent = "no results yet";
    countEl.classList.add("none");
    emptyEl.style.display = "block";
    emptyEl.textContent = "Run a query to see rows here.";
    clearError();
  }

  function renderTabBar() {
    tabsEl.textContent = "";
    tabsEl.hidden = tabs.length === 0;
    for (const tab of tabs) {
      const chip = document.createElement("div");
      chip.className = "qtab" + (tab.id === activeTabId ? " active" : "") + (tab.error ? " err" : "");
      chip.title = tab.sql;
      const label = document.createElement("span");
      label.className = "qtitle";
      label.textContent = tab.title;
      const close = document.createElement("button");
      close.className = "qclose";
      close.textContent = "×";
      close.title = "Close this result";
      close.addEventListener("click", (e) => {
        e.stopPropagation();
        removeTab(tab.id);
      });
      chip.append(label, close);
      chip.addEventListener("click", () => showTab(tab.id));
      tabsEl.appendChild(chip);
    }
  }

  function setRunning(on) {
    running = on;
    runBtn.hidden = on;
    stopBtn.hidden = !on;
    stopBtn.disabled = false;
    disconnectBtn.disabled = on || !connectedTarget;
    for (const b of targetsEl.querySelectorAll("button.db")) b.disabled = on;
  }

  async function runQuery() {
    // Run only the highlighted text when there is a selection, otherwise the whole box.
    const selected = sqlEl.value.slice(sqlEl.selectionStart, sqlEl.selectionEnd).trim();
    const usingSelection = selected.length > 0;
    const sql = usingSelection ? selected : sqlEl.value.trim();
    if (!sql || running) return;
    setRunning(true);
    dlBtn.disabled = true;
    clearError();
    setStatus("Running " + (usingSelection ? "selection" : "query") + " on " + labelOf(selectedTarget) + "…");
    if (connectedTarget !== selectedTarget) setConnecting(selectedTarget);
    emptyEl.style.display = "block";
    emptyEl.textContent = "Running…";
    table.textContent = "";
    const started = Date.now();
    try {
      const maxRows = Math.max(1, Math.min(MAX_ROWS_CEILING, parseInt(maxRowsEl.value, 10) || 1000));
      const data = await post("/api/query", { sql, target: selectedTarget, max_rows: maxRows });
      const secs = ((Date.now() - started) / 1000).toFixed(1);
      if (data.error) {
        showError(data.error);
        setStatus("Failed after " + secs + "s");
        return;
      }
      const results = data.results || [];
      addResults(results);
      const failed = results.filter(r => r.error).length;
      const stopped = results.some(r => r.stopped);
      let msg = (stopped ? "Stopped" : "Done") + " in " + secs + "s · " + results.length +
        " quer" + (results.length === 1 ? "y" : "ies");
      if (failed) msg += " · " + failed + " failed";
      setStatus(msg);
    } catch (err) {
      showError(String(err));
      setStatus("Request failed");
    } finally {
      setConnecting(null);
      setRunning(false);
      refreshStatus();
    }
  }

  async function stopQuery() {
    if (!running) return;
    stopBtn.disabled = true;
    setStatus("Stopping…");
    await post("/api/cancel");
  }

  runBtn.addEventListener("click", runQuery);
  stopBtn.addEventListener("click", stopQuery);
  sqlEl.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") runQuery();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && running) stopQuery();
  });

  disconnectBtn.addEventListener("click", async () => {
    disconnectBtn.disabled = true;
    await post("/api/disconnect");
    setStatus("Disconnected");
    refreshStatus();
  });

  filterEl.addEventListener("input", () => {
    renderRows(lastRows, filterEl.value.trim().toLowerCase());
  });

  dlBtn.addEventListener("click", () => {
    if (!lastCsv) return;
    const blob = new Blob([lastCsv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "billing_query.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  const tablesListEl = document.getElementById("tables-list");
  const tablesTitleEl = document.getElementById("tables-title");
  const refreshTablesBtn = document.getElementById("refresh-tables");
  let tablesFor = null;
  let tablesReq = 0;

  const connectingEl = document.getElementById("connecting");
  function setConnecting(name) {
    if (name) {
      connectingEl.textContent = "● Connecting to " + labelOf(name) + "…";
      connectingEl.hidden = false;
    } else {
      connectingEl.hidden = true;
    }
  }

  function pickDatabase(name) {
    if (running) return;
    document.getElementById("db-hint").hidden = true;
    selectTarget(name);
    loadTables(name);
  }

  // Lists the tables of one database. Fetched fresh on every call. A newer call wins.
  async function loadTables(name) {
    if (running) return;
    const req = ++tablesReq;
    tablesFor = name;
    refreshTablesBtn.hidden = false;
    tablesTitleEl.textContent = "Tables in " + labelOf(name);
    tablesListEl.textContent = "Loading tables…";
    if (connectedTarget !== name) setConnecting(name);
    try {
      const data = await post("/api/schema", { target: name });
      setConnecting(null);
      if (req !== tablesReq) return;
      if (data.error) {
        tablesListEl.textContent = data.error;
        return;
      }
      schema = { target: name, tables: data.tables, columns: data.columns };
      renderChips(name, data.tables);
      refreshStatus();
    } catch (err) {
      setConnecting(null);
      if (req === tablesReq) tablesListEl.textContent = String(err);
    }
  }

  function renderChips(name, tables) {
    tablesTitleEl.textContent = "Tables in " + labelOf(name) + " · " + tables.length;
    tablesListEl.textContent = "";
    if (!tables.length) {
      tablesListEl.textContent = "No tables in this database.";
      return;
    }
    for (const tbl of tables) {
      const chip = document.createElement("button");
      chip.className = "chip";
      chip.textContent = tbl;
      chip.title = "Put a SELECT for this table in the query box";
      chip.addEventListener("click", () => {
        sqlEl.value = "SELECT * FROM " + tbl + " LIMIT 100;";
        sqlEl.focus();
      });
      tablesListEl.appendChild(chip);
    }
  }

  refreshTablesBtn.addEventListener("click", () => {
    if (tablesFor) loadTables(tablesFor);
  });

  const toggleTablesBtn = document.getElementById("toggle-tables");
  const tablesBodyEl = document.getElementById("tables-body");
  function setTablesOpen(open) {
    tablesBodyEl.hidden = !open;
    toggleTablesBtn.setAttribute("aria-expanded", String(open));
  }
  toggleTablesBtn.addEventListener("click", () => {
    setTablesOpen(tablesBodyEl.hidden);
  });
  setTablesOpen(true);

  // ---- autocomplete (tables and columns of the connected database) ----
  let schema = null;          // { target, tables, columns } for the last listed database
  let acItems = [];
  let acIndex = 0;
  let acOpen = false;
  const acEl = document.createElement("div");
  acEl.className = "ac";
  acEl.hidden = true;
  acEl.setAttribute("role", "listbox");
  document.body.appendChild(acEl);

  // The word being typed before the caret, e.g. "tax_rate.am" -> { prefix, start, end }.
  function currentToken() {
    const end = sqlEl.selectionStart;
    const before = sqlEl.value.slice(0, end);
    const m = /([A-Za-z0-9_.]*)$/.exec(before);
    return { prefix: m[1], start: end - m[1].length, end };
  }

  // Tables used in the query, keyed by table name and by alias (lower case).
  function tableRefs(text) {
    const refs = {};
    const re = /\b(?:from|join|update|into)\s+([A-Za-z0-9_]+)(?:\s+(?:as\s+)?([A-Za-z0-9_]+))?/gi;
    const notAlias = /^(where|join|left|right|inner|outer|cross|on|group|order|limit|set|values|select|natural|using|having|union)$/i;
    let m;
    while ((m = re.exec(text))) {
      refs[m[1].toLowerCase()] = m[1];
      if (m[2] && !notAlias.test(m[2])) refs[m[2].toLowerCase()] = m[1];
    }
    return refs;
  }

  function matchItems(items, part) {
    const p = part.toLowerCase();
    const hits = items.filter(it => it.text.toLowerCase().includes(p));
    hits.sort((a, b) => {
      const sa = a.text.toLowerCase().startsWith(p) ? 0 : 1;
      const sb = b.text.toLowerCase().startsWith(p) ? 0 : 1;
      return sa - sb || a.text.localeCompare(b.text);
    });
    return hits.slice(0, 12);
  }

  function suggestions() {
    if (!schema || schema.target !== selectedTarget) return [];
    const { prefix } = currentToken();
    const dot = prefix.lastIndexOf(".");
    if (dot >= 0) {
      // "table." or "alias." -> columns of that table
      const qualifier = prefix.slice(0, dot).toLowerCase();
      const refs = tableRefs(sqlEl.value);
      const table = refs[qualifier] || schema.tables.find(t => t.toLowerCase() === qualifier);
      if (!table) return [];
      const cols = (schema.columns[table] || []).map(c => ({ kind: "column", text: c, detail: table }));
      return matchItems(cols, prefix.slice(dot + 1));
    }
    if (!prefix) return [];
    const tableItems = schema.tables.map(t => ({ kind: "table", text: t, detail: "" }));
    const refTables = [...new Set(Object.values(tableRefs(sqlEl.value)))];
    const colItems = refTables.flatMap(t => (schema.columns[t] || []).map(c => ({ kind: "column", text: c, detail: t })));
    return matchItems([...tableItems, ...colItems], prefix);
  }

  // Place the popup under the caret by measuring a hidden copy of the textarea.
  function caretPosition() {
    const style = getComputedStyle(sqlEl);
    const mirror = document.createElement("div");
    for (const p of ["fontFamily", "fontSize", "fontWeight", "lineHeight", "letterSpacing",
                     "paddingTop", "paddingLeft", "paddingRight", "borderTopWidth", "borderLeftWidth", "boxSizing"]) {
      mirror.style[p] = style[p];
    }
    mirror.style.position = "absolute";
    mirror.style.visibility = "hidden";
    mirror.style.whiteSpace = "pre-wrap";
    mirror.style.wordWrap = "break-word";
    mirror.style.width = sqlEl.clientWidth + "px";
    mirror.textContent = sqlEl.value.slice(0, sqlEl.selectionStart);
    const marker = document.createElement("span");
    marker.textContent = "​";
    mirror.appendChild(marker);
    document.body.appendChild(mirror);
    const box = sqlEl.getBoundingClientRect();
    const lineHeight = parseFloat(style.lineHeight) || 20;
    const top = box.top + window.scrollY + marker.offsetTop - sqlEl.scrollTop + lineHeight;
    const left = box.left + window.scrollX + marker.offsetLeft;
    mirror.remove();
    return { top, left };
  }

  function renderAc() {
    acEl.textContent = "";
    acItems.forEach((it, i) => {
      const row = document.createElement("div");
      row.className = "ac-item" + (i === acIndex ? " active" : "");
      row.setAttribute("role", "option");
      const name = document.createElement("span");
      name.textContent = it.text;
      const kind = document.createElement("span");
      kind.className = "ac-kind " + it.kind;
      kind.textContent = it.kind === "table" ? "table" : "column · " + it.detail;
      row.append(name, kind);
      // mousedown (not click) so the textarea keeps focus
      row.addEventListener("mousedown", (e) => {
        e.preventDefault();
        acIndex = i;
        acceptSuggestion();
      });
      acEl.appendChild(row);
    });
    const foot = document.createElement("div");
    foot.className = "ac-foot";
    foot.textContent = "Tab to accept · ↑ ↓ to move · Esc to close";
    acEl.appendChild(foot);
    const active = acEl.children[acIndex];
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  function closeAc() {
    acOpen = false;
    acItems = [];
    acEl.hidden = true;
  }

  function updateAc() {
    const items = suggestions();
    if (!items.length) {
      closeAc();
      return;
    }
    acItems = items;
    acIndex = 0;
    acOpen = true;
    renderAc();
    const pos = caretPosition();
    acEl.style.top = pos.top + "px";
    acEl.style.left = pos.left + "px";
    acEl.hidden = false;
  }

  function moveAc(step) {
    acIndex = (acIndex + step + acItems.length) % acItems.length;
    renderAc();
  }

  function acceptSuggestion() {
    const it = acItems[acIndex];
    if (!it) return;
    const { prefix, start, end } = currentToken();
    const dot = prefix.lastIndexOf(".");
    const partStart = dot >= 0 ? start + dot + 1 : start;
    sqlEl.setRangeText(it.text, partStart, end, "end");
    closeAc();
    sqlEl.focus();
  }

  sqlEl.addEventListener("input", updateAc);
  sqlEl.addEventListener("keydown", (e) => {
    if (acOpen) {
      if (e.key === "ArrowDown") { e.preventDefault(); moveAc(1); return; }
      if (e.key === "ArrowUp") { e.preventDefault(); moveAc(-1); return; }
      if (e.key === "Tab" && !e.shiftKey) { e.preventDefault(); acceptSuggestion(); return; }
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeAc(); return; }
    }
  });
  sqlEl.addEventListener("blur", () => setTimeout(closeAc, 150));

  document.getElementById("lock").addEventListener("click", async () => {
    await post("/api/logout");
    location.reload();
  });

  buildTargets();
  refreshStatus();
  setInterval(refreshStatus, 15000);
</script>
</body>
</html>
"""


# ---- local login -------------------------------------------------------
# The first visit asks you to set a password. Only a salted PBKDF2 hash is stored
# (auth.json, readable by you only). A login ends after 2 hours without activity;
# 5 wrong passwords lock the login for 60 seconds.

AUTH_FILE = Path(__file__).resolve().parent / "auth.json"
PBKDF2_ITERATIONS = 310000
SESSION_TTL_SECONDS = 2 * 3600  # idle timeout: any real activity renews it
SESSION_COOKIE = "mb_session"
MIN_PASSWORD_LENGTH = 8
MAX_FAILED_LOGINS = 5
LOGIN_LOCKOUT_SECONDS = 60

AUTH_LOCK = threading.Lock()
LOGIN_SESSIONS = {}                              # token -> expiry time
FAILED_LOGINS = {"count": 0, "locked_until": 0.0}


def load_auth():
    if not AUTH_FILE.exists():
        return None
    return json.loads(AUTH_FILE.read_text())


def hash_password(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def save_password(password: str):
    salt = secrets.token_bytes(16)
    AUTH_FILE.write_text(json.dumps({
        "salt": salt.hex(),
        "iterations": PBKDF2_ITERATIONS,
        "hash": hash_password(password, salt, PBKDF2_ITERATIONS),
    }))
    os.chmod(AUTH_FILE, 0o600)


def password_ok(password: str) -> bool:
    auth = load_auth()
    if not auth:
        return False
    expected = hash_password(password, bytes.fromhex(auth["salt"]), auth["iterations"])
    return hmac.compare_digest(expected, auth["hash"])


def open_login_session() -> str:
    token = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        LOGIN_SESSIONS[token] = time.time() + SESSION_TTL_SECONDS
    return token


def login_session_ok(token, renew: bool = True) -> bool:
    """True if the login is still valid. A valid login is renewed unless renew is False
    (used for the page's background status checks, which are not user activity)."""
    if not token:
        return False
    with AUTH_LOCK:
        expiry = LOGIN_SESSIONS.get(token)
        if expiry and expiry > time.time():
            if renew:
                LOGIN_SESSIONS[token] = time.time() + SESSION_TTL_SECONDS
            return True
        LOGIN_SESSIONS.pop(token, None)
        return False


def close_login_session(token):
    if token:
        with AUTH_LOCK:
            LOGIN_SESSIONS.pop(token, None)


def session_token_from(headers):
    jar = SimpleCookie()
    try:
        jar.load(headers.get("Cookie", ""))
    except Exception:
        return None
    morsel = jar.get(SESSION_COOKIE)
    return morsel.value if morsel else None


SETUP_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MySQL Billing Query · set password</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#f4f6fb;
         font:14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color:#1e2235; }
  .box { width:340px; padding:28px; background:#fff; border:1px solid #e2e6f0; border-radius:14px; box-shadow:0 8px 24px rgba(30,34,53,.08); }
  h1 { margin:0 0 6px; font-size:18px; }
  p { margin:0 0 16px; color:#6b7280; font-size:13px; }
  input { width:100%; padding:10px 12px; margin-bottom:10px; border:1px solid #d2d6e2; border-radius:9px; font:inherit; }
  button { width:100%; padding:10px; border:none; border-radius:9px; color:#fff; font:inherit; font-weight:700; cursor:pointer;
           background:linear-gradient(135deg,#6366f1,#06b6d4); }
  #err { color:#ef4444; font-size:13px; min-height:18px; margin-top:8px; }
</style></head>
<body><form class="box" id="f">
  <h1>Set a password</h1>
  <p>This password protects the local query page. You will enter it each time you open the app.</p>
  <input id="pw" type="password" placeholder="Password (8+ characters)" autocomplete="new-password" required>
  <input id="pw2" type="password" placeholder="Repeat password" autocomplete="new-password" required>
  <button type="submit">Set password</button>
  <div id="err"></div>
</form>
<script>
  document.getElementById("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = document.getElementById("err");
    const pw = document.getElementById("pw").value;
    if (pw !== document.getElementById("pw2").value) { err.textContent = "The two passwords do not match."; return; }
    const r = await fetch("/api/setup", { method: "POST", headers: { "Content-Type": "application/json" },
                                          body: JSON.stringify({ password: pw }) });
    const data = await r.json();
    if (r.ok) location.reload(); else err.textContent = data.error || "Could not set the password.";
  });
</script></body></html>
"""

LOGIN_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MySQL Billing Query · login</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#f4f6fb;
         font:14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color:#1e2235; }
  .box { width:340px; padding:28px; background:#fff; border:1px solid #e2e6f0; border-radius:14px; box-shadow:0 8px 24px rgba(30,34,53,.08); }
  h1 { margin:0 0 16px; font-size:18px; }
  input { width:100%; padding:10px 12px; margin-bottom:10px; border:1px solid #d2d6e2; border-radius:9px; font:inherit; }
  button { width:100%; padding:10px; border:none; border-radius:9px; color:#fff; font:inherit; font-weight:700; cursor:pointer;
           background:linear-gradient(135deg,#6366f1,#06b6d4); }
  #err { color:#ef4444; font-size:13px; min-height:18px; margin-top:8px; }
</style></head>
<body><form class="box" id="f">
  <h1>MySQL Billing Query</h1>
  <input id="pw" type="password" placeholder="Password" autocomplete="current-password" autofocus required>
  <button type="submit">Log in</button>
  <div id="err"></div>
  <details style="margin-top:14px;font-size:13px;color:#6b7280">
    <summary style="cursor:pointer">Forgot password?</summary>
    <p style="margin:8px 0">Run this in Terminal, then reopen the app to set a new password:</p>
    <code style="display:block;padding:8px;background:#f4f6fb;border-radius:8px;word-break:break-all;color:#1e2235">rm "$HOME/Library/Application Support/MySQL Billing/auth.json"</code>
  </details>
</form>
<script>
  document.getElementById("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = document.getElementById("err");
    const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
                                          body: JSON.stringify({ password: document.getElementById("pw").value }) });
    const data = await r.json();
    if (r.ok) location.reload(); else err.textContent = data.error || "Login failed.";
  });
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def _authed(self, renew: bool = True) -> bool:
        return login_session_ok(session_token_from(self.headers), renew)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            if load_auth() is None:
                return self._send(200, "text/html; charset=utf-8", SETUP_PAGE.encode("utf-8"))
            if not self._authed():
                return self._send(200, "text/html; charset=utf-8", LOGIN_PAGE.encode("utf-8"))
            page = (
                PAGE.replace("__TARGETS__", json.dumps(TARGETS))
                .replace("__DEFAULT_SQL__", json.dumps(DEFAULT_SQL))
                .replace("__DEFAULT_TARGET__", json.dumps(DEFAULT_TARGET))
            )
            return self._send(200, "text/html; charset=utf-8", page.encode("utf-8"))
        if self.path == "/api/status":
            if not self._authed(renew=False):  # background poll: not user activity
                return self._json(401, {"error": "Login required."})
            return self._json(200, SESSION.status())
        self._send(404, "text/plain; charset=utf-8", b"not found")

    def do_POST(self):
        if self.path not in ("/api/setup", "/api/login", "/api/logout", "/api/query",
                             "/api/disconnect", "/api/cancel", "/api/schema"):
            return self._json(404, {"error": "not found"})

        # Only accept requests from this page: JSON content type and a local Host header.
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip()
        if content_type != "application/json":
            return self._json(415, {"error": "Content-Type must be application/json."})
        if self.headers.get("Host", "") not in (f"{HOST}:{PORT}", f"localhost:{PORT}"):
            return self._json(403, {"error": "Forbidden host."})

        length = int(self.headers.get("Content-Length", 0) or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "Invalid JSON."})

        if self.path == "/api/setup":
            return self._setup(payload)
        if self.path == "/api/login":
            return self._login(payload)
        if self.path == "/api/logout":
            close_login_session(session_token_from(self.headers))
            return self._json(200, {"ok": True}, cookie=f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")

        if not self._authed():
            return self._json(401, {"error": "Login required."})

        if self.path == "/api/disconnect":
            return self._json(200, SESSION.disconnect())
        if self.path == "/api/cancel":
            return self._json(200, SESSION.cancel())

        target = str(payload.get("target", ""))
        if self.path == "/api/schema":
            if target not in TARGET_NAMES:
                return self._json(400, {"error": "Choose a database first."})
            try:
                result = SESSION.query(target, SCHEMA_SQL, max_rows=10**9)
            except Exception as err:
                return self._json(500, {"error": f"Server error: {err}"})
            if result.get("error") or result.get("stopped"):
                return self._json(200, result)
            columns = {}
            for row in result["rows"]:
                if len(row) == 2:
                    columns.setdefault(row[0], []).append(row[1])
            return self._json(200, {"tables": list(columns), "columns": columns, "db_name": result.get("db_name")})

        sql = str(payload.get("sql", "")).strip()
        if not sql:
            return self._json(400, {"error": "Enter a SQL query first."})
        if target not in TARGET_NAMES:
            return self._json(400, {"error": "Choose a database first."})
        try:
            limit = int(payload.get("max_rows") or DEFAULT_ROW_LIMIT)
        except (TypeError, ValueError):
            limit = DEFAULT_ROW_LIMIT
        limit = max(1, min(limit, MAX_ROW_LIMIT))
        statements = split_statements(sql)
        if not statements:
            return self._json(400, {"error": "Enter a SQL query first."})
        if len(statements) > MAX_STATEMENTS:
            return self._json(400, {"error": f"Run up to {MAX_STATEMENTS} queries at a time "
                                             f"(this selection has {len(statements)})."})

        SESSION.cancel_requested = False  # a new request starts un-stopped
        results = []
        for statement in statements:
            if SESSION.cancel_requested:
                results.append({"sql": statement, "stopped": True, "message": "Stopped before this query ran."})
                break
            run_sql, applied = apply_row_limit(statement, limit)
            try:
                result = SESSION.query(target, run_sql)
            except Exception as err:  # a readable error per statement, never a dropped connection
                result = {"error": f"Server error: {err}"}
            if applied and not result.get("error") and not result.get("stopped"):
                result["auto_limit"] = limit
                result["capped"] = result.get("row_count", 0) >= limit
            result["sql"] = statement
            results.append(result)
            if result.get("stopped"):
                break  # the user pressed Stop: don't run the rest
        self._json(200, {"results": results})

    def _setup(self, payload):
        if load_auth() is not None:
            return self._json(409, {"error": "A password is already set."})
        password = str(payload.get("password", ""))
        if len(password) < MIN_PASSWORD_LENGTH:
            return self._json(400, {"error": f"Use at least {MIN_PASSWORD_LENGTH} characters."})
        save_password(password)
        return self._login_ok()

    def _login(self, payload):
        with AUTH_LOCK:
            if time.time() < FAILED_LOGINS["locked_until"]:
                wait = int(FAILED_LOGINS["locked_until"] - time.time()) + 1
                return self._json(429, {"error": f"Too many wrong passwords. Wait {wait}s."})
        if not password_ok(str(payload.get("password", ""))):
            with AUTH_LOCK:
                FAILED_LOGINS["count"] += 1
                if FAILED_LOGINS["count"] >= MAX_FAILED_LOGINS:
                    FAILED_LOGINS["count"] = 0
                    FAILED_LOGINS["locked_until"] = time.time() + LOGIN_LOCKOUT_SECONDS
            return self._json(401, {"error": "Wrong password."})
        with AUTH_LOCK:
            FAILED_LOGINS["count"] = 0
        return self._login_ok()

    def _login_ok(self):
        token = open_login_session()
        # No Max-Age: the server ends the login after SESSION_TTL_SECONDS of inactivity.
        cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"
        return self._json(200, {"ok": True}, cookie=cookie)

    def _json(self, status: int, obj: dict, cookie: str = None):
        self._send(status, "application/json; charset=utf-8", json.dumps(obj).encode("utf-8"), cookie=cookie)

    def _send(self, status: int, content_type: str, body: bytes, cookie: str = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def _idle_watchdog():
    while True:
        time.sleep(60)
        SESSION.close_if_idle()


def main():
    atexit.register(SESSION.shutdown)
    # Make `pkill` (SIGTERM) take the same clean exit path as Ctrl+C, so the tunnel closes.
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))
    threading.Thread(target=_idle_watchdog, daemon=True).start()

    server = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print(f"Billing DB query UI running at {url} (Ctrl+C to stop)", flush=True)
    if "--no-open" not in sys.argv:
        threading.Timer(0.5, webbrowser.open, args=[url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping and closing the tunnel…")
    finally:
        SESSION.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
