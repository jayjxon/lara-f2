#!/usr/bin/env python3
"""Host-side client library and CLI for lara-f2's USBDebugServer.

First forward the device's localhost port over USB:
    iproxy 4712 4712

Then get the token from lara-f2 -> Settings -> USB / Remote Debug:
    export LARA_USB_TOKEN=<token>
    export LARA_USB_ACK=DANGER        # only when you intend to actually mutate

Safe by default:
    python3 tools/lara_usb.py status
    python3 tools/lara_usb.py danger
    python3 tools/lara_usb.py plist <path>

Mutations are PREVIEW-ONLY unless BOTH --confirm AND --ack DANGER are given:
    python3 tools/lara_usb.py plist-set <path> <key> bool true       # preview (no changes)
    python3 tools/lara_usb.py --confirm --ack DANGER plist-set ...   # executes two-step

For `script`, the HTTP timeout is always at least the server-side JS timeout
(default 120 s, configurable with --script-timeout 1..600) plus a 15 s grace
period, so the client never aborts before the server stops a long script.
Passing --timeout raises the HTTP timeout further if it is larger.

The module is also importable as a small client library:
    from lara_usb import Client
    c = Client(token=os.environ["LARA_USB_TOKEN"])
    state = c.status()
    response = c.rpc("ui.capabilities")

Stdlib only; works on Linux, macOS, and Windows.
"""

import argparse
import json
import os
import re
import shlex
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4712
DEFAULT_TIMEOUT = 60
DEFAULT_ACK = "DANGER"
DEFAULT_PROCESS = "remotemanagementd"
RC_PROCESSES = ("remotemanagementd", "SpringBoard")
DEFAULT_LISTDIR_LIMIT = 1000
DEFAULT_TREE_DEPTH = 2
DEFAULT_TREE_MAX = 1000
DEFAULT_RC_MAX = 16 * 1024 * 1024
SCRIPT_TIMEOUT_MIN = 1
SCRIPT_TIMEOUT_MAX = 600
SCRIPT_DEFAULT_TIMEOUT = 120
SCRIPT_HTTP_GRACE_SECONDS = 15
SCRIPT_CONTENT_TYPE = "text/javascript; charset=utf-8"
RETRY_BACKOFF_SECONDS = 0.25
RETRYABLE_HTTP_STATUSES = (502, 503, 504)


class PreviewOnly(Exception):
    """Raised after a preview when --confirm was not supplied."""


class Client:
    """Reusable client for the authenticated USBDebugServer HTTP API."""

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, token=None,
                 timeout=DEFAULT_TIMEOUT, retries=0):
        self.host = host
        self.port = int(port)
        self.base = f"http://{self.host}:{self.port}"
        self.token = token if token is not None else os.environ.get("LARA_USB_TOKEN", "")
        self.timeout = DEFAULT_TIMEOUT if timeout is None else timeout
        self.retries = max(0, int(retries or 0))
        self.user_agent = "lara_usb.py/1"

    def __repr__(self):
        return f"Client(host={self.host!r}, port={self.port}, timeout={self.timeout})"

    # -- transport ---------------------------------------------------------

    def _url(self, path, params=None):
        if not path.startswith("/"):
            path = "/" + path
        url = self.base + path
        p = dict(params or {})
        if p:
            # quote_via=quote encodes space as %20 (server does not decode '+' as space)
            separator = "&" if "?" in url else "?"
            url += separator + urllib.parse.urlencode(p, quote_via=urllib.parse.quote)
        return url

    def request(self, method, path, *, params=None, data=None, content_type=None,
                confirm_token=None, timeout=None):
        p = dict(params or {})
        if confirm_token:
            p["confirm"] = "1"
        url = self._url(path, p)
        headers = {
            "X-Lara-Token": self.token,
            "User-Agent": self.user_agent,
        }
        if content_type:
            headers["Content-Type"] = content_type
        if confirm_token:
            headers["X-Lara-Confirm-Token"] = confirm_token
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        request_timeout = self.timeout if timeout is None else timeout
        attempts = 1
        if method.upper() in ("GET", "HEAD"):
            attempts += self.retries
        last_error = None
        for attempt in range(attempts):
            try:
                with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                    return resp.status, resp.read(), dict(resp.headers)
            except urllib.error.HTTPError as e:
                status = e.code
                body = e.read()
                response_headers = dict(e.headers)
                if (status in RETRYABLE_HTTP_STATUSES and attempt + 1 < attempts):
                    time.sleep(min(RETRY_BACKOFF_SECONDS * (2 ** attempt), 2.0))
                    continue
                return status, body, response_headers
            except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
                last_error = e
                if attempt + 1 < attempts:
                    time.sleep(min(RETRY_BACKOFF_SECONDS * (2 ** attempt), 2.0))
                    continue
                reason = getattr(e, "reason", e)
                raise RuntimeError(
                    f"cannot reach {url}: {reason}\n"
                    "  Start the server in lara-f2 (Settings -> USB / Remote Debug) and run "
                    "`iproxy 4712 4712` in another terminal."
                ) from e
        raise RuntimeError(f"cannot reach {url}: {last_error}")

    def call(self, method, path, **kwargs):
        timeout = kwargs.pop("timeout", None)
        status, body, headers = self.request(method, path, timeout=timeout, **kwargs)
        warn(headers)
        if status >= 400:
            raise RuntimeError(f"HTTP {status}: {text(body).strip()}")
        return body

    def call_json(self, method, path, **kwargs):
        body = self.call(method, path, **kwargs)
        if not body or not body.strip():
            return None
        try:
            return json.loads(body)
        except Exception as exc:
            raise RuntimeError(f"invalid JSON response: {text(body)}") from exc

    # -- two-step confirmation --------------------------------------------

    def _show_preview(self, method, path, params, preview):
        print("\n" + "=" * 72, file=sys.stderr)
        print(f"  DANGER / {preview.get('danger', 'UNKNOWN')} — PREVIEW ONLY, NO CHANGES MADE",
              file=sys.stderr)
        print("=" * 72, file=sys.stderr)
        print(f"  Request : {method} {path} {params or ''}", file=sys.stderr)
        print(f"  Digest  : {preview.get('digest')}", file=sys.stderr)
        print(f"  Expires : {preview.get('expiresInSeconds')}s", file=sys.stderr)
        print(f"  Warning : {preview.get('warning')}", file=sys.stderr)
        print("=" * 72 + "\n", file=sys.stderr)

    @staticmethod
    def _preview_from_body(body):
        """Return the preview dict only for the server's confirmation shape."""
        try:
            preview = json.loads(body)
        except Exception:
            return None
        if not isinstance(preview, dict):
            return None
        token = preview.get("confirmToken")
        if not isinstance(token, str) or not token:
            return None
        if "requiresConfirmation" in preview and preview.get("requiresConfirmation") is not True:
            return None
        return preview

    def _execute_confirmed(self, method, path, *, params=None, data=None, content_type=None,
                           preview=None, ack=None, interactive=None, timeout=None):
        if ack != DEFAULT_ACK:
            raise RuntimeError(f"refusing to execute: --confirm requires --ack {DEFAULT_ACK} "
                               "(or LARA_USB_ACK=DANGER)")
        prompt = sys.stdin.isatty() if interactive is None else bool(interactive)
        if prompt:
            typed = input("Type DANGER to execute this exact operation: ").strip()
            if typed != DEFAULT_ACK:
                print("aborted — nothing was written.", file=sys.stderr)
                raise PreviewOnly()
        status2, body2, headers2 = self.request(
            method, path, params=params, data=data, content_type=content_type,
            confirm_token=preview["confirmToken"], timeout=timeout)
        warn(headers2)
        if status2 >= 400:
            raise RuntimeError(f"CONFIRMATION FAILED HTTP {status2}: {text(body2).strip()}")
        return body2

    def mutate(self, method, path, *, params=None, data=None, content_type=None,
               confirm=False, ack=None, interactive=None, timeout=None):
        """Preview a mutating request; execute only with confirm=True + ack DANGER."""
        status, body, headers = self.request(
            method, path, params=params, data=data, content_type=content_type, timeout=timeout)
        warn(headers)
        if status == 403:
            raise RuntimeError(f"HTTP 403 (blocked): {text(body).strip()}")
        if status != 409:
            raise RuntimeError(f"unexpected preview status {status}: {text(body).strip()}")
        preview = self._preview_from_body(body)
        if preview is None:
            raise RuntimeError(f"HTTP 409: {text(body).strip()}")
        self._show_preview(method, path, params, preview)
        if not confirm:
            print("PREVIEW ONLY — nothing was written. Inspect the target, then re-run with "
                  "--confirm --ack DANGER to execute.", file=sys.stderr)
            raise PreviewOnly()
        return self._execute_confirmed(
            method, path, params=params, data=data, content_type=content_type,
            preview=preview, ack=ack, interactive=interactive, timeout=timeout)

    def raw(self, method, path, *, params=None, data=None, content_type=None,
            confirm=False, ack=None, interactive=None, timeout=None):
        """Call any endpoint; mutating endpoints still go through preview/confirm."""
        status, body, headers = self.request(
            method, path, params=params, data=data, content_type=content_type, timeout=timeout)
        warn(headers)
        if status == 409:
            preview = self._preview_from_body(body)
            if preview is not None:
                self._show_preview(method, path, params, preview)
                if not confirm:
                    print("PREVIEW ONLY — nothing was written. Inspect the target, then re-run with "
                          "--confirm --ack DANGER to execute.", file=sys.stderr)
                    raise PreviewOnly()
                return self._execute_confirmed(
                    method, path, params=params, data=data, content_type=content_type,
                    preview=preview, ack=ack, interactive=interactive, timeout=timeout)
        if status >= 400:
            raise RuntimeError(f"HTTP {status}: {text(body).strip()}")
        return body

    # -- server / filesystem operations -----------------------------------

    def status(self):
        return self.call_json("GET", "/status")

    def danger(self):
        return self.call_json("GET", "/danger")

    def capabilities(self):
        return self.call_json("GET", "/v1/capabilities")

    def diagnostics(self):
        return self.call_json("GET", "/diag")

    def backups(self):
        return self.call_json("GET", "/backups")

    def logs(self, lines=200):
        return text(self.call("GET", "/logs", params={"lines": str(int(lines))}))

    def listdir(self, path, limit=DEFAULT_LISTDIR_LIMIT):
        return self.call_json("GET", "/listdir", params={
            "path": path, "limit": str(int(limit))})

    def stat(self, path):
        return self.call_json("GET", "/stat", params={"path": path})

    def tree(self, path, depth=DEFAULT_TREE_DEPTH, max_entries=DEFAULT_TREE_MAX):
        return self.call_json("GET", "/tree", params={
            "path": path, "depth": str(int(depth)), "max": str(int(max_entries))})

    def read_file(self, path, offset=None, length=None):
        params = {"path": path}
        if offset is not None:
            params["offset"] = str(offset)
        if length is not None:
            params["length"] = str(length)
        return self.call("GET", "/file", params=params)

    def write_file(self, path, data, *, confirm=False, ack=None, interactive=None):
        return text(self.mutate("PUT", "/file", params={"path": path}, data=data,
                                confirm=confirm, ack=ack, interactive=interactive))

    def plist_read(self, path):
        return self.call_json("GET", "/plist", params={"path": path})

    def plist_set(self, path, key, value_type, value, *, confirm=False, ack=None, interactive=None):
        if value_type == "bool":
            raw = str(value).strip().lower()
            if raw not in ("true", "false", "1", "0"):
                raise ValueError(
                    f"invalid bool value {value!r}: expected true/false/1/0")
            value = "true" if raw in ("true", "1") else "false"
        elif value_type == "int":
            raw = str(value).strip()
            if not re.fullmatch(r"[+-]?[0-9]+", raw):
                raise ValueError(f"invalid int value {value!r}")
            parsed = int(raw, 10)
            if not -(1 << 63) <= parsed <= (1 << 63) - 1:
                raise ValueError(f"int value out of 64-bit range: {value!r}")
            value = str(parsed)
        elif value_type == "string":
            value = str(value)
        else:
            raise ValueError(f"unsupported plist value type {value_type!r}")
        return text(self.mutate("POST", "/plist", params={
            "path": path, "op": "set", "key": key,
            "type": value_type, "value": value,
        }, confirm=confirm, ack=ack, interactive=interactive))

    def plist_remove(self, path, key, *, confirm=False, ack=None, interactive=None):
        return text(self.mutate("POST", "/plist", params={
            "path": path, "op": "remove", "key": key,
        }, confirm=confirm, ack=ack, interactive=interactive))

    def rc_read_file(self, process, path, max_bytes=DEFAULT_RC_MAX):
        return self.call("GET", "/rc/file", params={
            "path": path, "process": process, "max": str(int(max_bytes))})

    def rc_write_file(self, process, path, data, *, confirm=False, ack=None, interactive=None):
        return text(self.mutate("PUT", "/rc/file", params={
            "path": path, "process": process}, data=data,
            confirm=confirm, ack=ack, interactive=interactive))

    def rc_delete(self, process, path, *, confirm=False, ack=None, interactive=None):
        return text(self.mutate("POST", "/rc/delete", params={
            "path": path, "process": process},
            confirm=confirm, ack=ack, interactive=interactive))

    def rc_mkdir(self, process, path, *, confirm=False, ack=None, interactive=None):
        return text(self.mutate("POST", "/rc/mkdir", params={
            "path": path, "process": process},
            confirm=confirm, ack=ack, interactive=interactive))

    def cmd(self, action, signal=None, *, confirm=False, ack=None, interactive=None):
        payload = {"action": action}
        if action == "signal_remotemanagementd":
            payload["signal"] = 19 if signal is None else int(signal)
        body = json.dumps(payload).encode()
        return text(self.mutate("POST", "/cmd", data=body, content_type="application/json",
                                confirm=confirm, ack=ack, interactive=interactive))

    def script(self, code=None, path=None, timeout=None, *, confirm=False, ack=None,
               interactive=None):
        params = {}
        if timeout is None:
            server_timeout = SCRIPT_DEFAULT_TIMEOUT
        else:
            if not (SCRIPT_TIMEOUT_MIN <= timeout <= SCRIPT_TIMEOUT_MAX):
                raise ValueError(f"--script-timeout must be within "
                                 f"{SCRIPT_TIMEOUT_MIN}..{SCRIPT_TIMEOUT_MAX} seconds")
            server_timeout = float(timeout)
            params["timeout"] = str(timeout)
        # The HTTP timeout must exceed the server-side JS execution timeout,
        # otherwise the client aborts while the device may still run/commit the
        # script. Explicit --timeout / client timeout can only raise it further.
        http_timeout = max(float(self.timeout), server_timeout + SCRIPT_HTTP_GRACE_SECONDS)
        if code is not None:
            body = code.encode() if isinstance(code, str) else code
        elif path:
            body = None
            params["path"] = path
        else:
            raise ValueError("script needs source code or an on-device path")
        payload = self.mutate("POST", "/script", params=params or None, data=body,
                              content_type=SCRIPT_CONTENT_TYPE,
                              confirm=confirm, ack=ack, interactive=interactive,
                              timeout=http_timeout)
        return json.loads(payload.decode("utf-8", "replace"))

    # -- JSON-RPC ----------------------------------------------------------

    def rpc_request(self, payload):
        body = json.dumps(payload).encode()
        return self.call_json("POST", "/v1/rpc", data=body,
                              content_type="application/json")

    def rpc(self, method, params=None, *, request_id=1):
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        return self.rpc_request(payload)

    def rpc_batch(self, calls):
        payload = []
        for index, call in enumerate(calls):
            if isinstance(call, dict):
                payload.append(call)
            else:
                method, params = (call[0], call[1] if len(call) > 1 else None) \
                    if isinstance(call, (tuple, list)) else (call, None)
                req = {"jsonrpc": "2.0", "id": index + 1, "method": method}
                if params is not None:
                    req["params"] = params
                payload.append(req)
        return self.rpc_request(payload)


# -- small shared helpers --------------------------------------------------


def text(data):
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def header_value(headers, name):
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def warn(headers):
    msg = header_value(headers, "X-Lara-Danger")
    if msg:
        print(f"[DANGER] {msg}", file=sys.stderr)


def print_json(raw):
    if raw is None:
        # Empty body (e.g. HTTP 204 for all-notification JSON-RPC requests).
        return
    if isinstance(raw, (dict, list)):
        obj = raw
    elif isinstance(raw, bool):
        obj = raw
    else:
        if isinstance(raw, str):
            raw_bytes = raw.encode()
        elif isinstance(raw, (bytes, bytearray)):
            raw_bytes = bytes(raw)
        elif isinstance(raw, (int, float)):
            obj = raw
            print(json.dumps(obj, indent=2))
            return
        else:
            raw_bytes = str(raw).encode()
        if not raw_bytes.strip():
            return
        try:
            obj = json.loads(raw_bytes)
        except Exception:
            sys.stdout.buffer.write(raw_bytes)
            if not raw_bytes.endswith(b"\n"):
                sys.stdout.buffer.write(b"\n")
            return
    print(json.dumps(obj, indent=2))


def write_output(data, out_path):
    if out_path:
        with open(out_path, "wb") as f:
            f.write(data)
        print(f"wrote {len(data)} bytes -> {out_path}")
    else:
        sys.stdout.buffer.write(data)


def read_payload(file_path=None, data=None, use_stdin=False, what="put"):
    if data is not None:
        return data.encode()
    if use_stdin:
        return sys.stdin.buffer.read()
    if file_path:
        if file_path == "-":
            return sys.stdin.buffer.read()
        with open(file_path, "rb") as f:
            return f.read()
    raise ValueError(f"{what} needs a local file, --data, or --stdin")


def load_json_arg(value, what="JSON"):
    if value is None:
        return None
    if value == "-":
        raw = sys.stdin.read()
    elif value.startswith("@"):
        with open(value[1:], "r", encoding="utf-8") as f:
            raw = f.read()
    else:
        raw = value
    try:
        return json.loads(raw)
    except Exception as exc:
        raise ValueError(f"invalid {what}: {exc}") from exc


def load_json_file(path, what="JSON"):
    if path == "-":
        raw = sys.stdin.read()
    else:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
    try:
        return json.loads(raw)
    except Exception as exc:
        raise ValueError(f"invalid {what}: {exc}") from exc


def parse_rpc_id(value):
    if value is None:
        return 1
    if isinstance(value, int):
        return value
    raw = str(value)
    try:
        return int(raw)
    except ValueError:
        return raw


def parse_query_pairs(items):
    query = {}
    for item in items or []:
        if "=" in item:
            key, value = item.split("=", 1)
        else:
            key, value = item, ""
        if key:
            query[key] = value
    return query


def add_confirm_flags(p, *, subparser=False):
    confirm_default = argparse.SUPPRESS if subparser else False
    ack_default = argparse.SUPPRESS if subparser else os.environ.get("LARA_USB_ACK")
    p.add_argument("--confirm", action="store_true", default=confirm_default,
                   help="actually execute after preview (requires --ack DANGER)")
    p.add_argument("--ack", default=ack_default,
                   help="must be exactly DANGER to authorize --confirm")


def build_parser():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--token", default=None, help="auth token (or LARA_USB_TOKEN env var)")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help=f"HTTP timeout seconds (default {DEFAULT_TIMEOUT}; "
                         "script calls use at least script timeout + "
                         f"{SCRIPT_HTTP_GRACE_SECONDS}s)")
    ap.add_argument("--retries", type=int, default=0,
                    help="retry safe read-only requests on transient transport errors")
    # Global confirm flags so they can precede or follow the subcommand.
    add_confirm_flags(ap)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="device/server state")
    sub.add_parser("danger", help="show all danger warnings and required flow")
    sub.add_parser("capabilities", help="GET /v1/capabilities (RPC method manifest)")
    p = sub.add_parser("logs", help="tail app logs")
    p.add_argument("lines", nargs="?", type=int, default=200)

    p = sub.add_parser("cat", help="read a file")
    p.add_argument("path")
    p.add_argument("--out", help="write bytes to this local file instead of stdout")
    p.add_argument("--offset", type=int, default=None, help="range read: start offset")
    p.add_argument("--length", type=int, default=None, help="range read: byte count")

    p = sub.add_parser("listdir", aliases=["ls"],
                       help="list a directory via kernel namecache (no open; read-only)")
    p.add_argument("path")
    p.add_argument("--limit", type=int, default=DEFAULT_LISTDIR_LIMIT)
    p.add_argument("--json", action="store_true", help="print raw JSON")

    p = sub.add_parser("stat", help="stat + kernel APFS uid/gid/mode (no open; read-only)")
    p.add_argument("path")

    sub.add_parser("diag", help="version/device/os/states snapshot (read-only)")
    sub.add_parser("backups", help="list USBDebugBackups (read-only)")

    p = sub.add_parser("tree", help="recursive SBX listing (read-only)")
    p.add_argument("path")
    p.add_argument("--depth", type=int, default=DEFAULT_TREE_DEPTH)
    p.add_argument("--max", type=int, default=DEFAULT_TREE_MAX)

    p = sub.add_parser("rc-cat", help="read a file INSIDE a RemoteCall target process (intrusive read)")
    p.add_argument("path")
    p.add_argument("--process", default=DEFAULT_PROCESS, choices=list(RC_PROCESSES))
    p.add_argument("--max", type=int, default=DEFAULT_RC_MAX)
    p.add_argument("--out", help="write bytes to this local file")

    p = sub.add_parser("rc-put", help="write a file INSIDE a RemoteCall target (PREVIEW by default; CRITICAL)")
    p.add_argument("path")
    p.add_argument("file", nargs="?", help="local file to upload")
    p.add_argument("--data", help="literal string to write")
    p.add_argument("--stdin", action="store_true", help="read bytes from stdin")
    p.add_argument("--process", default=DEFAULT_PROCESS, choices=list(RC_PROCESSES))
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("rc-delete", help="unlink a path INSIDE a RemoteCall target (PREVIEW by default; CRITICAL)")
    p.add_argument("path")
    p.add_argument("--process", default=DEFAULT_PROCESS, choices=list(RC_PROCESSES))
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("rc-mkdir", help="mkdir INSIDE a RemoteCall target (PREVIEW by default; CRITICAL)")
    p.add_argument("path")
    p.add_argument("--process", default=DEFAULT_PROCESS, choices=list(RC_PROCESSES))
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("put", help="write a file (PREVIEW by default; dangerous)")
    p.add_argument("path")
    p.add_argument("file", nargs="?", help="local file to upload")
    p.add_argument("--data", help="literal string to write")
    p.add_argument("--stdin", action="store_true", help="read bytes from stdin")
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("plist", help="read a plist as JSON")
    p.add_argument("path")

    p = sub.add_parser("plist-set", help="set a dot-separated key (PREVIEW by default; dangerous)")
    p.add_argument("path")
    p.add_argument("key")
    p.add_argument("type", choices=["bool", "int", "string"])
    p.add_argument("value")
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("plist-remove", help="remove a key (PREVIEW by default; dangerous)")
    p.add_argument("path")
    p.add_argument("key")
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("cmd", help="allowlisted action (PREVIEW by default; dangerous)")
    p.add_argument("action", choices=["run", "vfsinit", "sbxescape", "screentime_disable",
                                      "screentime_enable", "respring",
                                      "rcinit_springboard", "rcinit_remotemanagementd",
                                      "rcgetpid_remotemanagementd", "rcdestroy",
                                      "signal_remotemanagementd"])
    p.add_argument("--signal", type=int, default=19,
                   help="for signal_remotemanagementd: 9 KILL, 15 TERM, 17 STOP, 19 CONT")
    p.add_argument("signal_value", nargs="?", type=int, default=None, help=argparse.SUPPRESS)
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("script", help="run JavaScript INSIDE lara (PREVIEW by default; CRITICAL)")
    p.add_argument("file", nargs="?", help="local .js file to upload (or - for stdin)")
    p.add_argument("--code", help="JS source string (or - for stdin)")
    p.add_argument("--path", help="run a .js file already on the device")
    p.add_argument("--script-timeout", type=float, default=None,
                   help=f"server-side JS execution timeout seconds "
                        f"({SCRIPT_TIMEOUT_MIN}-{SCRIPT_TIMEOUT_MAX}, default "
                        f"{SCRIPT_DEFAULT_TIMEOUT}); HTTP timeout is raised to at "
                        f"least script timeout + {SCRIPT_HTTP_GRACE_SECONDS}s")
    add_confirm_flags(p, subparser=True)

    p = sub.add_parser("rpc", help="JSON-RPC 2.0 call or batch over POST /v1/rpc")
    p.add_argument("method", nargs="?", help="RPC method (e.g. system.status)")
    p.add_argument("--params", help="params JSON object, @file, or - for stdin")
    p.add_argument("--params-file", help="read params JSON from file")
    p.add_argument("--id", default="1", help="JSON-RPC request id (default 1)")
    p.add_argument("--batch", metavar="FILE",
                   help="send a JSON array of request objects (or - for stdin)")
    p.add_argument("--request", metavar="FILE",
                   help="send a complete JSON-RPC request object/batch from file or stdin")

    p = sub.add_parser("raw", help="call any HTTP endpoint (two-step for mutating ones)")
    p.add_argument("method", help="HTTP method (GET, PUT, POST, ...)")
    p.add_argument("path", help="endpoint path (e.g. /status or /v1/status)")
    p.add_argument("--query", action="append", default=[], metavar="KEY=VALUE",
                   help="query parameter (repeatable)")
    p.add_argument("--data", help="literal request body")
    p.add_argument("--data-file", help="read request body from file")
    p.add_argument("--stdin", action="store_true", help="read request body from stdin")
    p.add_argument("--content-type", default=None)
    p.add_argument("--out", help="write response bytes to this local file")
    p.add_argument("--raw", action="store_true", help="write response bytes instead of pretty JSON")
    add_confirm_flags(p, subparser=True)

    sub.add_parser("repl", help="interactive command loop")
    return ap


def print_listdir(obj):
    for entry in (obj or {}).get("entries", []):
        suffix = "/" if entry.get("isDir") else ""
        print(f"{entry.get('name', '')}{suffix}  [{entry.get('kind', '?')}]")


def dispatch(client, args, *, allow_confirm=True):
    confirm = bool(getattr(args, "confirm", False) and allow_confirm)
    ack = getattr(args, "ack", None)
    cmd = args.cmd

    if cmd == "status":
        print_json(client.status())
    elif cmd == "danger":
        print_json(client.danger())
    elif cmd == "capabilities":
        print_json(client.capabilities())
    elif cmd == "logs":
        print(client.logs(args.lines), end="")
    elif cmd == "cat":
        data = client.read_file(args.path, offset=args.offset, length=args.length)
        write_output(data, args.out)
    elif cmd in ("listdir", "ls"):
        obj = client.listdir(args.path, limit=args.limit)
        if args.json:
            print_json(obj)
        else:
            print_listdir(obj)
    elif cmd == "stat":
        print_json(client.stat(args.path))
    elif cmd == "diag":
        print_json(client.diagnostics())
    elif cmd == "backups":
        print_json(client.backups())
    elif cmd == "tree":
        print_json(client.tree(args.path, depth=args.depth, max_entries=args.max))
    elif cmd == "rc-cat":
        data = client.rc_read_file(args.process, args.path, max_bytes=args.max)
        write_output(data, args.out)
    elif cmd == "rc-put":
        payload = read_payload(args.file, args.data, args.stdin, what="rc-put")
        out = client.rc_write_file(args.process, args.path, payload,
                                   confirm=confirm, ack=ack)
        print(out, end="")
    elif cmd in ("rc-delete", "rc-mkdir"):
        fn = client.rc_delete if cmd == "rc-delete" else client.rc_mkdir
        out = fn(args.process, args.path, confirm=confirm, ack=ack)
        print(out, end="")
    elif cmd == "put":
        payload = read_payload(args.file, args.data, args.stdin, what="put")
        out = client.write_file(args.path, payload, confirm=confirm, ack=ack)
        print(out, end="")
    elif cmd == "plist":
        print_json(client.plist_read(args.path))
    elif cmd == "plist-set":
        out = client.plist_set(args.path, args.key, args.type, args.value,
                               confirm=confirm, ack=ack)
        print(out, end="")
    elif cmd == "plist-remove":
        out = client.plist_remove(args.path, args.key, confirm=confirm, ack=ack)
        print(out, end="")
    elif cmd == "cmd":
        signal = args.signal_value if getattr(args, "signal_value", None) is not None else args.signal
        out = client.cmd(args.action, signal=signal, confirm=confirm, ack=ack)
        print_json(out)
    elif cmd == "script":
        if args.code is not None:
            code = sys.stdin.read() if args.code == "-" else args.code
            path = None
        elif args.file:
            path = None
            if args.file == "-":
                code = sys.stdin.read()
            else:
                with open(args.file, "r", encoding="utf-8") as f:
                    code = f.read()
        elif args.path:
            code = None
            path = args.path
        else:
            raise ValueError("script needs a local .js file, --code, or --path")
        result = client.script(code=code, path=path, timeout=args.script_timeout,
                               confirm=confirm, ack=ack)
        print_json(result)
    elif cmd == "rpc":
        if args.request:
            payload = load_json_file(args.request, what="JSON-RPC request")
            print_json(client.rpc_request(payload))
        elif args.batch:
            payload = load_json_file(args.batch, what="JSON-RPC batch")
            if not isinstance(payload, list):
                raise ValueError("--batch must contain a JSON array of requests")
            print_json(client.rpc_request(payload))
        elif args.method:
            params = None
            if args.params_file:
                params = load_json_file(args.params_file, what="JSON-RPC params")
            elif args.params is not None:
                params = load_json_arg(args.params, what="JSON-RPC params")
            print_json(client.rpc(args.method, params, request_id=parse_rpc_id(args.id)))
        else:
            raise ValueError("rpc needs a method, --batch, or --request")
    elif cmd == "raw":
        body = None
        if args.data is not None:
            body = args.data.encode()
        elif args.data_file:
            with open(args.data_file, "rb") as f:
                body = f.read()
        elif args.stdin:
            body = sys.stdin.buffer.read()
        response = client.raw(
            args.method.upper(), args.path,
            params=parse_query_pairs(args.query), data=body,
            content_type=args.content_type, confirm=confirm, ack=ack)
        if args.out:
            write_output(response, args.out)
        elif args.raw:
            sys.stdout.buffer.write(response)
        else:
            print_json(response)
    elif cmd == "repl":
        raise ValueError("nested repl is not supported")
    else:
        raise ValueError(f"unknown command: {cmd}")


def run_repl(client, parser):
    print("lara-f2 usb repl — mutations are ALWAYS preview-only here; use the CLI with --confirm --ack DANGER to execute.")
    while True:
        try:
            line = input("lara> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        if line in ("exit", "quit"):
            break
        if line == "help":
            print("status | danger | capabilities | diag | backups | logs [N] | cat PATH [--out FILE] [--offset N --length N] | plist PATH")
            print("listdir PATH [--json] | stat PATH | tree PATH [--depth N --max N]  (read-only)")
            print("rc-cat PATH [--process remotemanagementd|SpringBoard] [--out FILE]  (intrusive RC read)")
            print("rpc METHOD [--params JSON] | raw METHOD PATH [--query K=V]  (read-only / previews)")
            print("put|rc-put|plist-set|plist-remove|cmd|script ...  (preview-only; execute via CLI --confirm --ack DANGER)")
            continue
        try:
            parsed = parser.parse_args(shlex.split(line))
        except SystemExit:
            continue
        if parsed.cmd in ("repl", None):
            continue
        # REPL never executes mutations, even if --confirm was typed.
        parsed.confirm = False
        try:
            dispatch(client, parsed, allow_confirm=False)
        except PreviewOnly:
            pass
        except (RuntimeError, ValueError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    client = Client(args.host, args.port, args.token,
                    timeout=args.timeout, retries=args.retries)
    if not client.token and args.cmd != "repl":
        print("warning: no token supplied (--token or LARA_USB_TOKEN)", file=sys.stderr)

    if args.cmd == "repl":
        run_repl(client, parser)
        return

    try:
        dispatch(client, args, allow_confirm=True)
    except PreviewOnly:
        sys.exit(2)
    except (RuntimeError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
