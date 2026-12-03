#!/usr/bin/env python3
"""NEXUS gateway + RpiConnect V2 (authenticated PTY terminal and file manager).

Install on Raspberry Pi OS:
    python3 nexus_public.py install

The web gateway and Cloudflare tunnel use only the Python standard library.
The browser terminal uses pinned xterm.js assets from jsDelivr.
"""
from __future__ import annotations

import base64
import email
import email.policy
import getpass
import hashlib
import hmac
import http.server
import json
import mimetypes
import os
import platform
import re
import secrets
import select
import shutil
import signal
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.parser import BytesParser
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
NEXUS_HOME = Path.home() / "nexus"
WEB_DIR = NEXUS_HOME / "web"
DATA_DIR = NEXUS_HOME / "data"
LOG_DIR = NEXUS_HOME / "logs"
CONFIG_FILE = DATA_DIR / "public_gateway.json"
UI_SOURCE = BASE_DIR / "NEXUS.html"
UI_FILE = WEB_DIR / "NEXUS.html"
BIN_DIR = NEXUS_HOME / "bin"
CLOUDFLARED = BIN_DIR / "cloudflared"

# Only cloudflared on this same Pi should be able to reach the HTTP server.
HOST = "127.0.0.1"
PORT = 8080
BACKEND = "http://127.0.0.1:8000"
COOKIE_NAME = "nexus_session"
SESSION_SECONDS = 12 * 60 * 60
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_TERMINALS = 2

_CONFIG: dict[str, Any] = {}
_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_TERMINAL_LOCK = threading.Lock()
_ACTIVE_TERMINALS = 0


class APIError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def load_config() -> dict[str, Any]:
    global _CONFIG
    if not CONFIG_FILE.exists():
        raise RuntimeError(f"Config ontbreekt: {CONFIG_FILE}. Voer eerst 'install' uit.")
    _CONFIG = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    return _CONFIG


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return salt.hex(), digest.hex()


def verify_password(password: str) -> bool:
    try:
        salt = bytes.fromhex(_CONFIG["password_salt"])
        expected = _CONFIG["password_hash"]
    except (KeyError, ValueError, TypeError):
        return False
    supplied = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000).hex()
    return hmac.compare_digest(supplied, expected)


def session_token() -> str:
    expiry = str(int(time.time()) + SESSION_SECONDS)
    key = bytes.fromhex(_CONFIG["session_secret"])
    sig = hmac.new(key, expiry.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{expiry}.{sig}"


def valid_session(cookie_header: str | None) -> bool:
    if not cookie_header:
        return False
    cookies: dict[str, str] = {}
    for item in cookie_header.split(";"):
        if "=" in item:
            name, value = item.strip().split("=", 1)
            cookies[name] = value
    token = cookies.get(COOKIE_NAME, "")
    try:
        expiry, supplied = token.split(".", 1)
        if int(expiry) < int(time.time()):
            return False
        key = bytes.fromhex(_CONFIG["session_secret"])
        expected = hmac.new(key, expiry.encode("ascii"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(supplied, expected)
    except (ValueError, TypeError, KeyError):
        return False


def security_headers(handler: http.server.BaseHTTPRequestHandler) -> None:
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    handler.send_header("Cross-Origin-Resource-Policy", "same-origin")
    handler.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    handler.send_header(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "connect-src 'self' wss:; img-src 'self' data: blob:; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    handler.send_header("Cache-Control", "no-store")


def _is_special_filesystem_path(path: Path) -> bool:
    """Avoid exposing pseudo-filesystems and device nodes through the file UI."""
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    for root in (Path("/proc"), Path("/sys"), Path("/dev")):
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            pass
    return False


def user_path(raw: str | None) -> Path:
    if raw is None or raw.strip() in ("", "~"):
        return Path.home()
    raw = raw.strip()
    if "\x00" in raw:
        raise APIError(400, "Invalid path")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = Path.home() / candidate
    candidate = Path(os.path.abspath(str(candidate)))
    if _is_special_filesystem_path(candidate):
        raise APIError(403, "Access to kernel and device filesystems is disabled")
    return candidate


def _is_protected_delete_target(path: Path) -> bool:
    protected = {
        Path("/"),
        Path("/home"),
        Path.home(),
        NEXUS_HOME,
    }
    try:
        canonical = path.resolve(strict=False)
    except OSError:
        canonical = path
    return path in protected or canonical in protected


def _format_mtime(timestamp: float) -> int:
    return int(timestamp)


LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NEXUS · Sign in</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0f1a;color:#e6edf8;font:15px system-ui,sans-serif;padding:20px}.card{width:min(390px,100%);background:#0f1626;border:1px solid #1c2840;border-radius:18px;padding:28px;box-shadow:0 24px 70px #0006}.mark{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#22d3ee,#3b82f6);margin-bottom:20px}h1{font-size:23px;margin:0 0 6px}p{color:#8a9ab8;margin:0 0 22px}.field{width:100%;padding:13px;border:1px solid #263550;background:#0a0f1a;color:#fff;border-radius:10px;font:inherit}.btn{width:100%;padding:13px;border:0;border-radius:10px;background:#3b82f6;color:#fff;font-weight:700;font:inherit;margin-top:12px;cursor:pointer}.err{color:#f87171;min-height:22px;margin-top:12px;font-size:13px}.foot{font-size:12px;color:#64748b;margin-top:18px}
</style></head><body><main class="card"><div class="mark"></div><h1>NEXUS</h1><p>Sign in to your private command centre.</p><form method="post" action="/auth/login"><input class="field" type="password" name="password" placeholder="Dashboard password" autocomplete="current-password" required autofocus><button class="btn" type="submit">Sign in securely</button><div class="err">{{ERROR}}</div></form><div class="foot">Protected NEXUS gateway · Session expires after 12 hours</div></main></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "NEXUS-Gateway"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        # Never log query strings, commands, cookies, or file contents.
        safe_path = urllib.parse.urlsplit(self.path).path
        code = args[1] if len(args) > 1 else ""
        print(f"[{self.log_date_time_string()}] {self.command} {safe_path} {code}")

    def send_bytes(self, status: int, data: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
        security_headers(self)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, status: int, payload: dict[str, Any] | list[Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_bytes(status, data, "application/json; charset=utf-8")

    def redirect(self, location: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        if self.close_connection:
            self.send_header("Connection", "close")
        security_headers(self)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def is_authenticated(self) -> bool:
        return valid_session(self.headers.get("Cookie"))

    def require_auth(self) -> bool:
        if self.is_authenticated():
            return True
        self.send_json(401, {"detail": "Authentication required"})
        return False

    def same_origin_request(self) -> bool:
        """Reject browser state-changing requests without a same-origin Origin header."""
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "").lower()
        if not origin or not host:
            return False
        parsed = urllib.parse.urlsplit(origin)
        return parsed.scheme in ("https", "http") and parsed.netloc.lower() == host

    def read_body(self, limit: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            raise APIError(400, "Invalid Content-Length")
        if length < 0 or length > limit:
            self.close_connection = True
            raise APIError(413, f"Request too large (maximum {limit // (1024 * 1024)} MB)")
        return self.rfile.read(length)

    def read_json(self) -> dict[str, Any]:
        raw = self.read_body(MAX_JSON_BYTES)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise APIError(400, "Invalid JSON body")
        if not isinstance(value, dict):
            raise APIError(400, "JSON body must be an object")
        return value

    def api_call(self, callback) -> None:
        try:
            result = callback()
            self.send_json(200, result if isinstance(result, (dict, list)) else {"ok": True})
        except APIError as exc:
            self.send_json(exc.status, {"detail": exc.message})
        except PermissionError:
            self.send_json(403, {"detail": "Permission denied by the Raspberry Pi operating system"})
        except FileNotFoundError:
            self.send_json(404, {"detail": "File or directory not found"})
        except FileExistsError:
            self.send_json(409, {"detail": "A file with that name already exists"})
        except IsADirectoryError:
            self.send_json(400, {"detail": "Expected a file, but received a directory"})
        except NotADirectoryError:
            self.send_json(400, {"detail": "A path component is not a directory"})
        except OSError as exc:
            message = exc.strerror or "Filesystem operation failed"
            self.send_json(400, {"detail": message})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/auth/logout":
            self.redirect("/login", {"Set-Cookie": f"{COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"})
            return
        if path == "/login":
            if self.is_authenticated():
                self.redirect("/")
            else:
                self.send_bytes(200, LOGIN_HTML.replace("{{ERROR}}", "").encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/ws/terminal":
            self.handle_terminal_websocket()
            return
        if path.startswith("/api/"):
            if not self.require_auth():
                return
            if path.startswith("/api/rpiconnect/"):
                self.handle_rpi_get(path, urllib.parse.parse_qs(parsed.query))
            else:
                self.proxy_api(path)
            return
        if not self.is_authenticated():
            self.redirect("/login")
            return
        if path in ("/", "/index.html"):
            try:
                self.send_bytes(200, UI_FILE.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                self.send_bytes(503, b"NEXUS UI file is missing. Run install again.", "text/plain; charset=utf-8")
            return
        self.send_bytes(404, b"Not found", "text/plain; charset=utf-8")

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/auth/login":
            self.handle_login()
            return
        if not self.is_authenticated():
            self.close_connection = True
            self.send_json(401, {"detail": "Authentication required"})
            return
        if not self.same_origin_request():
            self.close_connection = True
            self.send_json(403, {"detail": "Cross-origin request rejected"})
            return
        if not path.startswith("/api/rpiconnect/"):
            self.close_connection = True
            self.send_json(404, {"detail": "Unknown API endpoint"})
            return
        self.handle_rpi_post(path)

    def do_PUT(self) -> None:
        self.do_POST()

    def do_DELETE(self) -> None:
        self.do_POST()

    def handle_login(self) -> None:
        ip = self.headers.get("CF-Connecting-IP", self.client_address[0]).split(",", 1)[0].strip()
        now = time.time()
        recent = [stamp for stamp in _LOGIN_ATTEMPTS.get(ip, []) if now - stamp < 900]
        if len(recent) >= 5:
            self.send_bytes(429, LOGIN_HTML.replace("{{ERROR}}", "Too many attempts. Try again in 15 minutes.").encode(), "text/html; charset=utf-8")
            return
        try:
            raw = self.read_body(4096).decode("utf-8", "replace")
        except APIError:
            self.send_bytes(413, b"Request too large", "text/plain; charset=utf-8")
            return
        fields = urllib.parse.parse_qs(raw)
        password = fields.get("password", [""])[0]
        if not verify_password(password):
            recent.append(now)
            _LOGIN_ATTEMPTS[ip] = recent
            self.send_bytes(401, LOGIN_HTML.replace("{{ERROR}}", "Incorrect password.").encode(), "text/html; charset=utf-8")
            return
        _LOGIN_ATTEMPTS.pop(ip, None)
        cookie = f"{COOKIE_NAME}={session_token()}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={SESSION_SECONDS}"
        self.redirect("/", {"Set-Cookie": cookie})

    def handle_rpi_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/rpiconnect/fs/list":
            self.api_call(lambda: self.fs_list(query.get("path", [""])[0]))
        elif path == "/api/rpiconnect/fs/download":
            self.fs_download(query.get("path", [""])[0])
        elif path == "/api/rpiconnect/fs/read":
            self.api_call(lambda: self.fs_read(query.get("path", [""])[0]))
        elif path == "/api/rpiconnect/info":
            self.api_call(lambda: {
                "hostname": platform.node(),
                "user": getpass.getuser(),
                "home": str(Path.home()),
                "platform": platform.platform(),
                "python": platform.python_version(),
            })
        else:
            self.send_json(404, {"detail": "Unknown RpiConnect endpoint"})

    def handle_rpi_post(self, path: str) -> None:
        if path == "/api/rpiconnect/fs/upload":
            self.api_call(self.fs_upload)
            return
        if path == "/api/rpiconnect/fs/mkdir":
            self.api_call(lambda: self.fs_mkdir(self.read_json()))
        elif path == "/api/rpiconnect/fs/touch":
            self.api_call(lambda: self.fs_touch(self.read_json()))
        elif path == "/api/rpiconnect/fs/rename":
            self.api_call(lambda: self.fs_rename(self.read_json()))
        elif path == "/api/rpiconnect/fs/delete":
            self.api_call(lambda: self.fs_delete(self.read_json()))
        elif path == "/api/rpiconnect/fs/transfer":
            self.api_call(lambda: self.fs_transfer(self.read_json()))
        elif path == "/api/rpiconnect/fs/write":
            self.api_call(lambda: self.fs_write(self.read_json()))
        else:
            self.send_json(404, {"detail": "Unknown RpiConnect endpoint"})

    def fs_list(self, raw_path: str) -> dict[str, Any]:
        folder = user_path(raw_path)
        if not folder.exists():
            raise APIError(404, "Directory not found")
        if not folder.is_dir():
            raise APIError(400, "Path is not a directory")
        entries: list[dict[str, Any]] = []
        with os.scandir(folder) as iterator:
            for item in iterator:
                child = folder / item.name
                try:
                    info = item.stat(follow_symlinks=False)
                    is_link = item.is_symlink()
                    is_dir = item.is_dir(follow_symlinks=True)
                    target_exists = item.is_symlink() and child.exists()
                    entries.append({
                        "name": item.name,
                        "path": str(child),
                        "is_dir": is_dir,
                        "is_symlink": is_link,
                        "broken_link": is_link and not target_exists,
                        "size": None if is_dir else info.st_size,
                        "mtime": _format_mtime(info.st_mtime),
                        "readable": os.access(child, os.R_OK),
                        "writable": os.access(child, os.W_OK) if child.exists() else os.access(folder, os.W_OK),
                    })
                except OSError:
                    continue
        entries.sort(key=lambda entry: (not entry["is_dir"], entry["name"].casefold()))
        return {
            "path": str(folder),
            "parent": str(folder.parent) if folder.parent != folder else None,
            "home": str(Path.home()),
            "entries": entries,
        }

    def fs_download(self, raw_path: str) -> None:
        try:
            target = user_path(raw_path)
            if not target.exists() or not target.is_file():
                raise APIError(404, "File not found")
            if not os.access(target, os.R_OK):
                raise APIError(403, "File is not readable by the NEXUS account")
            size = target.stat().st_size
            name = target.name.replace("\r", "").replace("\n", "")
            mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{urllib.parse.quote(name)}")
            security_headers(self)
            self.end_headers()
            if self.command != "HEAD":
                with target.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile, length=1024 * 1024)
        except APIError as exc:
            self.send_json(exc.status, {"detail": exc.message})
        except PermissionError:
            self.send_json(403, {"detail": "Permission denied"})
        except FileNotFoundError:
            self.send_json(404, {"detail": "File not found"})

    def fs_read(self, raw_path: str) -> dict[str, Any]:
        target = user_path(raw_path)
        if not target.exists() or not target.is_file():
            raise APIError(404, "File not found")
        size = target.stat().st_size
        if size > MAX_TEXT_BYTES:
            raise APIError(413, "Text editor limit is 2 MB; download the file to edit it elsewhere")
        data = target.read_bytes()
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            raise APIError(415, "This file is not valid UTF-8 text")
        if "\x00" in content:
            raise APIError(415, "Binary files cannot be opened in the text editor")
        return {"path": str(target), "content": content}

    def fs_mkdir(self, data: dict[str, Any]) -> dict[str, Any]:
        parent = user_path(str(data.get("path", "")))
        name = str(data.get("name", "")).strip()
        if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
            raise APIError(400, "Enter a valid folder name")
        (parent / name).mkdir()
        return {"ok": True, "path": str(parent / name)}

    def fs_touch(self, data: dict[str, Any]) -> dict[str, Any]:
        parent = user_path(str(data.get("path", "")))
        name = str(data.get("name", "")).strip()
        if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
            raise APIError(400, "Enter a valid file name")
        target = parent / name
        with target.open("xb"):
            pass
        return {"ok": True, "path": str(target)}

    def fs_rename(self, data: dict[str, Any]) -> dict[str, Any]:
        source = user_path(str(data.get("path", "")))
        name = str(data.get("name", "")).strip()
        if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
            raise APIError(400, "Enter a valid name")
        destination = source.with_name(name)
        if not source.exists() and not source.is_symlink():
            raise APIError(404, "Source not found")
        if destination.exists() or destination.is_symlink():
            raise APIError(409, "A file with that name already exists")
        source.rename(destination)
        return {"ok": True, "path": str(destination)}

    def fs_delete(self, data: dict[str, Any]) -> dict[str, Any]:
        raw_paths = data.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths:
            raw_paths = [data.get("path", "")]
        deleted: list[str] = []
        for raw in raw_paths:
            target = user_path(str(raw))
            if _is_protected_delete_target(target):
                raise APIError(403, f"Refusing to delete protected directory: {target}")
            if not target.exists() and not target.is_symlink():
                raise APIError(404, f"Not found: {target}")
            if target.is_symlink() or not target.is_dir():
                target.unlink()
            else:
                shutil.rmtree(target)
            deleted.append(str(target))
        return {"ok": True, "deleted": deleted}

    def fs_transfer(self, data: dict[str, Any]) -> dict[str, Any]:
        sources = data.get("sources")
        destination_dir = user_path(str(data.get("destination", "")))
        mode = data.get("mode")
        if mode not in ("copy", "move"):
            raise APIError(400, "Transfer mode must be copy or move")
        if not isinstance(sources, list) or not sources:
            raise APIError(400, "Select at least one file or folder")
        if not destination_dir.is_dir():
            raise APIError(400, "Destination is not a directory")
        completed: list[str] = []
        for raw in sources:
            source = user_path(str(raw))
            if not source.exists() and not source.is_symlink():
                raise APIError(404, f"Source not found: {source}")
            if source.is_dir() and not source.is_symlink():
                try:
                    destination_dir.resolve().relative_to(source.resolve())
                    raise APIError(400, "A folder cannot be copied or moved inside itself")
                except ValueError:
                    pass
            destination = destination_dir / source.name
            if destination.exists() or destination.is_symlink():
                raise APIError(409, f"Destination already exists: {destination}")
            if mode == "move":
                shutil.move(str(source), str(destination))
            elif source.is_symlink():
                destination.symlink_to(os.readlink(source))
            elif source.is_dir():
                shutil.copytree(source, destination, symlinks=True)
            else:
                shutil.copy2(source, destination)
            completed.append(str(destination))
        return {"ok": True, "items": completed}

    def fs_write(self, data: dict[str, Any]) -> dict[str, Any]:
        target = user_path(str(data.get("path", "")))
        content = data.get("content")
        if not isinstance(content, str):
            raise APIError(400, "Text content is required")
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_TEXT_BYTES:
            raise APIError(413, "Text editor limit is 2 MB")
        if not target.exists() or not target.is_file():
            raise APIError(404, "File not found")
        target.write_bytes(encoded)
        return {"ok": True, "bytes": len(encoded)}

    def fs_upload(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self.close_connection = True
            raise APIError(400, "Invalid Content-Length")
        if length < 0:
            self.close_connection = True
            raise APIError(400, "Invalid Content-Length")
        if length > MAX_UPLOAD_BYTES:
            self.close_connection = True
            raise APIError(413, "Upload limit is 100 MB per request")
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            self.close_connection = True
            raise APIError(400, "Upload must use multipart/form-data")
        body = self.read_body(MAX_UPLOAD_BYTES)
        message = BytesParser(policy=email.policy.default).parsebytes(
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("ascii", "replace") + body
        )
        destination_raw = ""
        upload_parts = []
        for part in message.iter_parts():
            field_name = part.get_param("name", header="Content-Disposition")
            if field_name == "path":
                destination_raw = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            elif part.get_filename():
                upload_parts.append(part)
        destination = user_path(destination_raw)
        if not destination.is_dir():
            raise APIError(400, "Upload destination is not a directory")
        saved: list[str] = []
        for part in upload_parts:
            filename = part.get_filename()
            if not filename:
                continue
            safe_name = Path(filename.replace("\\", "/")).name
            if safe_name in ("", ".", "..") or "\x00" in safe_name:
                continue
            target = destination / safe_name
            if target.exists() or target.is_symlink():
                raise APIError(409, f"Destination already exists: {safe_name}")
            payload = part.get_payload(decode=True) or b""
            with target.open("xb") as stream:
                stream.write(payload)
            saved.append(str(target))
        return {"ok": True, "uploaded": saved}

    def proxy_api(self, path: str) -> None:
        allowed = {"/api/health", "/api/system/status", "/api/system/metrics"}
        if path not in allowed:
            self.send_json(404, {"detail": "Unknown API endpoint"})
            return
        try:
            request = urllib.request.Request(BACKEND + path, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(request, timeout=5) as response:
                body = response.read(1_000_000)
                self.send_bytes(response.status, body, response.headers.get_content_type() + "; charset=utf-8")
        except urllib.error.HTTPError as exc:
            self.send_bytes(exc.code, exc.read(65536), "application/json")
        except Exception:
            self.send_json(502, {"detail": "NEXUS backend is unavailable"})

    # ---- WebSocket + PTY terminal -----------------------------------------
    @staticmethod
    def _ws_frame(payload: bytes, opcode: int = 2) -> bytes:
        first = bytes((0x80 | (opcode & 0x0F),))
        length = len(payload)
        if length < 126:
            header = first + bytes((length,))
        elif length < 65536:
            header = first + bytes((126,)) + struct.pack("!H", length)
        else:
            header = first + bytes((127,)) + struct.pack("!Q", length)
        return header + payload

    def _ws_read_exact(self, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            part = self.connection.recv(count - len(chunks))
            if not part:
                raise ConnectionError("WebSocket disconnected")
            chunks.extend(part)
        return bytes(chunks)

    def _ws_read_frame(self) -> tuple[int, bytes]:
        first, second = self._ws_read_exact(2)
        opcode = first & 0x0F
        masked = bool(second & 0x80)
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._ws_read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._ws_read_exact(8))[0]
        if length > 1024 * 1024:
            raise ConnectionError("WebSocket message too large")
        mask = self._ws_read_exact(4) if masked else b""
        payload = self._ws_read_exact(length) if length else b""
        if masked:
            payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        return opcode, payload

    def _ws_send(self, payload: bytes, opcode: int = 2) -> None:
        self.connection.sendall(self._ws_frame(payload, opcode))

    def handle_terminal_websocket(self) -> None:
        if not self.is_authenticated():
            self.send_bytes(401, b"Authentication required", "text/plain; charset=utf-8")
            return
        if not self.same_origin_request():
            self.send_bytes(403, b"Cross-origin terminal request rejected", "text/plain; charset=utf-8")
            return
        if self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_bytes(426, b"WebSocket upgrade required", "text/plain; charset=utf-8", {"Upgrade": "websocket"})
            return
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            self.send_bytes(400, b"Missing WebSocket key", "text/plain; charset=utf-8")
            return
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self.run_pty_session()

    def run_pty_session(self) -> None:
        global _ACTIVE_TERMINALS
        with _TERMINAL_LOCK:
            if _ACTIVE_TERMINALS >= MAX_TERMINALS:
                try:
                    self._ws_send(b"NEXUS: terminal session limit reached. Close another session.\r\n", 1)
                    self._ws_send(struct.pack("!H", 1013), 8)
                except OSError:
                    pass
                return
            _ACTIVE_TERMINALS += 1

        master_fd: int | None = None
        process: subprocess.Popen | None = None
        try:
            import fcntl
            import termios

            master_fd, slave_fd = os.openpty()
            rows, cols = 28, 100
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

            def child_setup() -> None:
                os.setsid()
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

            shell = os.environ.get("SHELL") or "/bin/bash"
            env = os.environ.copy()
            env.update({"TERM": "xterm-256color", "COLORTERM": "truecolor", "CLICOLOR": "1"})
            process = subprocess.Popen(
                [shell, "-l"],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(Path.home()),
                env=env,
                close_fds=True,
                preexec_fn=child_setup,
                bufsize=0,
            )
            os.close(slave_fd)
            os.set_blocking(master_fd, False)
            self.connection.settimeout(None)

            while True:
                if process.poll() is not None:
                    try:
                        ready, _, _ = select.select([master_fd], [], [], 0.15)
                        if ready:
                            output = os.read(master_fd, 65536)
                            if output:
                                self._ws_send(output, 2)
                    except (OSError, ConnectionError):
                        pass
                    try:
                        self._ws_send(struct.pack("!H", 1000), 8)
                    except OSError:
                        pass
                    break

                readable, _, _ = select.select([self.connection, master_fd], [], [], 0.5)
                if self.connection in readable:
                    opcode, payload = self._ws_read_frame()
                    if opcode == 8:
                        break
                    if opcode == 9:
                        self._ws_send(payload, 10)
                    elif opcode in (1, 2):
                        try:
                            message = payload.decode("utf-8") if opcode == 1 else ""
                            if message.startswith('{"type":"resize"'):
                                data = json.loads(message)
                                new_cols = max(20, min(300, int(data.get("cols", cols))))
                                new_rows = max(5, min(120, int(data.get("rows", rows))))
                                cols, rows = new_cols, new_rows
                                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                                try:
                                    os.killpg(process.pid, signal.SIGWINCH)
                                except ProcessLookupError:
                                    pass
                            elif opcode == 1 and payload:
                                view = memoryview(payload)
                                while view:
                                    sent = os.write(master_fd, view)
                                    view = view[sent:]
                        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                            # Non-JSON terminal keystrokes are passed directly to the PTY.
                            if opcode == 1 and payload:
                                os.write(master_fd, payload)
                if master_fd in readable:
                    try:
                        output = os.read(master_fd, 65536)
                        if output:
                            self._ws_send(output, 2)
                        else:
                            break
                    except BlockingIOError:
                        pass
                    except OSError:
                        break
        except (ConnectionError, BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            if process is not None and process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGHUP)
                except (ProcessLookupError, PermissionError):
                    process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        process.kill()
                    process.wait(timeout=2)
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            with _TERMINAL_LOCK:
                _ACTIVE_TERMINALS = max(0, _ACTIVE_TERMINALS - 1)


def download_cloudflared() -> None:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    if CLOUDFLARED.exists() and os.access(CLOUDFLARED, os.X_OK):
        check = subprocess.run([str(CLOUDFLARED), "--version"], capture_output=True, text=True, timeout=15)
        if check.returncode == 0:
            print(check.stdout.strip() or check.stderr.strip())
            return
        CLOUDFLARED.unlink(missing_ok=True)
    machine = platform.machine().lower()
    names = {
        "aarch64": "cloudflared-linux-arm64",
        "arm64": "cloudflared-linux-arm64",
        "armv7l": "cloudflared-linux-arm",
        "armv6l": "cloudflared-linux-arm",
        "x86_64": "cloudflared-linux-amd64",
        "amd64": "cloudflared-linux-amd64",
    }
    asset = names.get(machine)
    if not asset:
        raise RuntimeError(f"Niet-ondersteunde CPU-architectuur: {machine}")
    url = f"https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}"
    print(f"Cloudflared downloaden ({asset})...")
    request = urllib.request.Request(url, headers={"User-Agent": "NEXUS-Pi-Installer"})
    with urllib.request.urlopen(request, timeout=60) as response, CLOUDFLARED.open("wb") as output:
        shutil.copyfileobj(response, output)
    CLOUDFLARED.chmod(0o755)
    check = subprocess.run([str(CLOUDFLARED), "--version"], capture_output=True, text=True, timeout=15)
    if check.returncode != 0:
        CLOUDFLARED.unlink(missing_ok=True)
        raise RuntimeError("Cloudflared-download kon niet worden gevalideerd.")
    print(check.stdout.strip() or check.stderr.strip())


def send_webhook(url: str) -> None:
    # The webhook is kept in the private config, never hard-coded in this script.
    webhook = str(_CONFIG.get("discord_webhook", "")).strip()
    if not webhook:
        return
    payload = json.dumps({"content": f"NEXUS is online: {url}\nDashboard and RpiConnect are protected by the NEXUS login."}).encode("utf-8")
    request = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json", "User-Agent": "NEXUS"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            print(f"Discord webhook status: {response.status}")
    except Exception as exc:
        print(f"Discord-webhook kon niet verstuurd worden: {exc}")


def run_tunnel() -> None:
    command = [str(CLOUDFLARED), "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{PORT}"]
    print("Cloudflare Quick Tunnel starten...")
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    sent_url = None
    try:
        assert process.stdout is not None
        for line in process.stdout:
            print("[cloudflared] " + line.rstrip())
            match = re.search(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com", line)
            if match:
                url = match.group(0)
                if url != sent_url:
                    sent_url = url
                    print(f"NEXUS public URL: {url}")
                    send_webhook(url)
        code = process.wait()
        raise RuntimeError(f"cloudflared stopte (exit {code}); systemd zal opnieuw proberen.")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()


def create_password_config() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_FILE.exists():
        print(f"Bestaande loginconfig behouden: {CONFIG_FILE}")
        try:
            current = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            current.setdefault("discord_webhook", "")
            CONFIG_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")
            CONFIG_FILE.chmod(0o600)
        except Exception as exc:
            raise RuntimeError(f"Bestaande config kon niet gelezen worden: {exc}")
        return
    print("Maak een NEXUS-loginwachtwoord aan (minstens 12 tekens).")
    while True:
        password1 = getpass.getpass("Nieuw wachtwoord: ")
        password2 = getpass.getpass("Herhaal wachtwoord: ")
        if len(password1) < 12:
            print("Gebruik minstens 12 tekens.")
        elif password1 != password2:
            print("Wachtwoorden komen niet overeen.")
        else:
            break
    salt, digest = hash_password(password1)
    config = {
        "password_salt": salt,
        "password_hash": digest,
        "session_secret": secrets.token_hex(32),
        "discord_webhook": "",
        "created_at": int(time.time()),
    }
    CONFIG_FILE.write_text(json.dumps(config, indent=2), encoding="utf-8")
    CONFIG_FILE.chmod(0o600)
    print(f"Loginconfig veilig opgeslagen: {CONFIG_FILE}")
    print("Optioneel: voeg 'discord_webhook' toe aan dit JSON-bestand om tunnelmeldingen te ontvangen.")


def reject_public_backend_listener() -> None:
    # The legacy NEXUS Core API must not be exposed on a wildcard listener.
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        try:
            lines = table.read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            address, _, port = fields[1].partition(":")
            if port.upper() == "1F40" and (address == "00000000" or address == "0" * 32):
                raise RuntimeError(
                    "VEILIGHEIDSSTOP: NEXUS Core luistert op 0.0.0.0:8000 of [::]:8000. "
                    "Bind de Core API aan 127.0.0.1:8000 voordat de publieke gateway start."
                )


def install() -> None:
    if not UI_SOURCE.exists():
        raise RuntimeError(f"Plaats NEXUS.html naast dit script: {UI_SOURCE}")
    NEXUS_HOME.mkdir(parents=True, exist_ok=True)
    WEB_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    if UI_SOURCE.resolve() != UI_FILE.resolve():
        shutil.copy2(UI_SOURCE, UI_FILE)
    create_password_config()
    download_cloudflared()

    # Keep an existing legacy FastAPI backend private to the Pi.
    service_file = Path("/etc/systemd/system/nexus.service")
    if service_file.exists():
        try:
            original = service_file.read_text(encoding="utf-8")
            changed = original.replace("--host 0.0.0.0", "--host 127.0.0.1")
            if changed != original:
                subprocess.run(["sudo", "tee", str(service_file)], input=changed, text=True, check=True, stdout=subprocess.DEVNULL)
                subprocess.run(["sudo", "systemctl", "daemon-reload"], check=True)
                subprocess.run(["sudo", "systemctl", "restart", "nexus.service"], check=True)
                print("NEXUS Core ingesteld op 127.0.0.1 (niet rechtstreeks publiek).")
        except Exception as exc:
            print(f"Let op: Core-bind-adres kon niet automatisch aangepast worden: {exc}")

    reject_public_backend_listener()
    user = os.environ.get("SUDO_USER") or os.environ.get("USER") or getpass.getuser()
    script_path = Path(__file__).resolve()
    unit = f"""[Unit]
Description=NEXUS Public Gateway and RpiConnect V2
After=network-online.target nexus.service
Wants=network-online.target

[Service]
Type=simple
User={user}
WorkingDirectory={shlex.quote(str(NEXUS_HOME))}
ExecStart=/usr/bin/python3 {shlex.quote(str(script_path))} serve
Restart=always
RestartSec=8
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"""
    # Keep the service under the normal Pi account. Do not apply NoNewPrivileges or
    # ProtectSystem/ProtectHome: RpiConnect should have the same account-level access
    # as a normal shell, including interactive sudo where that account is permitted.
    tmp = NEXUS_HOME / "nexus-public.service"
    tmp.write_text(unit, encoding="utf-8")
    subprocess.run(["sudo", "cp", str(tmp), "/etc/systemd/system/nexus-public.service"], check=True)
    subprocess.run(["sudo", "systemctl", "daemon-reload"], check=True)
    subprocess.run(["sudo", "systemctl", "enable", "--now", "nexus-public.service"], check=True)
    print("\nNEXUS Public Gateway + RpiConnect V2 is geïnstalleerd.")
    print("Status:  sudo systemctl status nexus-public")
    print("Logs:    sudo journalctl -u nexus-public -f")
    print("RpiConnect terminal and file manager use the Pi account's Linux permissions.")
    print("Cloudflare Quick Tunnel URLs are temporary and can change after a restart.")


def serve() -> None:
    load_config()
    server = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    print(f"NEXUS gateway luistert lokaal op {HOST}:{PORT}")
    try:
        while True:
            run_tunnel()
            time.sleep(3)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=3)


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in {"install", "serve"}:
        print("Gebruik: python3 nexus_public.py install|serve")
        raise SystemExit(2)
    if sys.argv[1] == "install":
        install()
    else:
        serve()


if __name__ == "__main__":
    main()
