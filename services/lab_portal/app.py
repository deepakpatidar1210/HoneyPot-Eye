"""NovaStore — Decoy E-Commerce Shopping Website (Purple-Team Honeypot Lab Portal).

Strictly sandboxed: NEVER accepts arbitrary external IPs/URLs, executes NO real OS
commands, and creates NO real reverse shells. All interactions emit tagged
source='lab_simulation' telemetry strictly to our own Collector API via X-Sensor-Key.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from flask import Flask, Response, jsonify, redirect, render_template, request

BASE_FILES: dict[str, str] = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "admin:x:1000:1000:NovaStore Admin:/home/admin:/bin/bash\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    ),
    "/etc/hostname": "novastore-web-01\n",
    "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n',
    "/home/admin/notes.txt": "TODO: rotate staging DB credentials.\n",
    "/root/readme.txt": "NovaStore internal decoy web node. All actions are logged.\n",
    "/var/www/novastore/notes.txt": "TODO: rotate staging DB credentials.\n",
    "/var/www/novastore/readme.txt": "NovaStore internal decoy web node. All actions are logged.\n",
    "/var/www/novastore/config.php": "<?php // DECOY CONFIG — NO REAL CREDENTIALS\ndefine('DB_HOST', '10.20.1.25');\n",
    "/var/log/auth.log": "Dec 28 10:12:04 novastore-web-01 sshd[1021]: Accepted password for admin from 10.20.1.5 port 49122 ssh2\n",
}

BASE_DIRS: set[str] = {
    "/", "/etc", "/home", "/home/admin", "/root", "/tmp",
    "/var", "/var/log", "/var/www", "/var/www/novastore", "/var/www/novastore/uploads",
}


class StatefulFakeShell:
    """Strictly in-memory stateful POSIX-like shell (zero OS or network access)."""

    def __init__(self, username: str = "www-data") -> None:
        self.username = username
        self.cwd = "/var/www/novastore"
        self.files = dict(BASE_FILES)
        self.dirs = set(BASE_DIRS)
        self.history: list[str] = []
        self.env = {
            "USER": username,
            "HOME": "/var/www/novastore",
            "SHELL": "/bin/sh",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        }

    def resolve(self, target: str) -> str:
        if not target or target == "~":
            return self.env["HOME"]
        if target.startswith("~/"):
            raw = self.env["HOME"] + target[1:]
        elif target.startswith("/"):
            raw = target
        else:
            raw = f"{self.cwd.rstrip('/')}/{target}"
        parts: list[str] = []
        for p in raw.split("/"):
            if not p or p == ".":
                continue
            if p == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(p)
        return "/" + "/".join(parts)

    def _children(self, directory: str) -> list[str]:
        prefix = "/" if directory == "/" else directory.rstrip("/") + "/"
        names: set[str] = set()
        for path in list(self.dirs) + list(self.files.keys()):
            if path.startswith(prefix) and path != directory:
                rest = path[len(prefix):]
                names.add(rest.split("/", 1)[0])
        return sorted(names)

    def execute(self, cmd_line: str) -> tuple[str, str]:
        line = cmd_line.strip()
        if not line:
            return "", "command"
        self.history.append(line)
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        cmd, args = parts[0].lower(), parts[1:]

        if cmd == "pwd":
            return self.cwd, "command"
        if cmd == "cd":
            target = self.resolve(args[0] if args else "~")
            if target in self.dirs:
                self.cwd = target
                return "", "command"
            return f"sh: cd: {args[0] if args else target}: No such file or directory", "command"
        if cmd in ("ls", "ll", "dir"):
            path_arg = next((a for a in args if not a.startswith("-")), self.cwd)
            target = self.resolve(path_arg)
            if target in self.files:
                return path_arg, "command"
            if target not in self.dirs:
                return f"ls: cannot access '{path_arg}': No such file or directory", "command"
            entries = self._children(target)
            long_fmt = cmd == "ll" or any("l" in a for a in args if a.startswith("-"))
            if long_fmt:
                rows = [f"total {len(entries) * 4}"]
                for name in entries:
                    full = f"{target.rstrip('/')}/{name}"
                    perms = "drwxr-xr-x" if full in self.dirs else "-rw-r--r--"
                    size = 4096 if full in self.dirs else len(self.files.get(full, ""))
                    rows.append(f"{perms} 1 {self.username} {self.username} {size:4d} Dec 28 12:00 {name}")
                return "\n".join(rows), "command"
            return "  ".join(entries), "command"
        if cmd == "cat":
            if not args:
                return "", "command"
            target = self.resolve(args[0])
            if target in self.dirs:
                return f"cat: {args[0]}: Is a directory", "command"
            return self.files.get(target, f"cat: {args[0]}: No such file or directory").rstrip("\n"), "command"
        if cmd in ("head", "tail") and args:
            target = self.resolve(args[-1])
            if target not in self.files:
                return f"{cmd}: cannot open '{args[-1]}': No such file or directory", "command"
            lines = self.files[target].splitlines()
            return "\n".join(lines[:5] if cmd == "head" else lines[-5:]), "command"
        if cmd == "touch" and args:
            target = self.resolve(args[0])
            self.files.setdefault(target, "")
            return "", "command"
        if cmd == "mkdir" and args:
            target = self.resolve(args[-1])
            self.dirs.add(target)
            return "", "command"
        if cmd == "rm" and args:
            target = self.resolve(args[-1])
            if target in self.files:
                del self.files[target]
                return "", "command"
            if target in self.dirs and target != "/":
                self.dirs.discard(target)
                return "", "command"
            return f"rm: cannot remove '{args[-1]}': No such file or directory", "command"
        if cmd == "grep" and len(args) >= 2:
            needle, target = args[0].lower(), self.resolve(args[1])
            if target not in self.files:
                return f"grep: {args[1]}: No such file or directory", "command"
            matches = [ln for ln in self.files[target].splitlines() if needle in ln.lower()]
            return "\n".join(matches), "command"
        if cmd == "find":
            start = self.resolve(args[0] if args and not args[0].startswith("-") else self.cwd)
            prefix = "/" if start == "/" else start.rstrip("/") + "/"
            hits = sorted(p for p in list(self.dirs) + list(self.files.keys()) if p == start or p.startswith(prefix))
            return "\n".join(hits[:40]), "command"
        if cmd == "echo":
            return " ".join(args), "command"
        if cmd == "whoami":
            return self.username, "command"
        if cmd == "id":
            return f"uid=33({self.username}) gid=33({self.username}) groups=33({self.username})", "command"
        if cmd == "hostname":
            return "novastore-web-01", "command"
        if cmd == "uname":
            if "-a" in args:
                return "Linux novastore-web-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux", "command"
            if "-r" in args:
                return "5.15.0-91-generic", "command"
            return "Linux", "command"
        if cmd == "date":
            return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y"), "command"
        if cmd == "uptime":
            return " 12:10:04 up 14 days,  3:22,  1 user,  load average: 0.12, 0.08, 0.05", "command"
        if cmd == "df":
            return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G   11G   27G  29% /", "command"
        if cmd == "free":
            return "              total        used        free\nMem:          4.0Gi       1.2Gi       2.8Gi", "command"
        if cmd == "env":
            return "\n".join(f"{k}={v}" for k, v in self.env.items()), "command"
        if cmd == "export" and args and "=" in args[0]:
            k, v = args[0].split("=", 1)
            self.env[k] = v
            return "", "command"
        if cmd == "history":
            return "\n".join(f"  {i}  {h}" for i, h in enumerate(self.history, 1)), "command"
        if cmd == "ps":
            return "PID   USER     CMD\n1     root     /sbin/init\n412   www-data nginx: worker\n518   mysql    mysqld\n622   redis    redis-server", "command"
        if cmd in ("ifconfig", "ip"):
            return "eth0: inet 10.20.1.15  netmask 255.255.255.0  broadcast 10.20.1.255", "command"
        if cmd in ("netstat", "ss"):
            return "Proto Local Address     State\ntcp   0.0.0.0:22        LISTEN\ntcp   0.0.0.0:80        LISTEN\ntcp   127.0.0.1:3306    LISTEN\ntcp   127.0.0.1:6379    LISTEN", "command"
        if cmd == "crontab":
            return f"no crontab for {self.username}", "command"
        if cmd == "chmod":
            return "", "command"
        if cmd == "clear":
            return "__CLEAR__", "command"
        if cmd in ("wget", "curl"):
            return f"[SIMULATED] {cmd}: outbound request blocked; URL logged to SOC.", "command"
        if cmd in ("ssh", "scp"):
            target = args[-1] if args else "host"
            return f"ssh: connect to host {target} port 22: Connection timed out", "lateral_movement"
        if cmd == "help":
            return (
                "Commands: ls, ll, cd, pwd, cat, head, tail, grep, find, touch, mkdir, rm, echo,\n"
                "          whoami, id, hostname, uname, date, uptime, df, free, env, export, history,\n"
                "          ps, ifconfig, ip, netstat, ss, crontab, chmod, wget, curl, ssh, clear, help"
            ), "command"
        return f"sh: {cmd}: command not found", "command"


SHELL_SESSIONS: dict[str, StatefulFakeShell] = {}
SHELL_LOCK = threading.Lock()


def _get_shell(sid: str) -> StatefulFakeShell:
    with SHELL_LOCK:
        if sid not in SHELL_SESSIONS:
            SHELL_SESSIONS[sid] = StatefulFakeShell()
        return SHELL_SESSIONS[sid]

PRODUCTS = [
    {"id": 1, "name": "AeroBook Pro 14", "category": "Laptops", "price": 1299, "rating": "4.8", "tag": "Best Seller"},
    {"id": 2, "name": "Pulse ANC Headphones", "category": "Audio", "price": 249, "rating": "4.7", "tag": "New"},
    {"id": 3, "name": "Chronos Smart Watch", "category": "Wearables", "price": 199, "rating": "4.6", "tag": "Hot"},
    {"id": 4, "name": "KeyForge Mechanical 75%", "category": "Accessories", "price": 139, "rating": "4.9", "tag": "Top Rated"},
    {"id": 5, "name": "Vision 27\" 4K Monitor", "category": "Monitors", "price": 449, "rating": "4.7", "tag": "Sale"},
    {"id": 6, "name": "CloudDrive NVMe 2TB", "category": "Storage", "price": 169, "rating": "4.8", "tag": "Popular"},
]


def fake_shell_exec(cmd_line: str) -> tuple[str, str]:
    """In-memory decoy shell — zero real OS access or network calls."""
    parts = cmd_line.strip().split()
    cmd = (parts[0] if parts else "").lower()
    args = parts[1:]

    if cmd == "whoami":
        return "www-data", "command"
    if cmd == "id":
        return "uid=33(www-data) gid=33(www-data) groups=33(www-data)", "command"
    if cmd == "uname":
        return "Linux novastore-web-01 5.15.0-91-generic x86_64 GNU/Linux", "command"
    if cmd in ("ls", "ll", "dir"):
        return "notes.txt  readme.txt  config.php  uploads/", "command"
    if cmd == "pwd":
        return "/var/www/novastore", "command"
    if cmd == "cat" and args:
        return FAKE_FILES.get(args[0], f"cat: {args[0]}: No such file or directory"), "command"
    if cmd in ("ifconfig", "ip"):
        return "eth0: inet 10.20.1.15  netmask 255.255.255.0", "command"
    if cmd == "ps":
        return "PID USER     CMD\n1   root     /sbin/init\n412 www-data nginx: worker\n518 mysql    mysqld\n622 redis    redis-server", "command"
    if cmd in ("wget", "curl"):
        return f"[SIMULATED] {cmd}: outbound request blocked; URL logged to SOC.", "command"
    if cmd in ("ssh", "scp"):
        target = args[-1] if args else "host"
        return f"ssh: connect to host {target} port 22: Connection timed out", "lateral_movement"
    if cmd == "help":
        return "Commands: ls, pwd, cat, whoami, id, uname, ifconfig, ps, wget, curl, ssh, help", "command"
    return f"sh: {cmd}: command not found", "command"


# Obviously fake honeytoken values tied to nothing real (for credential-reuse detection).
HONEYTOKENS = {
    "novastore_ro",
    "Decoy#2026",
    "nv_decoy_000000000000_fake",
}

FAILED_LOGIN_COUNTS: dict[str, int] = {}
LOGIN_LOCK = threading.Lock()


def _client_ip() -> str:
    return request.headers.get("X-Forwarded-For", request.remote_addr or "198.51.100.99").split(",")[0].strip()


def _contains_honeytoken(*values: str) -> str | None:
    joined = " ".join(v for v in values if v)
    for tok in HONEYTOKENS:
        if tok.lower() in joined.lower():
            return tok
    return None


def create_lab_app() -> Flask:
    base = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )
    api_url = os.getenv("API_COLLECTOR_URL", "http://127.0.0.1:8000").rstrip("/")
    sensor_key = os.getenv("SENSOR_API_KEY", "dev-sensor-key-change-me")
    soc_url = os.getenv("PUBLIC_SOC_URL", "http://127.0.0.1:5001").rstrip("/")
    lab_ip = "198.51.100.99"  # RFC 5737 documentation IP

    @app.after_request
    def _fake_server_header(resp: Response) -> Response:
        resp.headers["Server"] = "Apache/2.4.29 (Ubuntu)"
        return resp

    def emit(payload: dict[str, Any]) -> dict[str, Any]:
        body = {
            "source": "lab_simulation",
            "sensor_id": "novastore-lab-01",
            "src_ip": payload.pop("src_ip", lab_ip),
            **payload,
        }
        r = requests.post(
            f"{api_url}/api/ingest",
            json=body,
            headers={"X-Sensor-Key": sensor_key},
            timeout=5,
        )
        r.raise_for_status()
        return r.json()["event"]

    def safe_emit(payload: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return emit(payload)
        except requests.RequestException:
            return None

    def log_recon(path: str) -> None:
        safe_emit({
            "service": "http",
            "action": "http_request",
            "session_id": f"recon-{uuid.uuid4().hex[:6]}",
            "payload": f"GET {path} (recon lure hit)",
            "metadata": {
                "tag": "recon",
                "path": path,
                "user_agent": request.headers.get("User-Agent", ""),
                "client_ip": _client_ip(),
            },
        })

    @app.get("/")
    def index() -> str:
        return render_template("index.html", products=PRODUCTS, soc_url=soc_url, api_url=api_url)

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "novastore-decoy-lab", "collector": api_url}

    # ---------- Recon Lures (all static, obviously fake data) ----------
    @app.get("/robots.txt")
    def robots_txt() -> Response:
        log_recon("/robots.txt")
        text = (
            "User-agent: *\n"
            "Disallow: /admin\n"
            "Disallow: /backup\n"
            "Disallow: /console\n"
            "Disallow: /old-admin\n"
        )
        return Response(text, mimetype="text/plain")

    @app.get("/.env")
    def fake_env() -> Response:
        log_recon("/.env")
        text = (
            "# DECOY HONEYPOT CONFIG - FAKE VALUES ONLY\n"
            "APP_ENV=staging\n"
            "DB_HOST=127.0.0.1\n"
            "DB_USER=novastore_ro\n"
            "DB_PASS=Decoy#2026\n"
            "API_KEY=nv_decoy_000000000000_fake\n"
        )
        return Response(text, mimetype="text/plain")

    @app.get("/config.php.bak")
    def fake_config_bak() -> Response:
        log_recon("/config.php.bak")
        text = (
            "<?php\n"
            "// DECOY BACKUP CONFIG - CONNECTS TO NOTHING REAL\n"
            "define('DB_USER', 'novastore_ro');\n"
            "define('DB_PASS', 'Decoy#2026');\n"
            "define('API_KEY', 'nv_decoy_000000000000_fake');\n"
        )
        return Response(text, mimetype="text/plain")

    @app.get("/backup.zip")
    @app.get("/backup")
    def fake_backup() -> Response:
        log_recon(request.path)
        text = (
            "NovaStore Decoy Backup Archive (simulated placeholder)\n"
            "Contains fake references only: config.php.bak, .env\n"
            "DB_USER=novastore_ro\n"
        )
        return Response(text, mimetype="text/plain")

    @app.get("/old-admin")
    @app.get("/wp-login.php")
    def fake_legacy_login() -> Response:
        log_recon(request.path)
        return redirect("/?login=1", code=302)

    @app.get("/api/products")
    def api_products() -> Any:
        q = request.args.get("q", "").strip()
        if q:
            suspicious = any(k in q.lower() for k in ("'", "union", "select", "<script", "../"))
            try:
                emit({
                    "service": "http",
                    "action": "http_request",
                    "session_id": request.args.get("sid") or f"shop-{uuid.uuid4().hex[:6]}",
                    "payload": f"GET /api/products?q={q[:120]}",
                    "metadata": {"scanner": "SQLmap" if suspicious else "", "path": "/api/products"},
                })
            except requests.RequestException:
                pass
        filtered = [
            p for p in PRODUCTS
            if not q or q.lower() in p["name"].lower() or q.lower() in p["category"].lower()
        ]
        return jsonify({"products": filtered})

    @app.post("/lab/login")
    def lab_login() -> Any:
        body = request.get_json(silent=True) or {}
        username = str(body.get("username", "")).strip()[:64]
        password = str(body.get("password", "")).strip()[:64]
        sid = str(body.get("session_id", "")).strip() or f"shop-{uuid.uuid4().hex[:6]}"
        client_ip = _client_ip()
        ua = request.headers.get("User-Agent", "")
        valid_creds = {
            "admin@novastore.local": "admin123",
        }
        reused = _contains_honeytoken(username, password)
        try:
            events_out: list[dict[str, Any]] = []
            if reused:
                events_out.append(emit({
                    "service": "http",
                    "action": "exploit_probe",
                    "session_id": sid,
                    "username": username,
                    "password": password,
                    "payload": f"honeytoken_used: decoy credential '{reused}' reused on /login",
                    "metadata": {"tag": "honeytoken_used", "honeytoken": reused, "severity_override": "high", "user_agent": ua, "client_ip": client_ip},
                }))

            if valid_creds.get(username.lower()) != password:
                with LOGIN_LOCK:
                    FAILED_LOGIN_COUNTS[client_ip] = FAILED_LOGIN_COUNTS.get(client_ip, 0) + 1
                    attempts = FAILED_LOGIN_COUNTS[client_ip]
                is_bf = attempts >= 5
                ev_attempt = emit({
                    "service": "http",
                    "action": "auth_attempt",
                    "session_id": sid,
                    "username": username or "unknown",
                    "password": password,
                    "payload": f"POST /login FAILED user={username or 'unknown'} (attempt #{attempts})" + (" [brute_force]" if is_bf else ""),
                    "metadata": {
                        "path": "/login",
                        "success": False,
                        "attempts": attempts,
                        "tag": "brute_force" if is_bf else "auth_fail",
                        "user_agent": ua,
                        "client_ip": client_ip,
                    },
                })
                events_out.append(ev_attempt)
                return jsonify({
                    "ok": False,
                    "session_id": sid,
                    "error": "Invalid email or password.",
                    "brute_force": is_bf,
                    "honeytoken_used": bool(reused),
                    "events": events_out,
                }), 401

            with LOGIN_LOCK:
                FAILED_LOGIN_COUNTS[client_ip] = 0
            ev_attempt = emit({
                "service": "http",
                "action": "auth_attempt",
                "session_id": sid,
                "username": username,
                "password": password,
                "payload": f"POST /login SUCCESS user={username}",
                "metadata": {"path": "/login", "success": True, "user_agent": ua, "client_ip": client_ip},
            })
            ev_ok = emit({
                "service": "http",
                "action": "auth_success",
                "session_id": sid,
                "username": username,
                "password": password,
                "payload": f"Admin console session opened for {username}",
                "metadata": {"path": "/admin", "user_agent": ua, "client_ip": client_ip},
            })
            events_out.extend([ev_attempt, ev_ok])
            return jsonify({"ok": True, "session_id": sid, "username": username, "events": events_out})
        except requests.RequestException as exc:
            return jsonify({"error": f"Collector API unreachable: {exc}"}), 502

    @app.post("/lab/admin_probe")
    def lab_admin_probe() -> Any:
        body = request.get_json(silent=True) or {}
        sid = str(body.get("session_id", "")).strip() or f"shop-{uuid.uuid4().hex[:6]}"
        username = str(body.get("username", "admin"))[:64]
        try:
            ev = emit({
                "service": "http",
                "action": "exploit_probe",
                "session_id": sid,
                "username": username,
                "payload": "POST /admin/diagnostics?cmd=id (decoy web-shell trap)",
                "metadata": {
                    "path": "/admin/diagnostics",
                    "web_shell_path": True,
                    "filename": "diag_plugin.php",
                    "sha256": hashlib.sha256(b"NOVASTORE_DECOY_DIAG_META").hexdigest(),
                    "size_bytes": 25,
                    "preview_strings": "NOVASTORE_DECOY_DIAG_META",
                },
            })
            return jsonify({"ok": True, "session_id": sid, "shell_unlocked": True, "events": [ev]})
        except requests.RequestException as exc:
            return jsonify({"error": f"Collector API unreachable: {exc}"}), 502

    @app.post("/lab/shell")
    def lab_shell() -> Any:
        body = request.get_json(silent=True) or {}
        cmd = str(body.get("cmd", "")).strip()[:200]
        sid = str(body.get("session_id", "")).strip() or f"shop-sh-{uuid.uuid4().hex[:6]}"
        if not cmd:
            return jsonify({"error": "cmd required"}), 400
        shell = _get_shell(sid)
        out, ev_action = shell.execute(cmd)
        reused = _contains_honeytoken(cmd)
        try:
            if reused:
                safe_emit({
                    "service": "ssh",
                    "action": "exploit_probe",
                    "session_id": sid,
                    "username": shell.username,
                    "payload": f"honeytoken_used: decoy secret '{reused}' reused in shell: {cmd}",
                    "metadata": {"tag": "honeytoken_used", "honeytoken": reused, "severity_override": "high", "cwd": shell.cwd},
                })
            ev = emit({
                "service": "ssh",
                "action": ev_action,
                "session_id": sid,
                "username": shell.username,
                "payload": cmd,
                "metadata": {"response": out, "cwd": shell.cwd},
            })
            return jsonify({"ok": True, "session_id": sid, "cwd": shell.cwd, "output": out, "honeytoken_used": bool(reused), "event": ev})
        except requests.RequestException as exc:
            return jsonify({"error": f"Collector API unreachable: {exc}"}), 502

    return app


if __name__ == "__main__":
    port = int(os.getenv("PORT", os.getenv("LAB_PORT", "5002")))
    host = os.getenv("LAB_HOST", "127.0.0.1")
    print(f"[+] NovaStore Decoy Lab Portal running at http://{host}:{port}")
    create_lab_app().run(host=host, port=port, threaded=True, use_reloader=False)
