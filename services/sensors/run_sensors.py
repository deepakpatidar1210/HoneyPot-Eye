"""Isolated 6-service asyncio honeypot sensor daemon (SSH, HTTP, FTP, SMB, MySQL, Redis).

Zero database access: every event is pushed to the Core API Collector via X-Sensor-Key.
All sensors bind to 127.0.0.1 by default (override via SENSORS_HOST inside Docker).
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import shlex
import struct
import uuid

from client import CollectorClient

FAKE_FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\nsvc_backup:x:1001:1001::/var/backups:/bin/sh\n",
    "/etc/hostname": "srv-dmz-01\n",
    "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n',
    "/home/admin/notes.txt": "TODO: rotate staging DB credentials.\n",
    "notes.txt": "TODO: rotate staging DB credentials.\n",
    "readme.txt": "Internal decoy bastion. All actions are logged.\n",
    "/root/readme.txt": "Internal decoy bastion. All actions are logged.\n",
}


class FakeShell:
    """Strictly in-memory decoy shell — zero OS command execution or outbound traffic."""

    def __init__(self, username: str = "root") -> None:
        self.username = username or "root"
        self.cwd = "/root" if self.username == "root" else "/home/admin"

    def execute(self, line: str) -> tuple[str, str, bool]:
        cmd_line = line.strip()
        if not cmd_line:
            return "", "command", False
        try:
            parts = shlex.split(cmd_line)
        except ValueError:
            parts = cmd_line.split()
        cmd, args = parts[0].lower(), parts[1:]

        if cmd in ("exit", "logout", "quit"):
            return "logout\n", "disconnect", True
        if cmd == "whoami":
            return f"{self.username}\n", "command", False
        if cmd == "id":
            uid = 0 if self.username == "root" else 1000
            return f"uid={uid}({self.username}) gid={uid}({self.username})\n", "command", False
        if cmd == "uname":
            return "Linux srv-dmz-01 5.15.0-91-generic x86_64 GNU/Linux\n", "command", False
        if cmd == "pwd":
            return f"{self.cwd}\n", "command", False
        if cmd in ("ls", "ll", "dir"):
            return "notes.txt  .ssh  readme.txt\n", "command", False
        if cmd == "cat" and args:
            return FAKE_FILES.get(args[0], f"cat: {args[0]}: No such file or directory\n"), "command", False
        if cmd in ("ifconfig", "ip"):
            return "eth0: inet 10.20.1.15  netmask 255.255.255.0\n", "command", False
        if cmd == "ps":
            return "PID USER CMD\n1 root /sbin/init\n412 mysql /usr/sbin/mysqld\n518 redis /usr/bin/redis-server\n", "command", False
        if cmd in ("wget", "curl"):
            return f"[SIMULATED] {cmd}: logged transfer attempt; no external request executed.\n", "command", False
        if cmd in ("ssh", "scp"):
            target = args[-1] if args else "host"
            return f"ssh: connect to host {target} port 22: Connection timed out\n", "lateral_movement", False
        return f"bash: {cmd}: command not found\n", "command", False


class SensorSuite:
    """Starts all 6 decoy TCP listeners and forwards normalized events to the Collector API."""

    def __init__(self, host: str, client: CollectorClient) -> None:
        self.host = host
        self.client = client
        self.servers: list[asyncio.AbstractServer] = []
        self.ports = {
            "ssh": int(os.getenv("HP_SSH_PORT", "2222")),
            "http": int(os.getenv("HP_HTTP_PORT", "8080")),
            "ftp": int(os.getenv("HP_FTP_PORT", "2121")),
            "smb": int(os.getenv("HP_SMB_PORT", "4450")),
            "mysql": int(os.getenv("HP_MYSQL_PORT", "3307")),
            "redis": int(os.getenv("HP_REDIS_PORT", "6380")),
        }

    async def start(self) -> None:
        handlers = {
            "ssh": self._ssh,
            "http": self._http,
            "ftp": self._ftp,
            "smb": self._smb,
            "mysql": self._mysql,
            "redis": self._redis,
        }
        for name, fn in handlers.items():
            srv = await asyncio.start_server(fn, self.host, self.ports[name])
            self.servers.append(srv)
            print(f"[sensor] {name.upper():5s} listening on {self.host}:{self.ports[name]}")

    async def stop(self) -> None:
        for srv in self.servers:
            srv.close()
            await srv.wait_closed()

    async def _ssh(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid = f"ssh-{uuid.uuid4().hex[:8]}"
        try:
            writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            await writer.drain()
            first = (await asyncio.wait_for(reader.readline(), timeout=15)).decode(errors="replace").strip()
            if not first:
                return
            if first.startswith("SSH-"):
                self.client.emit({"service": "ssh", "action": "connect", "src_ip": ip, "src_port": port, "dst_port": self.ports["ssh"], "session_id": sid, "payload": first})
                return
            writer.write(b"password: ")
            await writer.drain()
            pwd = (await asyncio.wait_for(reader.readline(), timeout=15)).decode(errors="replace").strip()
            self.client.emit({"service": "ssh", "action": "auth_attempt", "src_ip": ip, "src_port": port, "dst_port": self.ports["ssh"], "session_id": sid, "username": first, "password": pwd, "payload": f"SSH login user={first}"})
            self.client.emit({"service": "ssh", "action": "auth_success", "src_ip": ip, "src_port": port, "dst_port": self.ports["ssh"], "session_id": sid, "username": first, "password": pwd, "payload": f"Decoy shell opened for {first}"})
            shell = FakeShell(first)
            writer.write(b"Welcome to Ubuntu 22.04.3 LTS\r\n")
            for _ in range(30):
                writer.write(f"{first}@srv-dmz-01:~# ".encode())
                await writer.drain()
                raw = await asyncio.wait_for(reader.readline(), timeout=30)
                if not raw:
                    break
                cmd = raw.decode(errors="replace").strip()
                out, act, done = shell.execute(cmd)
                self.client.emit({"service": "ssh", "action": act, "src_ip": ip, "src_port": port, "dst_port": self.ports["ssh"], "session_id": sid, "username": first, "payload": cmd, "metadata": {"response": out.strip()[:400]}})
                writer.write(out.replace("\n", "\r\n").encode())
                await writer.drain()
                if done:
                    break
        except Exception:
            pass
        finally:
            writer.close()

    async def _http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid = f"http-{uuid.uuid4().hex[:8]}"
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
            lines = raw.decode(errors="replace").split("\r\n")
            method, path = (lines[0].split() + ["GET", "/"])[:2]
            ua = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("user-agent:")), "")
            self.client.emit({"service": "http", "action": "http_request", "src_ip": ip, "src_port": port, "dst_port": self.ports["http"], "session_id": sid, "payload": f"{method} {path}", "metadata": {"user_agent": ua, "path": path}})
            body = "<h1>Corporate Portal</h1>"
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid, user = f"ftp-{uuid.uuid4().hex[:8]}", ""
        try:
            writer.write(b"220 (vsFTPd 3.0.5)\r\n")
            await writer.drain()
            for _ in range(20):
                raw = await asyncio.wait_for(reader.readline(), timeout=20)
                if not raw:
                    break
                parts = raw.decode(errors="replace").strip().split(" ", 1)
                cmd, arg = parts[0].upper(), parts[1] if len(parts) > 1 else ""
                if cmd == "USER":
                    user = arg
                    writer.write(b"331 Password required.\r\n")
                elif cmd == "PASS":
                    self.client.emit({"service": "ftp", "action": "auth_attempt", "src_ip": ip, "src_port": port, "dst_port": self.ports["ftp"], "session_id": sid, "username": user, "password": arg, "payload": f"FTP login user={user}"})
                    writer.write(b"230 Login successful.\r\n")
                elif cmd == "STOR":
                    sha = hashlib.sha256(f"{sid}:{arg}".encode()).hexdigest()
                    self.client.emit({"service": "ftp", "action": "file_upload", "src_ip": ip, "src_port": port, "dst_port": self.ports["ftp"], "session_id": sid, "username": user, "payload": f"STOR {arg}", "metadata": {"filename": arg or "drop.bin", "sha256": sha, "size_bytes": 0}})
                    writer.write(b"226 Transfer recorded.\r\n")
                elif cmd == "QUIT":
                    writer.write(b"221 Goodbye.\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"200 OK.\r\n")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _smb(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid = f"smb-{uuid.uuid4().hex[:8]}"
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=10)
            txt = data.decode("latin-1", errors="replace")
            is_probe = "MS17-010" in txt.upper() or "TRANS2" in txt.upper()
            self.client.emit({"service": "smb", "action": "exploit_probe" if is_probe else "command", "src_ip": ip, "src_port": port, "dst_port": self.ports["smb"], "session_id": sid, "payload": txt[:160], "metadata": {"share_enum": "IPC$" in txt.upper()}})
            writer.write(b"\x00\x00\x00\x27\xffSMBr" + b"\x00" * 35)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _mysql(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid = f"mysql-{uuid.uuid4().hex[:8]}"
        try:
            greet = b"\x0a8.0.35\x00" + struct.pack("<I", 42) + b"12345678\x00" + struct.pack("<H", 0xF7FF) + b"\x21\x02\x00\x81\x00\x15" + b"\x00" * 10 + b"901234567890\x00mysql_native_password\x00"
            writer.write(struct.pack("<I", len(greet))[:3] + b"\x00" + greet)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=10)
            txt = data.decode("latin-1", errors="replace").strip()
            self.client.emit({"service": "mysql", "action": "query" if "SELECT" in txt.upper() else "auth_attempt", "src_ip": ip, "src_port": port, "dst_port": self.ports["mysql"], "session_id": sid, "payload": txt[:200] or "MySQL handshake"})
            err = b"\xff\x15\x04#28000Access denied"
            writer.write(struct.pack("<I", len(err))[:3] + b"\x02" + err)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _redis(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, port = (writer.get_extra_info("peername") or ("127.0.0.1", 0))[:2]
        sid = f"redis-{uuid.uuid4().hex[:8]}"
        try:
            for _ in range(20):
                raw = await asyncio.wait_for(reader.read(2048), timeout=20)
                if not raw:
                    break
                cmd = raw.decode(errors="replace").strip()
                upper = cmd.upper()
                is_miner = any(k in upper for k in ("SLAVEOF", "REPLICAOF", "CONFIG SET", "XMRIG"))
                self.client.emit({"service": "redis", "action": "exploit_probe" if is_miner else "command", "src_ip": ip, "src_port": port, "dst_port": self.ports["redis"], "session_id": sid, "payload": cmd[:200], "metadata": {"cryptominer_indicator": is_miner}})
                writer.write(b"+PONG\r\n" if upper.startswith("PING") else b"+OK\r\n")
                await writer.drain()
                if upper.startswith("QUIT"):
                    break
        except Exception:
            pass
        finally:
            writer.close()


async def _main() -> None:
    host = os.getenv("SENSORS_HOST", "127.0.0.1")
    api_url = os.getenv("API_COLLECTOR_URL", "http://127.0.0.1:8000")
    key = os.getenv("SENSOR_API_KEY", "dev-sensor-key-change-me")
    suite = SensorSuite(host, CollectorClient(api_url, key, os.getenv("SENSOR_ID", "edge-docker-01")))
    await suite.start()
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        await suite.stop()


if __name__ == "__main__":
    asyncio.run(_main())
