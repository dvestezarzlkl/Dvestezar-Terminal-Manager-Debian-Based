"""Control only the verified local OpenVPN instance and the approved certificate CN."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import csv
from ipaddress import ip_address
import socket
import struct
from time import monotonic, sleep
from typing import BinaryIO, Iterator

import psutil

from .client_inventory import Connection, connections_from_status
from .client_provision import Target, valid_cn
from .inventory import Roots, _under_roots
from .webmin_ca import read_ca_file


class ManagementError(RuntimeError):
    """The selected daemon or the result of a targeted operation could not be verified."""


def _connect(sock: socket.socket, target: Target, roots: Roots) -> None:
    address, port, *password = target.server.management
    instance = target.instance
    cwd = instance.working_directory
    if cwd is None or instance.pid <= 1:
        raise ManagementError
    sock.settimeout(4)
    if port == "unix":
        path = _under_roots(cwd, address, roots.allowed)
        sock.connect(str(path))
        pid, _, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if pid != instance.pid:
            raise ManagementError
    else:
        host = ip_address("127.0.0.1" if address == "localhost" else address)
        if not host.is_loopback or not 1 <= int(port) <= 65535:
            raise ManagementError
        sock.connect((str(host), int(port)))
        # Require the selected PID to own the accepted connection before sending a secret.
        peer, local = sock.getpeername()[:2], sock.getsockname()[:2]
        deadline = monotonic() + 1
        process = psutil.Process(instance.pid)
        while not any(c.laddr == peer and c.raddr == local for c in process.net_connections(kind="tcp")):
            if monotonic() >= deadline:
                raise ManagementError
            sleep(.05)
    if password:
        path = _under_roots(cwd, password[0], (roots.config,))
        snapshot = read_ca_file(path, 1024)
        secret = snapshot.data.rstrip(b"\r\n")
        if (snapshot.mode is None or snapshot.mode & 0o077 or not secret
                or b"\r" in secret or b"\n" in secret or b"\0" in secret):
            raise ManagementError
        if sock.recv(15, socket.MSG_WAITALL) != b"ENTER PASSWORD:":
            raise ManagementError
        sock.sendall(secret + b"\n")


class Management:
    """Bounded local management protocol. No user-supplied commands or endpoint overrides."""

    def __init__(self, sock: socket.socket, stream: BinaryIO, target: Target) -> None:
        self.sock = sock
        self.stream = stream
        self.target = target

    def _response(self, *, status: bool = False) -> str:
        lines: list[str] = []
        deadline = monotonic() + 5
        total = 0
        while monotonic() < deadline:
            raw = self.stream.readline(16384)
            total += len(raw)
            if not raw.endswith(b"\n") or total > 2 * 1024 * 1024:
                break
            line = raw.decode("utf-8").rstrip("\r\n")
            if line.startswith(">") or line == "SUCCESS: password is correct":
                continue
            if line.startswith("ERROR:"):
                raise ManagementError
            if not status:
                if line.startswith("SUCCESS:"):
                    return line
                break
            lines.append(line)
            if line == "END":
                return "\n".join(lines)
        raise ManagementError

    def sessions(self) -> tuple[Connection, ...]:
        """Read a complete v3 status from the selected daemon without waiting for the status file."""
        self.sock.sendall(b"status 3\n")
        return connections_from_status(self._response(status=True), 3, self.target.server.network)

    def verify_pid(self) -> None:
        self.sock.sendall(b"pid\n")
        if self._response() != f"SUCCESS: pid={self.target.instance.pid}":
            raise ManagementError

    def disconnect(self, cn: str) -> int:
        """Terminate only this exact CN and verify the other established peers are still present."""
        if not valid_cn(cn):
            raise ManagementError
        self.verify_pid()
        before = self.sessions()
        count = sum(row.common_name == cn for row in before)
        others = Counter((row.common_name, row.peer) for row in before if row.common_name != cn)
        if count:
            self.sock.sendall(f"kill {cn}\n".encode("ascii"))
            self._response()
        deadline = monotonic() + 5
        while monotonic() < deadline:
            after = self.sessions()
            if others - Counter((row.common_name, row.peer) for row in after):
                raise ManagementError
            if all(row.common_name != cn for row in after):
                self.verify_pid()
                return count
            sleep(.15)
        raise ManagementError


@contextmanager
def management_session(target: Target, roots: Roots) -> Iterator[Management]:
    """Require a live, local and PID-matched control channel before any CA mutation."""
    args = target.server.management
    if len(args) not in {2, 3} or not target.instance.running:
        raise ManagementError
    family = socket.AF_UNIX if args[1] == "unix" else socket.AF_INET6 if ":" in args[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        try:
            _connect(sock, target, roots)
        except (OSError, ValueError, psutil.Error) as error:
            raise ManagementError from error
        with sock.makefile("rb") as stream:
            management = Management(sock, stream, target)
            try:
                management.verify_pid()
                management.sessions()
            except (OSError, ValueError, csv.Error) as error:
                raise ManagementError from error
            yield management
