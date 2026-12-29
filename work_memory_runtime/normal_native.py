"""Attach the capture observer to an already-running local OpenCode service."""

from __future__ import annotations

import json
import os
import re
import socket
import stat
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep

from .background import _pairs
from .capture_authority import CaptureDenied
from .deployment_config import private_bytes
from .native_capture import (
    NativeAccess,
    NativeCapture,
    _runtime_tcp_inode,
    _runtime_verified_read,
)
from .support import Deadline, JSONValue, LoopbackClient


def _process(pid: int, deadline: Deadline) -> tuple[str, int, int]:
    """Bind same-user process birth and loaded executable; access or drift denies."""
    deadline.remaining()
    proc = Path("/proc") / str(pid)
    if proc.stat().st_uid != os.getuid() or not (proc / "ns/net").samefile(
        "/proc/self/ns/net"
    ):
        raise CaptureDenied("Current local OpenCode service required")
    with (proc / "stat").open("rb") as stream:
        raw = stream.read(4097)
    fields = raw.rsplit(b")", 1)[-1].split()
    if len(raw) > 4096 or len(fields) < 20 or fields[0] in (b"Z", b"X"):
        raise CaptureDenied("Live OpenCode process identity required")
    executable = (proc / "exe").stat()
    deadline.remaining()
    return fields[19].decode("ascii"), executable.st_dev, executable.st_ino


def _registration(path: Path, deadline: Deadline) -> bytes:
    """Read the daemon's owner-only registration from its canonical path."""
    raw, identity = _runtime_verified_read(path, 8192, deadline)
    if stat.S_IMODE(identity[5]) != 0o600:
        raise CaptureDenied("Private OpenCode service registration required")
    return raw


def _tcp_table(pid: int, deadline: Deadline) -> bytes:
    """Read the selected daemon's bounded IPv4 TCP inventory; failures deny."""
    deadline.remaining()
    with (Path("/proc") / str(pid) / "net/tcp").open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise CaptureDenied("Runtime TCP inventory exceeded bound")
    return raw


def _owns_socket(pid: int, inode: str, deadline: Deadline) -> bool:
    """Look only at the selected process. An unreadable live descriptor denies."""
    target = f"socket:[{inode}]"
    with os.scandir(Path("/proc") / str(pid) / "fd") as descriptors:
        for index, descriptor in enumerate(descriptors):
            deadline.remaining()
            if index >= 4096:
                raise CaptureDenied("Runtime FD inventory exceeded bound")
            try:
                if os.readlink(descriptor.path) == target:
                    return True
            except FileNotFoundError:
                continue
    return False


def _selected_listener(pid: int, port: int, deadline: Deadline) -> str:
    """Require the sole bound loopback socket and its selected process descriptor."""
    address = f"0100007F:{port:04X}"
    inode = _runtime_tcp_inode(_tcp_table(pid, deadline), address)
    if not _owns_socket(pid, inode, deadline):
        raise CaptureDenied("Selected runtime listener FD required")
    if _runtime_tcp_inode(_tcp_table(pid, deadline), address) != inode:
        raise CaptureDenied("Runtime listener changed during association")
    return inode


def _accepted_inode(raw: bytes, local: str, remote: str) -> str | None:
    """Find the established server end of this exact IPv4 connection, if accepted."""
    matches = [
        row
        for line in raw.decode("ascii").splitlines()[1:]
        if (row := line.split())[1:3] == [local, remote]
    ]
    if len(matches) > 1:
        raise CaptureDenied("Ambiguous accepted runtime socket")
    if not matches:
        return None
    row = matches[0]
    if len(row) < 10 or not row[9].isdecimal():
        raise CaptureDenied("Invalid accepted runtime socket")
    if row[3] != "01" or row[9] == "0":
        return None
    if row[7] != str(os.getuid()):
        raise CaptureDenied("Current user must own accepted runtime socket")
    return row[9]


@dataclass(frozen=True, kw_only=True)
class NormalNativeAccess(NativeAccess):
    """Fixed local listener and startup approval for one ordinary service lifetime."""

    registration: Path
    registration_revision: str
    pid: int
    port: int
    process_identity: tuple[str, int, int]
    listener_inode: str

    def validate(self, deadline: Deadline | None = None) -> None:
        """Recheck the binding and private approval; deny on expiry, drift or I/O."""
        budget = deadline or Deadline.after(3)
        if (
            sha256(private_bytes(self.work_config)).hexdigest()
            != self.work_config_revision
            or sha256(_registration(self.registration, budget)).hexdigest()
            != self.registration_revision
            or _process(self.pid, budget) != self.process_identity
            or _selected_listener(self.pid, self.port, budget) != self.listener_inode
            or _process(self.pid, budget) != self.process_identity
        ):
            raise CaptureDenied("OpenCode service or independent work approval changed")

    def check_peer(self, connection: socket.socket, deadline: Deadline) -> None:
        """Require the selected daemon to own this accepted connection before use."""
        host, client_port = connection.getsockname()
        if host != "127.0.0.1" or connection.getpeername() != ("127.0.0.1", self.port):
            raise CaptureDenied("Current loopback connection required")
        local, remote = f"0100007F:{self.port:04X}", f"0100007F:{client_port:04X}"
        end = monotonic() + min(0.5, deadline.remaining())
        while (remaining := end - monotonic()) > 0:
            inode = _accepted_inode(_tcp_table(self.pid, deadline), local, remote)
            if inode is not None and _owns_socket(self.pid, inode, deadline):
                self.validate(deadline)
                if (
                    _accepted_inode(_tcp_table(self.pid, deadline), local, remote)
                    == inode
                    and _owns_socket(self.pid, inode, deadline)
                    and _process(self.pid, deadline) == self.process_identity
                ):
                    return
                raise CaptureDenied("Accepted runtime socket changed")
            sleep(min(0.01, remaining, deadline.remaining()))
        raise CaptureDenied("Selected daemon did not accept this connection")


def attach_normal_service(
    registration: Path,
    *,
    expected_pid: int,
    work_config: Path,
    work_roots: tuple[Path, ...],
    actor_id: str,
    deadline: Deadline,
    worker_agent: str = "writer",
) -> NormalNativeAccess:
    """Return native access for a host-selected, existing OpenCode process.

    registration is the native owner's private service record. expected_pid must
    come from the trusted caller's observed native process, never the record alone
    or a model. work_config, work_roots and actor_id are independent host approvals.
    worker_agent selects the shared service's verified native analysis role.
    CaptureDenied, OSError, malformed JSON and timeouts reject unsafe input. This
    starts no server, changes no config, and grants no note access or persistence.
    """
    if (
        type(expected_pid) is not int
        or expected_pid <= 0
        or not work_roots
        or len(work_roots) > 128
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", actor_id)
        or worker_agent not in ("writer", "plan")
        or any(
            not root.is_absolute()
            or root.resolve(strict=True) != root
            or not root.is_dir()
            or work_config.is_relative_to(root)
            or registration.is_relative_to(root)
            for root in work_roots
        )
    ):
        raise CaptureDenied("Independent ordinary service and work selection required")
    approval = sha256(private_bytes(work_config)).hexdigest()
    raw = _registration(registration, deadline)
    data = json.loads(raw, object_pairs_hook=_pairs)
    if (
        not isinstance(data, dict)
        or set(data) != {"id", "version", "url", "pid", "password"}
        or type(data["pid"]) is not int
        or data["pid"] != expected_pid
        or any(
            not isinstance(data[key], str)
            for key in ("id", "version", "url", "password")
        )
        or not data["id"]
        or not data["version"]
        or len(data["password"]) < 24
    ):
        raise CaptureDenied("Unexpected ordinary OpenCode service registration")
    client = LoopbackClient(data["url"], data["password"])
    process = _process(expected_pid, deadline)
    listener = _selected_listener(expected_pid, client.port, deadline)
    access = NormalNativeAccess(
        url=data["url"],
        authorization=client.authorization,
        work_config=work_config,
        work_config_revision=approval,
        work_roots=work_roots,
        runtime_version=data["version"],
        actor_id=actor_id,
        worker_agent=worker_agent,
        registration=registration,
        registration_revision=sha256(raw).hexdigest(),
        pid=expected_pid,
        port=client.port,
        process_identity=process,
        listener_inode=listener,
    )
    access.validate(deadline)
    return access


def normal_listener_pid(registration: Path, deadline: Deadline) -> int:
    """Observe the loopback listener's PID independently of its saved PID field."""
    record = json.loads(_registration(registration, deadline), object_pairs_hook=_pairs)
    if not isinstance(record, dict) or not isinstance(record.get("url"), str):
        raise CaptureDenied("Ordinary OpenCode registration unavailable")
    port = LoopbackClient(record["url"], "unused").port
    result = subprocess.run(
        ["/usr/sbin/ss", "-Hlnpt", f"sport = :{port}"],
        capture_output=True,
        check=True,
        timeout=deadline.remaining(),
        env={"LANG": "C.UTF-8"},
    )
    rows = [
        line
        for line in result.stdout.splitlines()
        if f"127.0.0.1:{port}".encode() in line.split()
    ]
    pids = set(re.findall(rb"\bpid=(\d+)\b", b"\n".join(rows)))
    if len(rows) != 1 or len(pids) != 1:
        raise CaptureDenied("Exact ordinary OpenCode listener required")
    return int(pids.pop())


def normal_explicit_config(pid: int) -> str | None:
    """Resolve any explicit configuration file from the actual service environment."""
    proc = Path("/proc") / str(pid)
    with (proc / "environ").open("rb") as stream:
        values = stream.read(65537)
    if len(values) > 65536:
        raise CaptureDenied("Bounded ordinary OpenCode environment required")
    for value in values.split(b"\0"):
        if value.startswith(b"OPENCODE_CONFIG=") and value != b"OPENCODE_CONFIG=":
            path = Path(os.fsdecode(value.split(b"=", 1)[1]))
            return (
                str((proc / "cwd").resolve(strict=True) / path)
                if not path.is_absolute()
                else str(path)
            )
    return None


def normal_worker_model(
    native: NativeCapture, session: str, deadline: Deadline
) -> dict[str, JSONValue]:
    """Return the observed parent route, using primary history for an implicit model."""
    model = native._session(session, deadline).get("model")
    if model is None:
        model = next(
            (
                row.get("model")
                for row in reversed(native._context(session, deadline))
                if row.get("type") == "assistant" and row.get("error") is None
            ),
            None,
        )
    if (
        not isinstance(model, dict)
        or set(model) - {"variant"} != {"providerID", "id"}
        or not all(
            isinstance(item, str) and 0 < len(item) <= 256 for item in model.values()
        )
    ):
        raise CaptureDenied("Actual ordinary parent model unavailable")
    return model
