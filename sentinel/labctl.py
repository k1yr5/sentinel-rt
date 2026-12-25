"""Lifecycle management for the built-in deliberately-vulnerable lab.

Lab commands coordinate through an exclusive lock file in the lab state
directory so concurrent ``lab up`` calls cannot spawn two servers for the same
state. State is written atomically, carries the recorded PID and port, and is
validated defensively so a corrupt state file can always be cleared by
``lab down``.
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .util import utc_now

READY_TIMEOUT_SECONDS = 8.0
STOP_TIMEOUT_SECONDS = 5.0
LOCK_TIMEOUT_SECONDS = 30.0
LOCK_STALE_SECONDS = 60.0
_ACTIVE_PROCESS_EXIT_CODE = 259  # Windows STILL_ACTIVE
# Detached Popen handles started by this process, so lab_down can reap them
# cleanly without ResourceWarnings; entries are removed when the lab stops.
_DETACHED_PROCESSES: Dict[int, subprocess.Popen] = {}


class LabError(Exception):
    """Lab lifecycle failure with a user-facing message."""


# ------------------------------------------------------------------ paths
def _state_dir() -> Path:
    override = os.environ.get("SENTINEL_LAB_STATE")
    base = Path(override) if override else Path(tempfile.gettempdir()) / "sentinel-rt-lab"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _state_file() -> Path:
    return _state_dir() / "lab.json"


def _lock_file() -> Path:
    return _state_dir() / "lab.lock"


def _log_file() -> Path:
    return _state_dir() / "lab.log"


def _server_script() -> Path:
    return Path(__file__).resolve().parent.parent / "examples" / "lab" / "server.py"


# --------------------------------------------------------------- lock + pids
def _pid_alive(pid: Any) -> bool:
    """Cross-platform process liveness check for a recorded lab PID."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
            kernel32.GetExitCodeProcess.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            handle = kernel32.OpenProcess(0x1000, 0, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return int(code.value) == _ACTIVE_PROCESS_EXIT_CODE
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            try:
                os.kill(int(pid), 0)
                return True
            except OSError:
                return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _parse_lock(text: str) -> Tuple[Optional[int], Optional[float]]:
    parts = text.strip().split()
    if len(parts) < 2:
        return None, None
    try:
        return int(parts[0]), float(parts[1])
    except ValueError:
        return None, None


def _lock_is_stale(lock_path: Path, text: str) -> bool:
    try:
        age = time.time() - lock_path.stat().st_mtime
    except OSError:
        return False
    pid, timestamp = _parse_lock(text)
    if pid is not None and not _pid_alive(pid):
        return True
    if timestamp is not None and time.time() - timestamp > LOCK_STALE_SECONDS:
        return True
    return age > LOCK_STALE_SECONDS


@contextlib.contextmanager
def _lab_lock(timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Exclusive inter-process lock around state mutations (lab up / lab down)."""
    lock_path = _lock_file()
    token = f"{os.getpid()} {time.time():.3f} {secrets.token_hex(4)}\n"
    deadline = time.monotonic() + timeout
    acquired = False
    while not acquired:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, token.encode("utf-8"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                existing = lock_path.read_text(encoding="utf-8", errors="replace")[:256]
            except OSError:
                existing = ""
            if existing and _lock_is_stale(lock_path, existing):
                try:
                    current = lock_path.read_text(encoding="utf-8", errors="replace")[:256]
                    if current == existing:
                        lock_path.unlink()
                except OSError:
                    pass
                continue
            if time.monotonic() >= deadline:
                raise LabError(
                    "another 'sentinel lab' command is still starting or stopping the lab; try again"
                )
            time.sleep(0.05)
        except OSError as exc:
            raise LabError(f"could not acquire lab lock: {exc}") from exc
    try:
        yield
    finally:
        if acquired:
            try:
                lock_path.unlink()
            except OSError:
                pass


# ----------------------------------------------------------- state persistence
def _read_state() -> Optional[Dict[str, Any]]:
    """Read and validate lab.json. Returns None for missing, corrupt or type-invalid state."""
    path = _state_file()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError, RecursionError, MemoryError):
        return None
    if not isinstance(data, dict):
        return None
    pid = data.get("pid")
    port = data.get("port")
    tls_port = data.get("tls_port", 0)
    if tls_port is None:
        tls_port = 0
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
        return None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    if isinstance(tls_port, bool) or not isinstance(tls_port, int) or not 0 <= tls_port <= 65535:
        return None
    normalized = dict(data)
    normalized["pid"] = pid
    normalized["port"] = port
    normalized["tls_port"] = tls_port
    return normalized


def _write_state(state: Dict[str, Any]) -> None:
    """Atomically replace lab.json so readers never observe a half-written file."""
    target = _state_file()
    temp = target.with_name(f"lab.json.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with open(temp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(state, indent=2) + "\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(temp, target)
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def _remove_state() -> None:
    try:
        _state_file().unlink()
    except OSError:
        pass


# ------------------------------------------------------------------- probing
def _probe_http(port: Any, timeout: float = 0.5) -> bool:
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return False
    connection = http.client.HTTPConnection("127.0.0.1", port_int, timeout=timeout)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        response.read(64)
        server = response.getheader("Server", "")
        return response.status == 200 and server.startswith("SentinelLab")
    except Exception:
        return False
    finally:
        try:
            connection.close()
        except Exception:
            pass


def _probe_tcp(port: Any, timeout: float = 0.5) -> bool:
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return False
    try:
        with socket.create_connection(("127.0.0.1", port_int), timeout=timeout):
            return True
    except OSError:
        return False


def _port_has_listener(port: int, timeout: float = 0.25) -> bool:
    """True when anything accepts a TCP connection on loopback port (catches 0.0.0.0 listeners)."""
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _bind_available(family: int, address: Tuple[Any, ...]) -> bool:
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        elif os.name != "nt":
            # On POSIX, allow binding over dead TIME_WAIT sockets left by HTTP probes
            # while still failing with EADDRINUSE if a process is actively listening.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            except OSError:
                pass
        sock.bind(address)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _port_available(port: int) -> bool:
    """Return True only if the port can be bound exclusively on IPv4 loopback/wildcard.

    A connect probe catches existing 127.0.0.1 and wildcard (0.0.0.0) listeners,
    including Windows' specific-vs-wildcard bind coexistence; bind probes without
    address reuse catch remaining conflicts (and IPv6 wildcard listeners).
    """
    try:
        port = int(port)
    except (TypeError, ValueError):
        return False
    if not 1 <= port <= 65535:
        return False
    if _port_has_listener(port):
        return False
    if not _bind_available(socket.AF_INET, ("127.0.0.1", port)):
        return False
    if not _bind_available(socket.AF_INET, ("0.0.0.0", port)):
        return False
    if socket.has_ipv6:
        try:
            probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        except OSError:
            probe = None
        if probe is not None:
            try:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    try:
                        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    except OSError:
                        pass
                elif os.name != "nt":
                    try:
                        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    except OSError:
                        pass
                probe.bind(("::", port))
            except OSError:
                return False
            finally:
                try:
                    probe.close()
                except OSError:
                    pass
    return True


def _validate_port(port: Any, name: str, allow_zero: bool = False) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise LabError(f"{name} must be an integer")
    if allow_zero and port == 0:
        return 0
    if not 1 <= port <= 65535:
        raise LabError(f"{name} must be between 1 and 65535")
    return port


def _log_tail(limit: int = 2000) -> str:
    path = _log_file()
    try:
        data = path.read_bytes()
        return data[-limit:].decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


# -------------------------------------------------------------- process tools
def _reap_detached(pid: int, timeout: float = 3.0) -> None:
    process = _DETACHED_PROCESSES.pop(int(pid), None)
    if process is None:
        return
    try:
        process.wait(timeout=timeout)
    except Exception:
        pass


def _terminate(pid: int) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        _reap_detached(pid)
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        _reap_detached(pid)
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            _reap_detached(pid)
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    _reap_detached(pid)


def _listener_pids(port: int) -> List[int]:
    """Best-effort PIDs listening on a TCP port (used only to sweep known lab orphans)."""
    pids = set()
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=6,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP":
                continue
            local, foreign = parts[1], parts[2]
            if local.rsplit(":", 1)[-1] != str(port):
                continue
            if not foreign.endswith(":0"):
                continue
            try:
                pid = int(parts[-1])
            except ValueError:
                continue
            if pid > 0:
                pids.add(pid)
        return sorted(pids)
    for command in (
        ["lsof", "-t", f"-iTCP:{port}", "-sTCP:LISTEN"],
        ["ss", "-ltnpH", f"sport = :{port}"],
    ):
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        if command[0] == "lsof":
            for line in proc.stdout.splitlines():
                if line.strip().isdigit():
                    pids.add(int(line.strip()))
        else:
            for match in re.finditer(r"pid=(\d+)", proc.stdout):
                pids.add(int(match.group(1)))
        if pids:
            break
    return sorted(pids)


def _sweep_lab_listeners(port: int, timeout: float = STOP_TIMEOUT_SECONDS) -> Tuple[List[int], bool]:
    """Kill lingering SentinelLab listeners on a port previously owned by this state."""
    killed: List[int] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _probe_http(port, timeout=0.25):
            return killed, True
        pids = [pid for pid in _listener_pids(port) if pid not in killed]
        if not pids:
            time.sleep(0.1)
            continue
        for pid in pids:
            _terminate(pid)
            killed.append(pid)
        time.sleep(0.1)
    return killed, not _probe_http(port, timeout=0.25)


def _wait_dead(pid: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _pid_alive(pid)


# ------------------------------------------------------------------ lifecycle
def lab_up(port: int = 8088, tls_port: int = 0) -> Dict[str, Any]:
    """Start the loopback lab as a detached process and wait until it answers."""
    port = _validate_port(port, "--port")
    tls_port = _validate_port(tls_port, "--tls-port", allow_zero=True)
    if tls_port and tls_port == port:
        raise LabError("--tls-port must differ from --port")

    with _lab_lock():
        existing = _read_state()
        if existing:
            existing_port = existing["port"]
            existing_tls = existing["tls_port"]
            if _probe_http(existing_port):
                if existing_port == port and existing_tls == tls_port:
                    return {**existing, "status": "already_running"}
                raise LabError(
                    f"lab is already running at {existing.get('http_url')} (pid {existing.get('pid')}, "
                    f"tls_port {existing_tls}). Run 'sentinel lab down' before starting a different configuration."
                )
            # Stale state: reap the recorded process (if still alive) and any
            # lingering SentinelLab listener from that state before restarting.
            old_pid = existing["pid"]
            if _pid_alive(old_pid):
                _terminate(old_pid)
                _wait_dead(old_pid, STOP_TIMEOUT_SECONDS)
            if _probe_http(existing_port, timeout=0.3):
                _sweep_lab_listeners(existing_port)
            _remove_state()

        if not _port_available(port):
            raise LabError(f"127.0.0.1:{port} is already in use; choose another --port")
        if tls_port and not _port_available(tls_port):
            raise LabError(f"127.0.0.1:{tls_port} is already in use; choose another --tls-port")

        script = _server_script()
        repo_mode = script.is_file()
        if not repo_mode:
            try:
                spec = importlib.util.find_spec("examples.lab.server")
            except (ImportError, ModuleNotFoundError, ValueError):
                spec = None
            if spec is None:
                raise LabError(
                    f"lab server not found at {script} and the examples.lab package is not installed. "
                    "Run sentinel from a repository checkout or reinstall the package."
                )
        cert = script.parent / "certs" / "lab-cert.pem"
        key = script.parent / "certs" / "lab-key.pem"
        if repo_mode and tls_port and (not cert.is_file() or not key.is_file()):
            raise LabError(f"TLS lab certificate files are missing under {script.parent / 'certs'}")

        if repo_mode:
            command = [sys.executable, "-u", str(script), "--host", "127.0.0.1", "--port", str(port)]
            if tls_port:
                command += ["--tls-port", str(tls_port), "--tls-cert", str(cert), "--tls-key", str(key)]
            working_dir = str(script.parent)
        else:
            # Non-editable wheel installs ship examples.lab as a package with cert data.
            command = [sys.executable, "-u", "-m", "examples.lab.server", "--host", "127.0.0.1", "--port", str(port)]
            if tls_port:
                command += ["--tls-port", str(tls_port)]
            working_dir = str(_state_dir())

        log_path = _log_file()
        env = dict(os.environ)
        env.pop("SENTINEL_LAB_VERBOSE", None)
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": None,
            "stderr": subprocess.STDOUT,
            "cwd": working_dir,
            "env": env,
            "close_fds": True,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = (
                getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            )
        else:
            popen_kwargs["start_new_session"] = True

        with open(log_path, "wb") as log_handle:
            popen_kwargs["stdout"] = log_handle
            try:
                process = subprocess.Popen(command, **popen_kwargs)
            except OSError as exc:
                raise LabError(f"could not start lab server: {exc}") from exc
        _DETACHED_PROCESSES[process.pid] = process

        state: Dict[str, Any] = {
            "pid": process.pid,
            "port": port,
            "tls_port": tls_port,
            "http_url": f"http://127.0.0.1:{port}",
            "https_url": f"https://127.0.0.1:{tls_port}" if tls_port else None,
            "started_at": utc_now(),
            "log_path": str(log_path),
            "server_script": str(script),
            "status": "starting",
        }
        # Record the PID before waiting for readiness so a crash or concurrent
        # observer can always find and clean up the spawned process.
        try:
            _write_state(state)
        except OSError as exc:
            _terminate(process.pid)
            _wait_dead(process.pid, 2.0)
            _remove_state()
            raise LabError(f"could not write lab state: {exc}") from exc

        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        ready = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            if _probe_http(port) and (not tls_port or _probe_tcp(tls_port)):
                ready = True
                break
            time.sleep(0.1)

        if not ready:
            if process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=3)
                except Exception:
                    _terminate(process.pid)
            else:
                _terminate(process.pid)
            _reap_detached(process.pid)
            _wait_dead(process.pid, 2.0)
            if _probe_http(port, timeout=0.3):
                _sweep_lab_listeners(port, timeout=2.0)
            _remove_state()
            tail = _log_tail()
            raise LabError(
                f"lab server did not become ready on 127.0.0.1:{port} within {READY_TIMEOUT_SECONDS:.0f}s."
                + (f" Log tail:\n{tail}" if tail else "")
            )

        state["status"] = "running"
        _write_state(state)
        return {**state, "status": "started"}


def lab_status() -> Dict[str, Any]:
    state = _read_state()
    if not state:
        return {"running": False, "message": "Lab is not running."}
    running = _probe_http(state["port"])
    result = dict(state)
    result["running"] = running
    if not running:
        result["message"] = "Lab state exists but the server is not responding; run 'sentinel lab down' to clean up."
    return result


def lab_down() -> Dict[str, Any]:
    with _lab_lock():
        state_path = _state_file()
        if not state_path.is_file():
            return {"stopped": False, "message": "No lab is running (no state file)."}
        state = _read_state()
        if state is None:
            _remove_state()
            return {
                "stopped": False,
                "stale": True,
                "message": "No lab is running (removed unreadable state file).",
            }

        port = state["port"]
        pid = state["pid"]
        was_running = _probe_http(port)
        pid_was_alive = _pid_alive(pid)
        if not was_running and not pid_was_alive:
            _remove_state()
            return {
                "stopped": False,
                "stale": True,
                "message": "Removed stale lab state; the server was not running.",
            }

        killed_orphans: List[int] = []
        if pid_was_alive:
            _terminate(pid)
            _wait_dead(pid, STOP_TIMEOUT_SECONDS)
        # If a SentinelLab server still answers on the recorded port, it is an
        # orphan (for example from an interrupted older start); sweep it.
        if _probe_http(port, timeout=0.3):
            killed_orphans, _stopped = _sweep_lab_listeners(port, STOP_TIMEOUT_SECONDS)

        if _pid_alive(pid) or _probe_http(port, timeout=0.3):
            # One more attempt for a slow-exiting recorded process.
            _terminate(pid)
            deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
            while time.monotonic() < deadline:
                if not _pid_alive(pid) and not _probe_http(port, timeout=0.2):
                    break
                if _probe_http(port, timeout=0.2):
                    extra, _stopped = _sweep_lab_listeners(port, timeout=1.0)
                    killed_orphans.extend(extra)
                time.sleep(0.1)
        if _pid_alive(pid) or _probe_http(port, timeout=0.3):
            raise LabError(f"lab process {pid} did not stop within {STOP_TIMEOUT_SECONDS:.0f}s")

        _remove_state()
        return {
            "stopped": True,
            "pid": pid,
            "port": port,
            "killed_orphans": killed_orphans,
            "message": "Lab stopped.",
        }
