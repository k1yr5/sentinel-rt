"""Lifecycle management for the built-in deliberately-vulnerable lab."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .util import utc_now

READY_TIMEOUT_SECONDS = 8.0
STOP_TIMEOUT_SECONDS = 5.0


class LabError(Exception):
    """Lab lifecycle failure with a user-facing message."""


def _state_dir() -> Path:
    override = os.environ.get("SENTINEL_LAB_STATE")
    base = Path(override) if override else Path(tempfile.gettempdir()) / "sentinel-rt-lab"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _state_file() -> Path:
    return _state_dir() / "lab.json"


def _log_file() -> Path:
    return _state_dir() / "lab.log"


def _server_script() -> Path:
    return Path(__file__).resolve().parent.parent / "examples" / "lab" / "server.py"


def _read_state() -> Optional[Dict[str, Any]]:
    path = _state_file()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "pid" in data and "port" in data:
            return data
    except (OSError, json.JSONDecodeError):
        return None
    return None


def _write_state(state: Dict[str, Any]) -> None:
    _state_file().write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _probe_http(port: int, timeout: float = 0.5) -> bool:
    connection = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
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


def _probe_tcp(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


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


def _terminate(pid: int) -> None:
    pid = int(pid)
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
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def lab_up(port: int = 8088, tls_port: int = 0) -> Dict[str, Any]:
    """Start the loopback lab as a detached process and wait until it answers."""
    port = _validate_port(port, "--port")
    tls_port = _validate_port(tls_port, "--tls-port", allow_zero=True)
    if tls_port and tls_port == port:
        raise LabError("--tls-port must differ from --port")

    existing = _read_state()
    if existing and _probe_http(int(existing["port"])):
        existing_tls = int(existing.get("tls_port") or 0)
        if int(existing["port"]) == port and existing_tls == tls_port:
            return {"status": "already_running", **existing}
        raise LabError(
            f"lab is already running at {existing.get('http_url')} (pid {existing.get('pid')}, "
            f"tls_port {existing_tls}). Run 'sentinel lab down' before starting a different configuration."
        )
    if existing:
        try:
            _state_file().unlink()
        except OSError:
            pass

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
        tail = _log_tail()
        raise LabError(
            f"lab server did not become ready on 127.0.0.1:{port} within {READY_TIMEOUT_SECONDS:.0f}s."
            + (f" Log tail:\n{tail}" if tail else "")
        )

    state: Dict[str, Any] = {
        "pid": process.pid,
        "port": port,
        "tls_port": tls_port,
        "http_url": f"http://127.0.0.1:{port}",
        "https_url": f"https://127.0.0.1:{tls_port}" if tls_port else None,
        "started_at": utc_now(),
        "log_path": str(log_path),
        "server_script": str(script),
    }
    _write_state(state)
    return {"status": "started", **state}


def lab_status() -> Dict[str, Any]:
    state = _read_state()
    if not state:
        return {"running": False, "message": "Lab is not running."}
    running = _probe_http(int(state["port"]))
    result = dict(state)
    result["running"] = running
    if not running:
        result["message"] = "Lab state exists but the server is not responding; run 'sentinel lab down' to clean up."
    return result


def lab_down() -> Dict[str, Any]:
    state = _read_state()
    if not state:
        return {"stopped": False, "message": "No lab is running (no state file)."}
    port = int(state["port"])
    pid = int(state["pid"])
    was_running = _probe_http(port)
    if was_running:
        _terminate(pid)
        deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if not _probe_http(port, timeout=0.3):
                break
            time.sleep(0.1)
        if _probe_http(port, timeout=0.3):
            raise LabError(f"lab process {pid} did not stop within {STOP_TIMEOUT_SECONDS:.0f}s")
        try:
            _state_file().unlink()
        except OSError:
            pass
        return {"stopped": True, "pid": pid, "port": port, "message": "Lab stopped."}
    try:
        _state_file().unlink()
    except OSError:
        pass
    return {
        "stopped": False,
        "stale": True,
        "message": "Removed stale lab state; the server was not running.",
    }
