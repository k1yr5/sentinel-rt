"""Thread-safe audit log of every network operation and refusal."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from .util import utc_now


class AuditLog:
    """Append-only JSONL audit log, also kept in memory for reports."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else None
        self.entries: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._handle = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = open(self.path, "a", encoding="utf-8", newline="\n")

    def append(self, **fields: Any) -> Dict[str, Any]:
        with self._lock:
            entry: Dict[str, Any] = {"seq": len(self.entries) + 1}
            entry.update(fields)
            entry.setdefault("timestamp", utc_now())
            # Keep the documented field order: seq, timestamp, then details.
            ordered = {"seq": entry.pop("seq"), "timestamp": entry.pop("timestamp")}
            ordered.update(entry)
            self.entries.append(ordered)
            if self._handle is not None:
                self._handle.write(json.dumps(ordered, ensure_ascii=False) + "\n")
                self._handle.flush()
            return ordered

    def close(self) -> None:
        with self._lock:
            if self._handle is not None:
                try:
                    self._handle.flush()
                    self._handle.close()
                finally:
                    self._handle = None

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self.entries]
