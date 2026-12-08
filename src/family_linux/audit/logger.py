"""Audit logging for Family Linux.

Records security, policy, account, and runtime enforcement events
to an append-only audit log.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional, Dict, Any

DEFAULT_AUDIT_LOG_PATH = Path("/var/log/family-linux/audit.log")
LOGROTATE_PATH = Path("/etc/logrotate.d/family-linux")


def render_logrotate() -> str:
    """Weekly rotation of the audit log, a year kept, compressed."""
    return (
        "# Managed by Family Linux. Do not edit.\n"
        f"{DEFAULT_AUDIT_LOG_PATH} {{\n"
        "    weekly\n"
        "    rotate 52\n"
        "    compress\n"
        "    delaycompress\n"
        "    missingok\n"
        "    notifempty\n"
        "    create 0600 root root\n"
        "}\n"
    )


@dataclass
class AuditRecord:
    timestamp: str
    event_type: str
    user: str
    severity: str
    details: Dict[str, Any]

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, line: str) -> Optional[AuditRecord]:
        try:
            data = json.loads(line.strip())
            return cls(
                timestamp=data.get("timestamp", ""),
                event_type=data.get("event_type", "UNKNOWN"),
                user=data.get("user", "system"),
                severity=data.get("severity", "INFO"),
                details=data.get("details", {}),
            )
        except Exception:
            return None


class AuditLogger:
    """Manages audit log recording and querying."""

    def __init__(self, log_path: Optional[Path | str] = None, dry_run: bool = False):
        if log_path:
            self.log_path = Path(log_path)
        else:
            if os.path.exists(DEFAULT_AUDIT_LOG_PATH) or os.access("/var/log", os.W_OK):
                self.log_path = DEFAULT_AUDIT_LOG_PATH
            else:
                user_home = Path.home()
                self.log_path = user_home / ".local" / "share" / "family-linux" / "audit.log"

        self.dry_run = dry_run

    def _ensure_log_file(self) -> None:
        if not self.dry_run:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if not self.log_path.exists():
                fd = os.open(str(self.log_path), os.O_WRONLY | os.O_CREAT, 0o600)
                os.close(fd)
                try:
                    os.chmod(self.log_path, 0o600)
                except OSError:
                    pass

    def log(
        self,
        event_type: str,
        user: str = "system",
        severity: str = "INFO",
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        """Appends a new audit record."""
        record = AuditRecord(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            event_type=event_type,
            user=user,
            severity=severity,
            details=details or {},
        )

        if not self.dry_run:
            try:
                self._ensure_log_file()
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(record.to_json() + "\n")
            except OSError:
                pass  # Avoid crashing caller if logging has permission issues

        return record

    @staticmethod
    def _iter_lines_reversed(path: Path, chunk_size: int = 8192):
        """Yields lines from the end of the file without loading the entire log into memory."""
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            pending = b""
            while pos > 0:
                read_size = min(chunk_size, pos)
                pos -= read_size
                f.seek(pos)
                data = f.read(read_size) + pending
                parts = data.split(b"\n")
                pending = parts[0]
                for part in reversed(parts[1:]):
                    yield part.decode("utf-8", errors="replace")
            if pending:
                yield pending.decode("utf-8", errors="replace")

    def get_records(
        self,
        limit: int = 100,
        filter_user: Optional[str] = None,
        filter_type: Optional[str] = None,
    ) -> List[AuditRecord]:
        """Reads recent audit records in reverse chronological order."""
        if not self.log_path.exists():
            return []

        records: List[AuditRecord] = []
        try:
            for line in self._iter_lines_reversed(self.log_path):
                if not line.strip():
                    continue
                rec = AuditRecord.from_json(line)
                if not rec:
                    continue
                if filter_user and rec.user != filter_user:
                    continue
                if filter_type and rec.event_type != filter_type:
                    continue
                records.append(rec)
                if len(records) >= limit:
                    break
        except OSError:
            return []

        return records
