"""Configuration and policy management for Family Linux.

Handles loading, validating, persisting, backing up, and restoring
the Family Linux policy configuration.
"""

from __future__ import annotations

from contextlib import contextmanager
import os
import re
import shutil
import time
from pathlib import Path
from typing import Iterator, Optional, List
import yaml

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None  # type: ignore[assignment]

from family_linux.models import (
    FamilyPolicy,
    ParentAccount,
    ChildAccount,
    SecurityPolicy,
    AgeTier,
)

DEFAULT_SYSTEM_CONFIG_PATH = Path("/etc/family-linux/policy.yaml")
DEFAULT_BACKUP_DIR = Path("/etc/family-linux/backups")
REPO_CONFIG_FALLBACK = Path(__file__).resolve().parent.parent.parent / "config" / "default-policy.yaml"


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    """Exclusive advisory lock on `<path>.lock` to serialise concurrent writers across processes."""
    if _fcntl is None:
        yield
        return
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        _fcntl.flock(fd, _fcntl.LOCK_EX)
        try:
            yield
        finally:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
    finally:
        os.close(fd)


def sanitize_backup_label(label: str) -> str:
    """Keeps backup filenames inside the backups folder: only ASCII letters, digits, '_' and '-'."""
    cleaned = re.sub(r"[^a-z0-9_-]+", "_", label.strip().lower()).strip("_")
    return (cleaned or "snapshot")[:32]


def _write_private_yaml(path: Path, data: dict) -> None:
    """Writes YAML atomically with mode 0600 before it is moved into place."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        yaml.dump(data, f, default_flow_style=False, sort_keys=False)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class PolicyConfigManager:
    """Manages policy file loading, saving, backup, and validation."""

    def __init__(self, config_path: Optional[Path | str] = None, dry_run: bool = False):
        if config_path:
            self.config_path = Path(config_path)
        else:
            # If running as root or system file exists, use system path; otherwise check fallback or local
            if os.path.exists(DEFAULT_SYSTEM_CONFIG_PATH):
                self.config_path = DEFAULT_SYSTEM_CONFIG_PATH
            elif os.access("/etc", os.W_OK):
                self.config_path = DEFAULT_SYSTEM_CONFIG_PATH
            else:
                # User-local runtime path for non-root testing/macOS
                user_home = Path.home()
                self.config_path = user_home / ".config" / "family-linux" / "policy.yaml"

        self.dry_run = dry_run
        self.backup_dir = self.config_path.parent / "backups"

    def ensure_directories(self) -> None:
        """Creates configuration and backup directories."""
        if not self.dry_run:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.backup_dir.mkdir(parents=True, exist_ok=True)

    def load_policy(self) -> FamilyPolicy:
        """Loads policy from file or initializes from defaults."""
        if self.config_path.exists():
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            return FamilyPolicy.from_dict(data)

        # Fallback to repository baseline or generated baseline
        if REPO_CONFIG_FALLBACK.exists():
            with open(REPO_CONFIG_FALLBACK, "r", encoding="utf-8") as f:
                raw_data = yaml.safe_load(f) or {}
            return self._build_from_baseline_yaml(raw_data)

        # Default fallback
        return self.create_default_policy("parent", "Family Administrator")

    def _build_from_baseline_yaml(self, raw: dict) -> FamilyPolicy:
        sec_raw = raw.get("security", {}) if isinstance(raw, dict) else {}
        parent = ParentAccount(
            username="parent",
            full_name="Family Administrator",
            role="local_admin",
            sudo_access=True,
            shell="/bin/bash",
        )
        security = SecurityPolicy(
            distro_base=sec_raw.get("distro_base", "debian_stable"),
            privilege_model=sec_raw.get("privilege_model", "unix_users_groups"),
            admin_escalation=sec_raw.get("admin_escalation", "sudo_for_parent_only"),
            apparmor=sec_raw.get("apparmor", "where_applicable"),
            firewall_default=sec_raw.get("firewall_default", "deny_incoming"),
            regular_security_updates=sec_raw.get("regular_security_updates", True),
        )
        return FamilyPolicy(parent=parent, children=[], security=security)

    def create_default_policy(self, parent_username: str, parent_full_name: str) -> FamilyPolicy:
        """Generates a fresh default policy structure."""
        parent = ParentAccount(
            username=parent_username,
            full_name=parent_full_name,
            role="local_admin",
            sudo_access=True,
        )
        return FamilyPolicy(
            parent=parent,
            children=[],
            security=SecurityPolicy(),
        )

    def save_policy(self, policy: FamilyPolicy, reason: str = "Policy updated") -> Path:
        """Validates, creates a backup, and saves the policy to disk."""
        validation_errors = policy.validate()
        if validation_errors:
            raise ValueError(f"Policy validation failed: {'; '.join(validation_errors)}")

        if self.dry_run:
            return self.config_path

        self.ensure_directories()

        # Backup existing file if it exists
        if self.config_path.exists():
            self.create_backup(label=reason)

        _write_private_yaml(self.config_path, policy.to_dict())
        return self.config_path

    def create_backup(self, label: str = "snapshot") -> Path:
        """Creates a timestamped backup of the current policy."""
        if not self.config_path.exists():
            raise FileNotFoundError(f"Cannot backup nonexistent configuration: {self.config_path}")

        self.ensure_directories()
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        safe_label = sanitize_backup_label(label)
        backup_file = self.backup_dir / f"policy_{timestamp}_{safe_label}.yaml"
        tmp = backup_file.with_name(backup_file.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as dst, open(self.config_path, "rb") as src:
            shutil.copyfileobj(src, dst)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, backup_file)
        return backup_file

    def list_backups(self) -> List[Path]:
        """Lists available backup files sorted chronologically (newest first)."""
        if not self.backup_dir.exists():
            return []
        files = list(self.backup_dir.glob("policy_*.yaml"))
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return files

    def restore_backup(self, backup_path: Path | str) -> FamilyPolicy:
        """Restores policy from a specified backup path."""
        b_path = Path(backup_path)
        if not b_path.exists():
            raise FileNotFoundError(f"Backup file not found: {b_path}")

        # Validate before applying
        with open(b_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        candidate = FamilyPolicy.from_dict(data)
        errors = candidate.validate()
        if errors:
            raise ValueError(f"Backup policy is invalid: {'; '.join(errors)}")

        if not self.dry_run:
            self.ensure_directories()
            if self.config_path.exists():
                self.create_backup("pre_restore")
            # Re-serialise through to_dict() so any pre-Session-2 plaintext passwords are dropped
            # and permissions are always 0600.
            _write_private_yaml(self.config_path, candidate.to_dict())

        return candidate
