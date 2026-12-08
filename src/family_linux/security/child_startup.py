"""A child's sign-in startup files: locked, so a child cannot run commands when signing in.

The desktop session reads these from the child's home at sign-in:

- ~/.profile, ~/.xprofile, ~/.xsessionrc: shell scripts sourced by SDDM's session scripts. A child's
  nologin shell takes the plain-sh branch, which sources ~/.profile.
- ~/.config/plasma-workspace/env and .../shutdown: shell scripts Plasma sources or runs.
- ~/.config/autostart and ~/.config/autostart-scripts: programs started at sign-in.
- ~/.config/environment.d: environment for the systemd user manager.
- ~/.config/systemd/user and ~/.local/share/systemd/user: systemd user units, which can run any command.
- ~/.local/share/dbus-1/services: session bus services, started by the bus outside AppArmor.
- ~/.local/share/kio/servicemenus, ~/.local/share/plasma/plasmoids, ~/.local/share/kwin/scripts:
  Dolphin actions, Plasma widgets and KWin scripts, which can run commands.

A child who can write any of these can start a shell at sign-in, or unset XDG_CONFIG_DIRS and leave
the Plasma kiosk restrictions behind (see desktop_lockdown.py). Each one is replaced by an empty,
root-owned file or folder with the immutable flag, so the child can neither edit it nor rename or
delete it. Something already in the way is renamed aside (".<name>.family-linux-disabled"), never
deleted. Every step opens names relative to a directory descriptor with O_NOFOLLOW, as in
child_dirs.py, so a symlink never makes root write elsewhere.

The flag does not stop a child renaming a folder they own that holds a locked one (~/.config/systemd,
say) and making a new one. So SDDM also runs this module as root at every child sign-in, before the
session starts (`--pam`, see desktop_lockdown.py), and refuses the sign-in if a lock cannot be made.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from family_linux.audit.logger import AuditLogger
from family_linux.models import ChildAccount
from family_linux.security import child_dirs
from family_linux.security.adapter import SystemAdapter

# (folders below the child's home, name, kind)
LOCKED_PATHS: Sequence[Tuple[Tuple[str, ...], str, str]] = (
    ((), ".profile", "file"),
    ((), ".xprofile", "file"),
    ((), ".xsessionrc", "file"),
    ((".config",), "autostart", "dir"),
    ((".config",), "autostart-scripts", "dir"),
    ((".config",), "environment.d", "dir"),
    ((".config", "plasma-workspace"), "env", "dir"),
    ((".config", "plasma-workspace"), "shutdown", "dir"),
    ((".config", "systemd"), "user", "dir"),
    # Also read from the data folder: user units, session bus services (started by the bus, so
    # outside AppArmor), Dolphin service menus, and Plasma widgets and KWin scripts, which can run
    # commands.
    ((".local", "share", "systemd"), "user", "dir"),
    ((".local", "share", "dbus-1"), "services", "dir"),
    ((".local", "share", "kio"), "servicemenus", "dir"),
    ((".local", "share", "plasma"), "plasmoids", "dir"),
    ((".local", "share", "kwin"), "scripts", "dir"),
)
DISABLED_SUFFIX = ".family-linux-disabled"
ROOT = (0, 0)


def relative_paths() -> List[str]:
    return ["/".join((*parents, name)) for parents, name, _ in LOCKED_PATHS]


def _open_parent(home_root: Path, username: str, parents: Sequence[str], child_owner: Optional[Tuple[int, int]]) -> int:
    """Descriptor for home_root/<username>/<parents...>. Missing folders are made for the child."""
    fd = os.open(str(home_root), child_dirs._DIR_FLAGS)
    try:
        for index, name in enumerate((username, *parents)):
            try:
                nxt = os.open(name, child_dirs._DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if index == 0:  # the home folder itself is never created here
                    raise
                os.mkdir(name, 0o755, dir_fd=fd)
                nxt = os.open(name, child_dirs._DIR_FLAGS, dir_fd=fd)
                if child_owner is not None:
                    os.fchown(nxt, *child_owner)
            os.close(fd)
            fd = nxt
        return fd
    except OSError:
        os.close(fd)
        raise


def _lstat(dir_fd: int, name: str) -> Optional[os.stat_result]:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _is_empty_dir(parent_fd: int, name: str) -> bool:
    fd = os.open(name, child_dirs._DIR_FLAGS, dir_fd=parent_fd)
    try:
        return not os.listdir(fd)
    finally:
        os.close(fd)


def _set_aside(dir_fd: int, name: str) -> None:
    prefix = name if name.startswith(".") else f".{name}"
    target = f"{prefix}{DISABLED_SUFFIX}"
    counter = 1
    while _lstat(dir_fd, target) is not None:
        counter += 1
        target = f"{prefix}{DISABLED_SUFFIX}.{counter}"
    os.rename(name, target, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _lock_fd(fd: int, lock_owner: Optional[Tuple[int, int]], mode: int) -> bool:
    if lock_owner is not None:
        os.fchown(fd, *lock_owner)
    os.fchmod(fd, mode)
    return child_dirs.set_immutable(fd, True)


def lock_path(parent_fd: int, name: str, kind: str, lock_owner: Optional[Tuple[int, int]] = ROOT) -> bool:
    """Locks one file or folder in the directory behind parent_fd. Returns False if chattr failed."""
    current = _lstat(parent_fd, name)
    owner_uid = lock_owner[0] if lock_owner is not None else os.getuid()
    is_ours = current is not None and current.st_uid == owner_uid and (
        (kind == "file" and stat.S_ISREG(current.st_mode) and current.st_size == 0)
        or (kind == "dir" and stat.S_ISDIR(current.st_mode) and _is_empty_dir(parent_fd, name))
    )
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    if is_ours:
        # Locked by an earlier apply: ownership cannot change while immutable, so only re-assert the flag.
        fd = os.open(name, file_flags if kind == "file" else child_dirs._DIR_FLAGS, dir_fd=parent_fd)
        try:
            return child_dirs.set_immutable(fd, True)
        finally:
            os.close(fd)
    if current is not None:
        if stat.S_ISLNK(current.st_mode):
            os.unlink(name, dir_fd=parent_fd)  # a link is removed, not its target
        elif stat.S_ISDIR(current.st_mode) or (stat.S_ISREG(current.st_mode) and current.st_size > 0):
            _set_aside(parent_fd, name)  # existing folders and non-empty files are kept aside, never deleted
        else:
            os.unlink(name, dir_fd=parent_fd)
    if kind == "file":
        fd = os.open(name, file_flags | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=parent_fd)
        mode = 0o644
    else:
        os.mkdir(name, 0o755, dir_fd=parent_fd)
        fd = os.open(name, child_dirs._DIR_FLAGS, dir_fd=parent_fd)
        mode = 0o755
    try:
        return _lock_fd(fd, lock_owner, mode)
    finally:
        os.close(fd)


def lock_startup_paths(
    home_root: Path,
    username: str,
    child_owner: Optional[Tuple[int, int]],
    lock_owner: Optional[Tuple[int, int]] = ROOT,
) -> Tuple[int, List[str]]:
    """Locks every startup path for one child. Returns (locked, problems)."""
    locked = 0
    problems: List[str] = []
    for parents, name, kind in LOCKED_PATHS:
        label = "/".join((*parents, name))
        try:
            parent_fd = _open_parent(home_root, username, parents, child_owner)
        except OSError as exc:
            problems.append(f"{label}: {exc}")
            continue
        try:
            if lock_path(parent_fd, name, kind, lock_owner):
                locked += 1
            else:
                problems.append(f"{label}: immutable flag not set")
        except OSError as exc:
            problems.append(f"{label}: {exc}")
        finally:
            os.close(parent_fd)
    return locked, problems


class ChildStartupLock:
    """Locks each child's sign-in startup files and folders."""

    def __init__(self, adapter: Optional[SystemAdapter] = None, audit_logger: Optional[AuditLogger] = None):
        self.adapter = adapter or SystemAdapter()
        self.audit = audit_logger or AuditLogger(dry_run=self.adapter.dry_run)

    def apply(self, child: ChildAccount, home_root: Path = Path("/home")) -> List[str]:
        """Returns warnings. Dry runs record the intended changes; real runs need root."""
        if self.adapter.dry_run:
            for parents, name, kind in LOCKED_PATHS:
                path = home_root / child.username / Path(*parents, name)
                if kind == "file":
                    self.adapter.write_system_file(path, "", mode=0o644)
                else:
                    self.adapter.run_command(["mkdir", "-p", str(path)])
                self.adapter.run_command(["chattr", "+i", str(path)])
            return []
        if not self.adapter.is_root():
            return [f"Sign-in files for '{child.username}' not locked (needs root)"]
        locked, problems = lock_startup_paths(home_root, child.username, child_dirs.child_owner(child.username))
        if problems:
            self.audit.log(
                event_type="CHILD_STARTUP_LOCK_INCOMPLETE",
                user=child.username,
                severity="WARNING",
                details={"problems": problems},
            )
            return [f"Sign-in files for '{child.username}' partly locked: {'; '.join(problems)}"]
        return []


def startup_locked(home_root: Path, username: str) -> Tuple[bool, str]:
    """Live check for verify: every path exists, is root-owned, is not a link, and is immutable.

    Root ownership alone is not enough: without the immutable flag a child can rename a root-owned
    entry out of the way in a folder they own, and put their own in its place.
    """
    for label in relative_paths():
        path = home_root / username / label
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False, f"{path} missing"
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
            return False, f"{path} not root-owned"
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            return False, f"{path}: {exc.strerror}"
        try:
            immutable = child_dirs.is_immutable(fd)
        finally:
            os.close(fd)
        if immutable is None:
            return False, f"{path}: immutable flag cannot be read"
        if not immutable:
            return False, f"{path} not immutable"
    return True, f"{len(LOCKED_PATHS)} paths root-owned and immutable"


def _ensure_app_overrides_locked(
    home_root: Path,
    username: str,
    policy_path: Optional[Path] = None,
) -> Optional[str]:
    """Ensures ~/.local/share/applications is root-owned and immutable; re-applies AppGuard if tampered.

    A child who owns ~/.local/share can rename it aside during a session so hidden apps reappear and
    approved apps lose their AppArmor wrapper. Re-checking at sign-in restores the locked overrides
    before the desktop starts, and refuses sign-in if they cannot be restored.
    """
    ok, _ = child_dirs.overrides_locked(home_root, username)
    if ok:
        return None
    from family_linux.config import PolicyConfigManager
    from family_linux.security.app_guard import AppGuard
    from family_linux.security.apparmor import AppArmorManager

    try:
        policy = PolicyConfigManager(policy_path).load_policy()
    except OSError as exc:
        return f"could not read policy to restore app overrides: {exc}"
    child = next((c for c in policy.children if c.username == username), None)
    if child is None:
        return None
    adapter = SystemAdapter()
    guard = AppGuard(adapter)
    confine = AppArmorManager(adapter).is_available()
    guard.apply_child_desktop_filters(child, confine=confine, home_root=home_root)
    ok, reason = child_dirs.overrides_locked(home_root, username)
    return None if ok else reason


def pam_main(
    environ: Optional[dict] = None,
    home_root: Path = Path("/home"),
    policy_path: Optional[Path] = None,
    check_overrides: bool = True,
) -> int:
    """Entry point for pam_exec at a child's sign-in. Returns the exit status (0 lets them in)."""
    env = os.environ if environ is None else environ
    username = env.get("PAM_USER", "")
    if env.get("PAM_TYPE", "open_session") != "open_session":
        return 0
    owner = child_dirs.child_owner(username)
    if not username or owner is None:
        return 1
    locked, problems = lock_startup_paths(home_root, username, owner)
    if check_overrides:
        override_problem = _ensure_app_overrides_locked(home_root, username, policy_path=policy_path)
        if override_problem:
            problems.append(f".local/share/applications: {override_problem}")
    if problems:
        print(f"family-linux: sign-in files for {username} not locked: {'; '.join(problems)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--pam"]:
        sys.exit(pam_main())
    print("usage: python3 -m family_linux.security.child_startup --pam  (run by pam_exec)", file=sys.stderr)
    sys.exit(2)
