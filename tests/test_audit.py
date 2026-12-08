"""Tests for Family Linux audit logging system."""

from pathlib import Path
import pytest
from family_linux.audit.logger import AuditLogger, AuditRecord


def test_audit_logger_records_and_retrieves(tmp_path: Path):
    log_file = tmp_path / "audit.log"
    logger = AuditLogger(log_path=log_file)

    rec1 = logger.log(
        event_type="POLICY_CHANGE",
        user="parent_admin",
        severity="NOTICE",
        details={"field": "daily_limit", "value": 120},
    )
    rec2 = logger.log(
        event_type="APP_BLOCKED",
        user="child1",
        severity="WARNING",
        details={"app": "gnome-terminal"},
    )
    rec3 = logger.log(
        event_type="TIME_CURFEW",
        user="child2",
        severity="NOTICE",
        details={"action": "terminate"},
    )

    records = logger.get_records(limit=10)
    assert len(records) == 3
    # Reverse chronological order
    assert records[0].event_type == "TIME_CURFEW"
    assert records[1].event_type == "APP_BLOCKED"
    assert records[2].event_type == "POLICY_CHANGE"


def test_audit_logger_filters(tmp_path: Path):
    log_file = tmp_path / "audit.log"
    logger = AuditLogger(log_path=log_file)

    logger.log("APP_BLOCKED", user="child1", details={"app": "sh"})
    logger.log("APP_BLOCKED", user="child2", details={"app": "bash"})
    logger.log("TIME_WARNING", user="child1", details={"mins": 5})

    child1_records = logger.get_records(filter_user="child1")
    assert len(child1_records) == 2
    assert all(r.user == "child1" for r in child1_records)

    warning_records = logger.get_records(filter_type="TIME_WARNING")
    assert len(warning_records) == 1
    assert warning_records[0].event_type == "TIME_WARNING"


def test_audit_log_is_rotated_by_the_apply():
    from family_linux.audit.logger import LOGROTATE_PATH, render_logrotate
    from family_linux.provisioner.system import SystemProvisioner
    from family_linux.security.adapter import SystemAdapter
    from family_linux.models import FamilyPolicy, ParentAccount

    adapter = SystemAdapter(dry_run=True)
    SystemProvisioner(adapter=adapter).apply_policy(FamilyPolicy(parent=ParentAccount("parent", "Parent")), layers=["updates"])
    text = adapter.simulated_files[str(LOGROTATE_PATH)]
    assert text == render_logrotate()
    assert "/var/log/family-linux/audit.log {" in text and "rotate 52" in text and "create 0600 root root" in text


def test_audit_logger_reads_large_log_from_end_and_sets_0600(tmp_path: Path):
    import os

    log_file = tmp_path / "audit.log"
    logger = AuditLogger(log_path=log_file)
    # Write >16 KiB so the reverse chunked reader spans multiple chunks.
    for i in range(200):
        logger.log("TEST_EVENT", user=f"user{i}", details={"payload": "x" * 100, "index": i})

    assert (log_file.stat().st_mode & 0o777) == 0o600
    recent = logger.get_records(limit=5)
    assert [r.details["index"] for r in recent] == [199, 198, 197, 196, 195]
