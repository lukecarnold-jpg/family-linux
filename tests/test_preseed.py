"""Debian preseed and late command: what the unattended install builds, and that the shell is valid."""

import shlex
import subprocess

from family_linux.models import ChildAccount, FamilyPolicy, ParentAccount
from family_linux.provisioner.preseed import ISO_PAYLOAD_DIR, PACKAGES, DebianPreseedGenerator
from family_linux.provisioner.sha512crypt import sha512_crypt

PARENT_PASS = "Correct-Horse-42-Battery"
CHILD_PASS = "kidpass123"


def _policy(child_name="Kid"):
    return FamilyPolicy(
        parent=ParentAccount("parent", "Family Administrator", password=PARENT_PASS),
        children=[ChildAccount.create("kid", child_name, "pre_teen", password=CHILD_PASS)],
    )


def _preseed(policy=None, **kwargs):
    return DebianPreseedGenerator(policy or _policy()).generate_preseed(locale="en_US.UTF-8", keyboard_layout="us", **kwargs)


def _late(policy=None):
    return DebianPreseedGenerator(policy or _policy()).generate_late_script()


def _value(text, key):
    """The value of a debconf line: 'd-i passwd/username string parent' gives 'parent'."""
    line = next(line for line in text.splitlines() if line.startswith(f"d-i {key} "))
    return line.split(" ", 3)[3]


def test_preseed_installs_kde_plasma_and_the_debian_repositories():
    text = _preseed()
    assert "tasksel tasksel/first multiselect kde-desktop" in text
    assert "d-i apt-setup/contrib boolean true" in text
    assert "d-i apt-setup/non-free-firmware boolean true" in text
    assert "d-i mirror/http/hostname string deb.debian.org" in text


def test_preseed_has_no_root_login_and_makes_the_parent_an_administrator():
    text = _preseed()
    assert "d-i passwd/root-login boolean false" in text
    assert _value(text, "passwd/username") == "parent"
    assert "d-i passwd/user-default-groups string sudo adm" in text


def test_preseed_contains_only_password_hashes():
    text = _preseed()
    assert PARENT_PASS not in text
    assert CHILD_PASS not in _preseed() and CHILD_PASS not in _late()
    stored = _value(text, "passwd/user-password-crypted")
    assert stored.startswith("$6$") and stored == sha512_crypt(PARENT_PASS, stored.split("$")[2])


def test_preseed_packages_cover_the_baseline_the_children_need():
    text = _preseed()
    package_line = next(line for line in text.splitlines() if line.startswith("d-i pkgsel/include string "))
    listed = package_line.split(" string ", 1)[1].split()
    assert listed == PACKAGES
    for name in ("ufw", "apparmor", "unattended-upgrades", "nftables", "systemd-resolved", "libpam-pwquality",
                 "network-manager", "firefox-esr", "python3-pyqt6", "plasma-discover", "packagekit"):
        assert name in listed, name
    assert "ubuntu-desktop-minimal" not in listed and "gnome-software" not in listed


def test_preseed_uses_the_chosen_disk_or_the_first_disk_the_installer_finds():
    assert "d-i partman-auto/disk string /dev/nvme0n1" in _preseed(target_disk="/dev/nvme0n1")
    assert "list-devices disk | head -n1" in _preseed()


def test_preseed_boots_uefi_with_the_removable_media_path():
    text = _preseed()
    assert "d-i grub-installer/force-efi-extra-removable boolean true" in text
    assert "d-i grub-installer/only_debian boolean true" in text


def test_preseed_runs_the_late_command_from_the_iso():
    text = _preseed()
    assert f"d-i preseed/late_command string sh {ISO_PAYLOAD_DIR}/late-command.sh" in text


def test_preseed_has_no_ubuntu_or_subiquity_leftovers():
    text = _preseed() + _late()
    for word in ("ubuntu", "Ubuntu", "subiquity", "curtin", "snap", "netplan", "gnome"):
        assert word not in text, word


def test_late_script_creates_groups_sudoers_and_the_children():
    script = _late()
    assert "in-target groupadd -f family-parent" in script
    assert "in-target usermod -aG sudo,adm,family-parent parent" in script
    assert "family-linux-admin" in script and "!ALL" in script
    child_line = next(line for line in script.splitlines() if "useradd" in line and "kid" in line)
    assert "-s /usr/sbin/nologin" in child_line and "-g family-children" in child_line
    assert "-p '$6$" in child_line  # the hash, quoted: "$" must not expand in the installer shell


def test_late_script_copies_the_payload_and_enables_first_boot():
    script = _late()
    assert "cp -a $PAYLOAD/src $T/opt/family-linux/" in script
    # Children can read /opt: the script (children's password hashes) and the policy must not be there
    assert "cp -a $PAYLOAD $T/opt/" not in script
    assert "install -m 600 $PAYLOAD/policy.yaml $T/etc/family-linux/policy.yaml" in script
    assert "in-target systemctl enable family-linux-firstboot.service" in script
    assert "/usr/lib/python3/dist-packages/family-linux.pth" in script
    assert "$T/usr/local/sbin/family-ctl" in script


def test_late_script_routes_dns_through_systemd_resolved_and_networkmanager():
    script = _late()
    assert "dns=systemd-resolved" in script
    assert "managed=true" in script
    assert "in-target systemctl enable systemd-resolved.service" in script
    assert "in-target ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf" in script


def test_late_script_sets_the_wallpaper_once_per_account():
    script = _late()
    assert "$T/usr/share/backgrounds/family-linux" in script
    assert "$T/usr/libexec/family-linux/family-linux-set-wallpaper" in script
    assert "$T/etc/xdg/autostart/family-linux-wallpaper.desktop" in script


def test_late_script_is_valid_shell_even_with_quotes_in_a_child_name(tmp_path):
    policy = _policy(child_name="Mo'Hamed \"Kid\" $HOME")
    script = tmp_path / "late-command.sh"
    script.write_text(_late(policy), encoding="utf-8")
    result = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert shlex.quote("Mo'Hamed \"Kid\" $HOME") in _late(policy)


def test_late_script_quotes_every_child_value_from_the_policy():
    policy = _policy(child_name="Kid; rm -rf /")
    assert f"-c {shlex.quote('Kid; rm -rf /')} " in _late(policy)


def test_preseed_leaves_the_disk_erase_to_the_person_at_the_installer():
    # An interactive install must stop at "Write the changes to disks?": no answer is preseeded.
    text = _preseed()
    for key in ("partman/confirm ", "partman/confirm_nooverwrite", "partman/choose_partition",
                "partman-partitioning/confirm_write_new_label", "partman-lvm/confirm", "device_remove_lvm",
                "device_remove_md"):
        assert key not in text, key
    assert "d-i partman-auto/choose_recipe select atomic" in text  # the layout is still suggested


def test_unattended_disk_answers_the_erase_for_automated_builds():
    text = _preseed(unattended_disk=True)
    assert "d-i partman/confirm boolean true" in text
    assert "d-i partman/confirm_nooverwrite boolean true" in text
    assert "d-i partman/choose_partition select finish" in text


def test_wizard_exports_a_confirming_preseed_unless_told_otherwise(monkeypatch, tmp_path):
    import pytest
    from family_linux.installer import wizard as wizard_module

    for extra, expect_answer in (([], False), (["--unattended-disk"], True)):
        out = tmp_path / ("auto" if extra else "ask") / "preseed.cfg"
        monkeypatch.setattr("sys.argv", ["family-installer", "--non-interactive", "--parent-pass", PARENT_PASS,
                                         "--export-preseed", str(out), *extra])
        with pytest.raises(SystemExit) as exc:
            wizard_module.main()
        assert exc.value.code == 0
        assert ("d-i partman/confirm boolean true" in out.read_text()) is expect_answer


def test_failed_late_steps_are_listed_without_password_hashes(tmp_path):
    # Runs the real script against a temporary target. A fake in-target fails every step it runs, and
    # every path in the script is under $T or $PAYLOAD, so nothing outside tmp_path is touched.
    import os

    target = tmp_path / "target"
    (target / "var" / "log").mkdir(parents=True)
    payload = tmp_path / "payload"
    payload.mkdir()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "in-target").write_text("#!/bin/sh\nexit 1\n")
    (fake_bin / "in-target").chmod(0o755)
    script = tmp_path / "late-command.sh"
    script.write_text(
        _late().replace("T=/target", f"T={target}").replace("PAYLOAD=/cdrom/family-linux", f"PAYLOAD={payload}")
    )

    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
    result = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True)

    assert result.returncode == 0  # the installer carries on; the failures are reported later
    failures = (target / "var" / "lib" / "family-linux" / "install-failures").read_text()
    assert "useradd" in failures and "<hash>" in failures and "$6$" not in failures
    status = (target / "var" / "lib" / "family-linux" / "install-status").read_text().strip()
    assert status.startswith("failed=") and int(status.split("=")[1]) == len(failures.splitlines()) > 0


def test_only_appliance_builds_power_off_after_first_boot():
    generator = DebianPreseedGenerator(_policy())
    assert "poweroff-after-firstboot" not in generator.generate_late_script()
    assert ": > $T/etc/family-linux/poweroff-after-firstboot" in generator.generate_late_script(poweroff_after_firstboot=True)


def test_family_controls_dependency_pkexec_is_installed():
    # Family Controls failed to load in UAT: Debian 13 ships pkexec as its own package.
    assert "pkexec" in PACKAGES


def test_grub_pbkdf2_matches_grub_mkpasswd_format():
    import hashlib
    from family_linux.provisioner.preseed import grub_pbkdf2

    salt = bytes(range(64))
    value = grub_pbkdf2("Correct-Horse-42-Battery", salt=salt)
    prefix, algo, kind, iterations, salt_hex, digest_hex = value.split(".")
    assert (prefix, algo, kind, iterations) == ("grub", "pbkdf2", "sha512", "10000")
    assert salt_hex == salt.hex().upper() and len(digest_hex) == 128
    assert digest_hex == hashlib.pbkdf2_hmac("sha512", b"Correct-Horse-42-Battery", salt, 10000, 64).hex().upper()


def test_boot_menu_needs_the_parent_password_but_starts_without_it():
    policy = FamilyPolicy(
        parent=ParentAccount("parent", "Family Administrator", password="Correct-Horse-42-Battery"),
        children=[ChildAccount.create("kid", "Kid", "pre_teen", password="kidpass123")],
    )
    script = DebianPreseedGenerator(policy).generate_late_script()
    lock = next(line for line in script.splitlines() if "01_family-linux" in line and "superusers" in line)
    # The password is only written once the normal entries are unrestricted, in one step
    assert lock.index("--unrestricted") < lock.index("superusers") < lock.index("password_pbkdf2 parent grub.pbkdf2.sha512.10000.")
    assert "Correct-Horse-42-Battery" not in script
    assert 'GRUB_DISABLE_RECOVERY="true"' in script
    assert script.index("01_family-linux") < script.index("in-target update-grub")
    # A failed step never copies the hash into the failure list
    assert "fail '" in lock and "grub.pbkdf2" not in lock.split("|| fail", 1)[1]


def test_late_script_wallpaper_step_succeeds_without_any_wallpaper(tmp_path):
    """When an ISO has no wallpaper in config/wallpaper/, the wallpaper loop must exit 0, not fail."""
    script = _late()
    wallpaper_line = next(line for line in script.splitlines() if "wallpaper.*" in line)
    payload = tmp_path / "payload"
    target = tmp_path / "target"
    payload.mkdir()
    (target / "usr" / "share" / "backgrounds" / "family-linux").mkdir(parents=True)
    # Run the single wallpaper step with an empty payload (no wallpaper.* files).
    runner = f'PAYLOAD={shlex.quote(str(payload))}; T={shlex.quote(str(target))}; fail() {{ exit 99; }}; {wallpaper_line}'
    result = subprocess.run(["sh", "-c", runner], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_preseed_rejects_newlines_in_debconf_values():
    import pytest

    bad = FamilyPolicy(
        parent=ParentAccount("parent", "Admin\nd-i passwd/root-login boolean true", password=PARENT_PASS),
    )
    with pytest.raises(ValueError, match="line breaks"):
        DebianPreseedGenerator(bad).generate_preseed()
    with pytest.raises(ValueError, match="line breaks"):
        DebianPreseedGenerator(_policy()).generate_preseed(hostname="box\nd-i evil true")
