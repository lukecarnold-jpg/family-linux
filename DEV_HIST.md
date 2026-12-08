# Family Linux Development History

This records how the project got to its current state, the decisions behind it, the issues found in review, and what has been fixed. For the repository layout see [STRUCTURE.md](STRUCTURE.md).

Git records the early commits with the date 2026-10-10. Those dates reflect when the history was written in this repository, not necessarily when each change was first drafted.

## Commit timeline

| Commit | Author | Summary |
|--------|--------|---------|
| `73dd9bc` | Luke Arnold | Initial commit |
| `f18e5e3` | Luke Arnold | Initialize Family Linux with architecture, policy, and planning docs. |
| `6d6bb06` | copilot-swe-agent[bot] (co-authored with lukecarnold-jpg) | Align design docs with Ubuntu, parent-child model, and installer flow. Adds `docs/installer.md`. |
| `0022875` | Luke Arnold | Merge PR #1 `copilot/update-ubuntu-references` into `main`. |
| `644a98e` | Luke Arnold | Implement the prototype with CI workflow. Adds the implementation, tests, `.gitignore`, `LICENSE`, `.github/workflows/ci.yml`, and these docs. |

The CI run for `644a98e` passed on `main`.

## Current state

The work in the "Session 2" section below is uncommitted. Files changed or added in that session:

- Modified: `.github/workflows/ci.yml`, `pyproject.toml`, `scripts/bootstrap-prototype.sh`, `scripts/build-autoinstall-iso.sh`, `src/family_linux/cli/family_ctl.py`, `src/family_linux/installer/wizard.py`, `src/family_linux/models.py`, `src/family_linux/parent_ui/server.py`, `src/family_linux/provisioner/autoinstall.py`, `src/family_linux/provisioner/system.py`, `src/family_linux/security/adapter.py`, `src/family_linux/security/app_guard.py`, `src/family_linux/security/apparmor.py`, `tests/test_cli.py`, `tests/test_security.py`.
- Added: `tests/integration/test_linux_provisioning.py`, `tests/test_dashboard.py`, `tests/test_provisioning.py`, `tests/test_secrets.py`.

## Decisions log

1. **Ubuntu LTS is the base distribution** (`6d6bb06`). Security uses Ubuntu's own mechanisms: users and groups, sudo, AppArmor, UFW, signed repositories. OpenBSD is a source of principles only.
2. **One parent account, many child accounts.** Children are non-admin with no sudo. Enforced in `models.py`, the installer, the provisioner, and `verify`.
3. **Installer is a 12-step flow** (`docs/installer.md`), with recommended and advanced modes.
4. **Configuration is applied to a running system.** The provisioner applies a policy to users, firewall, DNS, browsers, AppArmor, and desktop filters. Disk partitioning is not implemented. Ubuntu itself is meant to be installed from autoinstall `user-data`.
5. **Dry-run is the default off Linux and whenever not root.** Session 2 fixed a gap where the dry-run flag did not reach the policy and audit writers (see Session 2).
6. **Passwords are never persisted** (Session 2). They exist in memory long enough to call `chpasswd` or to build the autoinstall hashes.
7. **Save before apply** (Session 2). The policy is written before any system change, so a failed apply leaves the intended state on disk. Every step is idempotent, so re-running the apply converges.
8. **The dashboard requires an access token and a session cookie** (Session 2). It binds to loopback only, checks the Host and Origin headers, and requires JSON bodies.

## Session 1 review (prior review, before `644a98e`)

Findings from reading the code. All listed here were still open at the start of Session 2 unless marked otherwise.

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High | Dashboard has no authentication; accepts POST from any origin with any Content-Type | **Fixed** (Session 2) |
| 2 | High | Passwords stored in plaintext in `policy.yaml` and backups | **Fixed** for new saves (Session 2). Backups created before this change still hold old plaintext. |
| 3 | High | Installer prompts used hardcoded default passwords; input echoed | **Fixed** (Session 2) |
| 4 | High | `family-ctl verify` hardcoded two checks as passing and printed "complies 100%" | **Fixed** (Session 2) |
| 5 | Medium | AppArmor profile in complain mode | **Fixed** (flag changed to enforce; attachment still missing, see open item 2) |
| 6 | Medium | Two sudoers drop-ins with different paths | **Fixed**: both now use `/etc/sudoers.d/family-linux-admin` |
| 7 | Medium | Child shell is `/usr/sbin/nologin`; may block desktop login | Open (needs a real desktop test) |
| 8 | Medium | Autoinstall package list included `scratch3`, which is not in Ubuntu 24.04 apt | **Fixed** (removed; see Session 2, section C) |
| 9 | Medium | ISO helper prints steps and does not build an ISO | Open |
| 10 | Medium | Installer's advanced target disk captured but unused | **Fixed**: passed to autoinstall `storage.layout.match.path` (unverified against Subiquity; see Session 2, section C) |
| 11 | Low | Fallback policy ignores `config/default-policy.yaml` | Open |
| 12 | Low | `bootstrap-prototype.sh` with no arguments started the installer | **Fixed**: default is now `help` |
| 13 | Low | No `.gitignore` | **Fixed** (`644a98e`) |
| 14 | Low | No `LICENSE` | **Fixed** (`644a98e`) |
| 15 | Low | Notification sends a shell string built by interpolation | Open (low risk today) |
| 16 | Low | No tests for the dashboard or real Linux paths | **Fixed** (Session 2) |

## Session 2 review and changes

Session 2 worked through the gap list from the second review. Each item below records what was done and what was not.

### A. Linux-privileged integration tests and CI job (done)

- `tests/integration/test_linux_provisioning.py` runs real `useradd`, `usermod`, `passwd`, `visudo`, and `ufw` commands. It only runs as root on Linux with `FAMILY_LINUX_INTEGRATION=1`, and it skips everywhere else.
- A `linux-integration` job in `.github/workflows/ci.yml` installs `ufw` and `apparmor-utils`, then runs those tests as root.
- Passed in a local Ubuntu 24.04 container (privileged Docker).

### B. Dashboard hardening and tests (done)

- `make_handler()` takes its dependencies as parameters, so tests run against a temporary directory.
- Every request needs the token: an `Authorization: Bearer` header, or the `fl_session` cookie.
- The one-time link `/?token=…` sets an `HttpOnly; SameSite=Strict` cookie and redirects, so the token leaves the address bar.
- Requests must have a loopback `Host` header, and any `Origin` header must match the dashboard. POSTs must be `application/json`, and bodies are capped at 64 KB.
- The `Access-Control-Allow-Origin: *` header is removed.
- Child passwords must be at least 8 characters, and invalid input returns 400 instead of an unhandled error.
- Startup prints the one-time link with `flush=True`. Without the flush, a systemd journal or pipe would show it late or not at all.
- `tests/test_dashboard.py` covers 14 cases. A live check with `curl` against a real server process confirmed 401, 200, 403, 415, and the cookie.

### C. Installer choices and the autoinstall output (partly done)

- The installer's language, keyboard, and target disk now reach the autoinstall export. Before this, the export always used the defaults.
- `--target-disk` is written to the storage layout as `match.path`, but only when given explicitly. The `match.path` key is unverified against Subiquity (no Subiquity runtime here).
- `scratch3` was removed from the autoinstall package list (not in Ubuntu 24.04 apt).
- **Not done:** the autoinstall is still the only install path. The wizard's network step is still a print statement.

### D. Passwords (done)

- `ParentAccount.password` and `ChildAccount.password` are `repr=False` and are excluded from `FamilyPolicy.to_dict()`. The policy file and the API never contain them.
- Policies loaded from older files still work. The plaintext values are used for provisioning, and the next save removes them. `tests/test_secrets.py` covers this.
- Installer: defaults removed. Prompts use `getpass`. Non-interactive runs require `--parent-pass`. The parent rule is at least 14 characters with an upper-case letter, a lower-case letter, a number and a special character (Session 13). The child spec needs a password, and `split(":", 3)` keeps colons inside passwords.
- `build-autoinstall-iso.sh`, `bootstrap-prototype.sh autoinstall`, and the CI smoke test now require `PARENT_PASS`.

### E. Honest `verify` (done)

- Policy checks always run. Live checks run only on Linux; elsewhere they are reported as `[SKIP]`, and the overall result is `[INCOMPLETE]`, never `[SUCCESS]`.
- Live checks: parent sudoers drop-in present and passes `visudo -cf`; UFW active with deny incoming; Firefox and Chromium managed policy files present; AppArmor profile loaded in enforce mode (asked of the kernel with `aa-status`, not read from the file); unattended-upgrades enabled.
- A missing tool is reported as a FAIL with a reason. It no longer raises an exception.
- `family-ctl web status` derives SafeSearch, incognito, and DevTools status from the policy instead of printing fixed text.

### F. Apply ordering and failure recovery (done)

- `apply_policy` saves the policy first, then applies the system layers. A failure raises `ProvisioningError`, which names the last completed step and says to re-run the apply.
- Before this, a failure partway through left the system changed and the policy file out of date. This happened in a live container run: the `/etc/hosts` write failed after users were created.
- The installer and the dashboard report `ProvisioningError` cleanly.
- **Not done:** a pre-apply diff or dry-run preview of changes, and rollback of completed steps.

### G. Security updates (partly done)

- `regular_security_updates` is now applied: the provisioner installs `unattended-upgrades` if it is missing, then runs `systemctl enable --now`. A failure is a warning.
- Before this, the policy field was stored but never used.

### H. Bugs found by testing (fixed)

- **Dry-run leaked to real files.** `SystemProvisioner` and `AppGuard` created `AuditLogger()` and `PolicyConfigManager()` without the dry-run flag. A simulated install still wrote the real audit log (on Linux) and `~/.config/family-linux/policy.yaml` (on macOS). Fixed, with a regression test in `tests/test_security.py`. Test artifacts left in the home directory on this Mac were removed.
- **Unit tests modified the real system when run as root on Linux.** `test_cli.py` built a live `FamilyCtl`, which wrote `/etc/hosts`, `/var/log/family-linux`, and `/var/lib/family-linux`. The fixture now simulates system writes and uses temporary files for usage and audit data.
- **Bind-mounted files could not be written.** `write_system_file` used an atomic rename, which fails on bind-mounted files such as `/etc/hosts` in containers. It now falls back to an in-place write. Also, the temp file was named with `with_suffix`, which could collide: `family-linux-dns.conf` and `family-linux-dns.tmp` mapped to the same temp file. It now appends `.tmp` to the full name.
- **AppArmor message contradicted the code.** The warning said "profile written but not enforced", but the profile was only written when AppArmor was active. The profile is now always written, and the warning is accurate.

### I. CLI and tests (done)

- `family-ctl user add --password` enforces the minimum length.
- The existing test that asserted the hardcoded "complies 100%" message was replaced.

### Not done in Session 2

- **Child session lockdown** (gap 2). The architecture requires no terminal or shell workflow for children. The code hides desktop entries only. A terminal is still reachable by keyboard shortcut, file manager, or similar. This needs a real GNOME session to design and test, and a container cannot run one.
- **Browser policy on Ubuntu** (gap 3). `apt-cache` in Ubuntu 24.04 shows `firefox` and `chromium-browser` as transitional packages that install snaps. The managed policy files are written to `/etc/firefox/policies` and `/etc/chromium/policies`. Whether snap builds read those paths is unverified. Snapd cannot run in a container here.
- **Packaging** (gap 6). Nothing installs the console scripts or the systemd units (`/usr/local/bin`, `/etc/systemd/system`).
- **ISO build** (gap 9). `build-autoinstall-iso.sh` still prints manual steps.
- **Child shell** (finding 7). Needs a real login test.
- **Notification quoting** (finding 15). Low risk. Pass arguments as a list.
- **Backups still hold old plaintext** (finding 2). Scrub or re-create backups from policies saved after this change.

## Verification matrix (Session 2)

| Environment | What ran | Result |
|-------------|----------|--------|
| macOS, Python 3.14 (scratch venv) | Full suite | 53 passed, 4 skipped (integration tests skip off Linux) |
| Ubuntu 24.04 container, root, `FAMILY_LINUX_INTEGRATION=1` | Full suite | 56 passed, 1 skipped (Linux-only `verify` test) |
| Ubuntu 24.04 container, non-root (CI test job) | Full suite | 52 passed, 5 skipped |
| Ubuntu 24.04 container, root | Live non-dry-run install with one child, then `verify` | Install exit 0 with two warnings (AppArmor not active; unattended-upgrades enable failed without a running init). `verify`: 9 PASS, 1 FAIL (AppArmor not loaded: kernel has no AppArmor). |
| Ubuntu 24.04 container, root | Dashboard process, `curl` | 401 without token; 200 with bearer; 403 bad Host; 415 form POST; 400 short password; cookie set on link |
| Ubuntu 24.04 container | Plaintext search across `/etc/family-linux`, `/etc/firefox`, `/etc/chromium`, `/etc/apparmor.d` | No matches |

Limitations of the container runs:

- No init (PID 1) is systemd. `systemctl is-enabled unattended-upgrades` reports `enabled` because the package enables its unit on install, but `systemctl enable --now` fails, so the container cannot show the service running. On a real Ubuntu host this check is meaningful; in a container it is not proof of a running service.
- No snapd, no desktop session, and `/etc/hosts` is a bind mount.
- AppArmor is not active in the container, so the "loaded in enforce mode" check fails there. That is the correct result for this environment. Confirming it passes needs a VM or a host with AppArmor enabled.

## Session 3: AppArmor attachment

The profile was named but never attached, so it could not confine any process (open item 1 in Session 2).

- Approved apps for a child are now launched through `aa-exec -p family-linux-child`. `AppGuard` writes a per-user desktop entry whose `Exec=` lines are prefixed with that command. `aa-exec` ships in Ubuntu's `apparmor` package.
- The wrapper is written only when AppArmor is active (`aa-status --enabled` succeeds). Otherwise `aa-exec` would fail to start the app, so approved apps stay unwrapped.
- The profile name is defined once in `security/apparmor.py` (`PROFILE_NAME`) and imported by `app_guard.py`. A test checks that the profile text uses it.
- `apply_child_desktop_filters` now takes `confine`, `home_root`, and `app_dirs`, and returns `(hidden, confined)`. The injected paths let tests run without touching `/home`.
- Verified in the Ubuntu container: the profile parses with `apparmor_parser -Q`, and a live install with AppArmor inactive wraps nothing. The attachment itself has not been exercised at runtime, because the container has no AppArmor kernel and no desktop. Next step is a VM run and a check that `aa-exec` launches each approved app under the profile.

## Session 4: PR and VM validation

- Opened PR #2 (`harden-prototype` into `main`). CI is green across Python 3.9–3.13 on Ubuntu and macOS.
- The privileged `linux-integration` job ran on GitHub: 4 tests passed on a real Ubuntu runner.
- Added a `live-install` job that applies a real non-dry-run policy on the GitHub Ubuntu VM (systemd and AppArmor running), runs `family-ctl verify`, and checks the AppArmor profile. All 9 live checks pass on the VM.
- The VM job found a real problem. The child profile denied a plain read of `/etc/hostname`, which would stop approved apps from running under it. Caught by a positive control: an unrestricted-read check would have passed the negative check while breaking normal use.
- Fixed the profile: allows `/etc`, `/usr/share`, and standard binary paths. The explicit denies (shadow, sudoers, root, package managers, family policy) still apply. The VM job then passed both controls: `/etc/hostname` readable, `/etc/shadow` denied under `family-linux-child`.
- Known trade-off: confined processes can still execute other binaries, including shells. A launched app that spawns a shell escapes the file restrictions. Closing this needs the child session work below.

## Session 5: child session lockdown and web filtering

Item 1 (child session lockdown):

- Child AppArmor profile now denies starting shells (`sh`, `bash`, `dash`, `zsh`, `fish`, and others) and terminal emulators. Exec is checked on each program a confined process starts, so `env`, Python, or `os.system` cannot reach a shell.
- Terminal shortcut (Ctrl+Alt+T) and the Alt+F2 command line are locked with system-wide dconf settings written to `/etc/dconf/db/local.d`. The locks apply to every user, including the parent.
- Blocked-program list adds terminal emulators and GNOME desktop IDs (`org.gnome.Terminal`, `org.gnome.Console`, `kgx`, and others).
- Tested on the GitHub Ubuntu VM: `/bin/sh` and `bash` cannot be started from inside the profile, `/usr/bin/env` (an allowed binary) still runs, and the lockdown files are written.
- Found while testing: `aa-exec -p PROFILE -- SHELL` does not test the deny rule. `aa-exec` switches profile on exec, but the exec is checked against the caller, which is unconfined root. The meaningful test starts the shell from inside the profile.
- Not covered: a terminal started outside the profile (for example from a file manager's "open terminal here") and any interpreter that can run code. The dconf locks and the desktop-entry hiding only cover the entry points listed above. A child's login shell is `nologin`, which blocks a text console login.

Web filtering (answer to the parent's question):

- Parents can set blocked and allowed domains per child, from the CLI or the dashboard. Blocking is enforced in three places: the browser (Firefox and Chromium managed policies), the hosts file, and the DNS provider chosen in the policy (CleanBrowsing Family by default).
- Found and fixed: the default wildcard rules (`*.adult`, `*.porn`, `*.gambling`) did not block anything. The hosts file got `0.0.0.0 adult` (a host named "adult") and Firefox got `*://adult/*`. Firefox now gets `*://*.adult/*`, and the hosts layer skips wildcards and reports them as warnings.
- Not fixed, needs a decision:
  - **Per-child rules are not per-child.** Browser policy and the DNS provider come from the first child only. Browser policies are system-wide, so they apply to every user. Per-child browser rules cannot be expressed this way. The blocklist is the union across children, so one child's block applies to all.
  - **Allowlists do not override DNS blocks.** An allowed site that the DNS family filter blocks stays blocked. The allowlist only affects browser URL exceptions.
  - **Chromium wildcard syntax is unverified.** The Chromium URL blocklist still gets `http://*.adult`. I did not change it because I could not check Chromium's wildcard format here.
  - **Snap builds.** Ubuntu's Firefox and Chromium are snaps, so the managed policy files may not apply (see open item on browser policy).

## Session 6: per-child web filtering and request approval

Design: each child's DNS is enforced by a per-child gateway, not by machine-wide browser or hosts rules. Machine-wide rules applied one child's settings to everyone, including the parent.

- **Resolver** (`security/dns_gateway.py`): stdlib-only DNS server, UDP and TCP, one listener per child on loopback. Blocked names get `0.0.0.0` (AAAA gets an empty answer). Allowed names go to an unfiltered upstream. Everything else goes to the family-safe upstream from the policy. Allow rules take precedence over block rules. The `*.name` wildcard matches hosts under `name`, not `name` itself.
- **Redirect** (`security/web_gateway.py`): an nftables table redirects each child's port 53 traffic (UDP and TCP, any destination) to that child's listener, matched by Linux UID. DNS over TLS and QUIC (port 853) are dropped for children.
- **Service**: `family-dnsd.service` runs the gateway as root with the Python interpreter that provisioned it.
- **Requests (C)**: blocked lookups and names the family upstream refuses (NXDOMAIN) are recorded per child. `family-ctl web requests` lists them. `web approve CHILD DOMAIN` allows the domain for that child and clears the request. `web deny` dismisses it, and the domain stays blocked. The dashboard has `GET /api/web/requests` and `POST /api/web/approve`. There is no dashboard page yet.
- **Removed**: the browser URL block and allow lists (managed browser policy is machine-wide, so per-child lists could not be expressed) and the machine-wide hosts blocklist. The provisioner clears any hosts block left by an earlier version.
- **CLI**: `web block` and `web allow` take `--child`. Without it they apply to all children, as before.

Verified on the GitHub Ubuntu VM (live job):
- The gateway service runs and the nftables table is present.
- A child's lookup of `tiktok.com` (blocked by default) returns `0.0.0.0`. The parent's lookup resolves normally.
- A child's UDP query addressed to `8.8.8.8` is answered by the gateway with `0.0.0.0`, so the redirect catches queries to outside resolvers.
- DNS over TLS from a child is dropped.
- `omegle.com` appears in `web requests`, and after `web approve` the child's lookup resolves normally.

Found while testing:
- A TCP connect from a child to `8.8.8.8:53` succeeds, because the redirect sends it to the gateway. The test checks the answer rather than the connection.
- The oversized-body test failed on macOS: the server replied 413 without reading the body, so the client saw a connection reset. The server now drains up to 1 MB before replying and closes the connection.

Known limits (not closed by this design):
- **Direct IP access.** A child who connects to an IP address directly bypasses DNS filtering. Stopping this needs an allow-list of resolved addresses, which is more work.
- **Non-browser DNS-over-HTTPS.** Browsers are set to use the system resolver, but other apps can still use DoH to a public IP.
- **Chromium wildcard syntax** is no longer used, since browser URL lists were removed. Chromium is not affected by this design.
- **Gateway availability.** If the gateway is down, the child's DNS fails closed (queries time out) rather than falling back. The restart policy is `on-failure`.
- **No dashboard page** for requests yet. The API exists.

## Session 7: closing the direct-IP bypass

Design: a child may only connect to addresses that the gateway has just returned in a lookup the parent allowed.

- **Address parsing** (`dns_gateway.parse_answer_addresses`): reads A and AAAA records with their TTLs from successful replies, following compressed names. Malformed replies yield what was read before the error and never stop the resolver.
- **Allow sets** (`web_gateway.render_nft`): per child, an IPv4 and an IPv6 nftables set with timeouts. The output filter drops that child's outbound traffic unless it is to loopback, part of an established connection, or in one of the sets. DoT (port 853) is dropped first.
- **Learning** (`dns_gateway.AddressAllowList`): after an allowed or default answer, each address is deleted and re-added with the record's TTL, clamped to 60 seconds to 1 hour. Blocked answers add nothing. The gateway config carries each child's UID.
- **Loopback match**: the rules match the destination (`127.0.0.0/8`, `::1`), not the output interface. A redirected packet's interface is chosen before the redirect, so `oif "lo"` missed it and child DNS was dropped with `EPERM`. Found on the VM.

Verified on the GitHub Ubuntu VM:
- The parent connects directly to `9.9.9.9:443` (control).
- The child cannot connect to `9.9.9.9:443`, an address no lookup returned.
- The child looks up `example.com`, gets an address, and can connect to it.
- The earlier checks still pass: blocked names return `0.0.0.0`, a query to `8.8.8.8` is answered by the gateway, DNS over TLS is dropped, and blocked lookups become requests that approval unblocks.

Known limit, not closed:
- **Shared addresses.** A CDN address often serves many sites. An allowed lookup therefore allows connections to any site on that address, and a child who sends a blocked site's name in TLS SNI can reach it there. Closing this needs TLS SNI inspection, which is a separate design. Until then, IP-level allowance is a strong control against casual bypass, not a complete one for CDN-hosted sites.

## Session 8: server-name control for shared addresses

Design: a child's HTTPS connection is checked on its server name (SNI), which is sent in plain text, so nothing is decrypted. HTTP is checked on its Host header.

- **Redirect**: nftables sends a child's TCP 80 and 443 to a per-child proxy (`tls_port`, base 5401). UDP 443 (QUIC) is dropped for children, so browsers fall back to TCP where the check applies.
- **Decision** (`security/tls_proxy.py`): a connection is relayed only if all hold:
  - the destination address came from an allowed lookup of this child (the address store from Session 7)
  - the name came from an allowed lookup through this child's gateway, or a parent allow rule names it
  - the name is not blocked
  - the ClientHello has no encrypted server name (ECH)
- **Relay**: the original destination is read from connection tracking (`SO_ORIGINAL_DST`). Allowed connections are relayed unchanged. Refused connections are closed, and the name is recorded as a request.
- **Parsing**: truncated names and extensions are rejected, not returned as partial names. A review test found that a cut-off hello returned `exampl` as the server name. Partial names are never returned now.
- **Learning**: the resolver records a name when an allowed lookup returns addresses, for the clamped TTL.

Verified on the GitHub Ubuntu VM:
- The parent connects directly to `9.9.9.9:443` (control).
- The child's TLS handshake to `9.9.9.9` with name `example.com` is refused, because no lookup returned that address.
- The child's TLS handshake to `example.com`'s address with name `example.com` completes (TLS 1.3).
- The child's TLS handshake to the same address with name `tiktok.com` is refused. The address is allowed, the name was never looked up.
- The earlier checks still pass: blocked names resolve to `0.0.0.0`, DNS to `8.8.8.8` is answered by the gateway, and DNS over TLS is dropped.

Decisions for you to confirm:
- **ECH is refused for children.** Encrypted server names hide the real name, so the check cannot apply. Some sites may fail for children. The alternative is to allow ECH and decide on the public outer name, which weakens the control.
- **QUIC is dropped for children.** Browsers fall back to TCP, which costs some speed.

Known limits:
- **Connection reuse.** The check runs when a connection opens. A browser that reuses an open HTTP/2 connection for another site on the same address (connection coalescing) is not checked again. Browsers normally look up a new name before connecting, which the lookup check catches, but this is not proven for every browser.
- **Other ports.** Only TCP 80 and 443 are name-checked. Other ports are limited to the address allow sets.
- **Cost.** HTTPS and HTTP for children now go through a userspace proxy. Expect extra CPU and latency on a small device.
- **Linux only.** The proxy reads the original destination from netfilter.

## Session 9: testing the server-name control in a real browser

Goal: measure the two open weaknesses from Session 8 (ECH and QUIC decisions, connection reuse) before deciding whether to build the next option.

Outcome: **not measured yet.** Two blockers:

- **CI is not running.** GitHub refused every job with "recent account payments have failed or your spending limit needs to be increased." Pushes since then have not been tested on the VM. This needs a billing fix on the account.
- **Headless Chrome crashes** as the child account before loading any page (`chrome_crashpad_handler: --database is required`). A matrix of launch variants was added to the job but has not run. The crash is in the test harness, not the gateway.

Corrections to earlier notes:
- **IPv6 was not broken by the gateway.** An earlier note said IPv6 HTTPS failed for children. The VM has no global IPv6 address or default route, and the parent's own `curl -6` fails the same way. The redirect rules were fine; the environment had no IPv6 path.
- The IPv6 listeners on `::1` and the explicit `dnat ip6 to [::1]:port` rules are still the correct design. They are unverified end to end, because the VM has no IPv6 route to test them against.

Assessment so far (reasoning, not measured):
- **Connection reuse.** A browser normally resolves a host before it connects, and the gateway returns `0.0.0.0` for blocked hosts, so a blocked site is unlikely to be reached through a reused connection. Not measured, so not confirmed.
- **ECH refusal and QUIC drop.** These are usability costs (some sites may fail for children), not bypasses.

Decision not taken: the Session 9 criterion ("implement option 2 if the weakness increases significantly") can't be applied, because the weakness was not measured. Option 2 (the dashboard requests page) does not close any weakness in any case.

## Session 10: local end-to-end run (CI disabled)

CI is disabled manually (`gh workflow disable CI`) while the account's billing is unresolved. To keep testing, the gateway was run end to end in a privileged Ubuntu 24.04 container with real nftables rules and two child accounts. systemd is not available in the container, so the gateway was started by hand.

Results:
- Child lookup of `tiktok.com` (blocked by default) returns `0.0.0.0`. The parent's lookup resolves normally.
- A child's query sent to `8.8.8.8` is answered by the gateway with `0.0.0.0`.
- Child TLS to a looked-up address with a looked-up name completes (TLS 1.3).
- Child TLS to an address no lookup returned (`9.9.9.9`) is refused.
- Child TLS to a learned address with a name never looked up (`tiktok.com`) is refused.
- Parent connects directly to `9.9.9.9:443` (control).

Not covered locally: the systemd unit, the AppArmor and gateway interaction (covered by the earlier VM job), headless Chrome, IPv6, and connection reuse. The Chrome measurement and the Session 8 decisions still wait on CI.

## Session 11: browser measurement with CI re-enabled

CI was re-enabled after billing was restored. The live job now runs Playwright Chromium as the child account against the gateway, and the whole run is green.

Measured in a real browser (Chromium 1xx, child account, gateway with the Session 8 controls):
- **Allowed site (`example.com`):** loads, title "Example Domain".
- **Blocked site (`youtube.com`):** refused. DNS returns `0.0.0.0`, and the proxy refuses any connection that reaches it.
- **`cloudflare.com`:** the page did not load. Every connection to it was allowed by the gateway, so the cause is not known yet. This is not the ECH refusal, because no real ECH connection was seen.
- **Connection reuse:** not measured.
- **Real ECH refusal:** not measured. The advertised-config refusal is in place, but no real ECH connection occurred in the run.

Bugs the browser run exposed (all fixed, all covered by tests):
- **HTTPS record address hints.** Chrome connected to `ipv4hint` and `ipv6hint` addresses without an A lookup, and those addresses were never learned. The gateway now reads hints from HTTPS and SVCB records (RFC 9460).
- **GREASE ECH.** Chrome sends a random ECH extension on every connection. Treating any ECH hello as a refusal refused nearly all browser traffic. Only ECH that uses a config advertised in an allowed HTTPS record is refused now. Other ECH hellos are judged by their outer name.
- **IPv6 without a route.** With no IPv6 route on the host, the local proxy accepted a child's IPv6 connection and then failed upstream. Browsers saw a closed connection instead of a connect failure and did not fall back to IPv4. When the host has no IPv6 default route, children's IPv6 is now refused at the source.
- **IPv4-only ruleset.** It referenced allow sets it did not declare, so `nft` rejected the whole table. Now declared, and `nft -c` passes.
- **Chrome launch.** Google Chrome crashed in every launch variant on the runner before loading a page. Playwright's Chromium launches and is used instead.

Corrections:
- The Session 9 note that IPv6 was broken for children was wrong: the VM has no IPv6 route, and the parent's own `curl -6` fails too.
- The Session 8 note that refusing ECH was an acceptable cost was wrong as written: it refused all Chrome traffic (GREASE). The corrected rule refuses only real ECH.

Known limits:
- **ECH config ID collisions.** Config IDs are one byte, so a GREASE hello can collide with a learned ID and be refused (about 1 in 256 per learned config).
- **Real ECH is refused only when its config was learned through the gateway.** A config obtained another way is judged by its outer name, which is the public name, not the real one.

## Session 12: connection reuse and the cloudflare.com failure

Connection reuse (measured in Chromium as the child, same browser session):
- An allowed Google page (`www.google.com`) loaded, holding open connections to Google front ends.
- A background request from that page to blocked `youtube.com` failed.
- Navigating to `youtube.com` in the same session failed.
- The gateway log shows why: the browser looked up `youtube.com` itself, got `0.0.0.0`, and connected to that, which the proxy refused. It did not reuse the Google connection.
- Control: the parent, without the gateway, loaded all three.

`cloudflare.com`:
- The parent loads it (control), so the earlier child failures involved the gateway, not the site.
- Found and fixed a real defect while investigating: the 5-second connect timeout stayed on the upstream socket, so any relayed connection idle for 5 seconds was closed. HTTP/2 keeps connections open between requests. A regression test fails without the fix.
- The failure did not reproduce afterwards: 6 of 6 loads as the child and 6 of 6 as the parent in one run. One failing run happened with the timeout fix already in place, so the fix is not proven to be the cure. The cause of the earlier failures is not known.

Decision on option 2 (Session 9 rule: build it if the measured weakness is significant):
- No significant weakness was measured. A blocked site stayed blocked in a real browser, including through an open connection to the same front ends.
- Option 2 was not started.

Still not measured:
- A real ECH connection (no site in the runs used one).
- Long sessions (HTTP/2 connections held for minutes), beyond the regression test.

## Session 13: parent password policy

Requirement from the user: the parent password must be at least 14 characters and include an upper-case letter, a lower-case letter, a number and a special character.

- `models.py`: `MIN_PARENT_PASSWORD_LENGTH = 14` and `parent_password_problems()`. Character classes are ASCII (`A-Z`, `a-z`, `0-9`, `string.punctuation`), so accented letters do not count as special characters. The function returns the rules a password fails, and the messages never echo the password.
- Enforced where the parent password is set: the interactive installer (step 5 retries until it complies) and the non-interactive flags (`install --non-interactive`, `autoinstall`, and `build-autoinstall-iso.sh`, which all go through the same parser).
- Not enforced in `ParentAccount.validate()`. Policy loads call `validate()` (`config.py`), and an older install with a shorter parent password in its file would then fail to load.
- Child passwords keep the 8-character minimum.
- Tests: `tests/test_models.py` (each rule, boundary length, non-ASCII) and `tests/test_installer.py` (non-interactive rejection and acceptance, interactive retry). 130 passed, 4 skipped locally.

**Gap (closed in Session 14):** the rule applied only when the installer set the password.

## Session 14: parent password rules on every password change

Requirement from the user: the parent's rules must also apply when the parent changes or resets the password, not only at install time.

Mechanism: the PAM `passwd` service, which `passwd`, `sudo passwd` and desktop password dialogs all use.
- `security/password_policy.py` writes a managed block to `/etc/pam.d/passwd`, before `@include common-password`. It has one `pam_succeed_if` line per child and then `pam_pwquality.so` (`minlen=14`, one upper, one lower, one digit, one other character; `enforce_for_root`).
- Children are named with `user = NAME`. The first version used `ingroup family-children`, but `ingroup` checks the caller's groups, not the account being changed. Root setting a child's password was then held to the parent rules. The Docker run below showed this, and a unit test now checks that the block has no `ingroup`.
- The block is regenerated on every apply, so child add and remove are covered. Usernames are checked against the account-name pattern before they are written.
- `libpam-pwquality` is installed with apt if missing. If it cannot be installed, the warning is recorded.
- `family-ctl verify` has a new live check, "Parent password rules enforced by PAM".

Evidence (Ubuntu 24.04 container, real `passwd` in a pty, scripts kept in the scratchpad):
- Parent changes own password to `Weak1!`: refused (shorter than 14).
- Parent changes to 14+ characters with no special character: refused.
- Parent changes to `Correct-Horse-42-Battery`: accepted.
- Root runs `passwd parent` with a weak password: refused.
- Root runs `passwd kid` with `abc`: accepted (child exempt). Child changes own password: accepted.
- A child still gets Ubuntu's default 8-character check (from `common-password`). That is unchanged by this session, and a 1-character child password is still refused.
- `tests/integration/test_linux_provisioning.py::test_parent_password_rules_refuse_a_weak_change` passes as root in the same container (`FAMILY_LINUX_INTEGRATION=1`, `pamtester`). The `linux-integration` CI job installs `pamtester` and `libpam-pwquality`, so the test runs there instead of skipping.

Limits:
- `ocredit` counts any non-alphanumeric character, including a space. The installer's check (ASCII punctuation only) is stricter, so the two differ only for a space as the special character.
- Only the `passwd` PAM service is covered. `chpasswd` (used by the provisioner) and any other PAM service are not.
- Ubuntu's stock `pam_pwquality` settings for children remain as they were.

## Session 15: snap installs need the parent's password

Requirement from the user: children can use Ubuntu's app store (snap), and each child attempt to install must prompt for the parent's account to authorise it.

Mechanism: PolicyKit, which snapd checks before it installs, updates or removes a snap. The stock policy (`/usr/share/polkit-1/actions/io.snapcraft.snapd.policy`, from the snapd package) is `auth_admin_keep` for an active session. That remembers an authorisation for several minutes, so later attempts would not prompt.
- `security/snap_policy.py` writes `/etc/polkit-1/rules.d/50-family-linux-snap.rules`. For child accounts it returns `AUTH_ADMIN` for `io.snapcraft.snapd.manage` and `manage-interfaces`, so every attempt asks for admin authentication and nothing is kept. Children are named in the rule, as with the PAM rule, not by group.
- The only administrator is the parent, so the prompt takes the parent's password. Ubuntu's base image includes an extra `ubuntu` admin user; the test below removes it, and a Family Linux install does not create one.
- snapd is installed if missing (apt). The rule is written on every apply.
- AppGuard now also reads snapd's desktop directory (`/var/lib/snapd/desktop/applications`). Unapproved snap apps are hidden like other apps. Approved snap apps are not wrapped in `aa-exec`, because snapd already confines them.

Visibility follows approval, in both directions (a bug fixed in this session):
- Before, an app hidden at one apply kept its hidden override. Approving it later did not make it visible. Overrides now carry a marker line. An approved app's managed override is removed. Overrides without the marker are not touched.
- Overrides for apps that are no longer installed are removed.
- AppGuard also reads flatpak's system exports (`/var/lib/flatpak/exports/share/applications`).
- Provisioning sets the parent's home to `0700`. Before, Ubuntu's default `0750` kept it private from children, but this makes the rule explicit.

Answer to "can apps the parent installs be invisible to the child unless the child has them?": yes. Visibility is decided by the child's approved list, not by who installed the app.
- User-level installs in the parent's home (`~/.local/share/applications`, `~/.local/share/flatpak`, `~/.local/bin`) are invisible and unusable from the child's account. The child is denied access to the parent's home (tested: `Permission denied`).
- System-wide installs (apt, snap, system flatpak) are visible to every account, so the child's menu hides them unless they are approved for that child.
- `family-ctl verify` has a live check for the rule.

Evidence (Ubuntu 24.04 container, real polkitd, a polkit agent on the child's terminal, snapd's policy file):
- Without an agent, the child's request is refused (`rc=2`, authentication required).
- With the agent, the prompt says "Authenticating as: parent", and the parent's password authorises the request (`rc=0`).
- A second request with no prompt allowed is refused (`rc=2`), so nothing is remembered.
- A third request prompts for the parent again and is authorised.

Limits:
- The container session is not an active desktop session, so polkit's default there is already `auth_admin`. The run shows that every attempt prompts. It does not show that the rule overrides the `auth_admin_keep` default for an active session. That needs a real desktop session and is not yet tested.
- Decision (parent's, this session): authorising an install only installs. It does not approve the app for the child.
- `security/desktop_refresh.py` and a systemd path unit (`family-appguard.path`) re-apply approvals when apt, snapd or flatpak adds or removes a desktop entry. A new app is therefore hidden from the child as soon as it is installed, until the parent approves it. Tested in the container by running the refresh directly. The path unit itself has not been run under systemd here.
- Snap's own confinement applies to these apps, not the family AppArmor profile.
- Not tested: the store download itself, snap refreshes that run without a user request, and the snap store login (`io.snapcraft.snapd.login`, also `auth_admin_keep`).

## Session 16: arm64 install ISO and VirtualBox appliance

Requests from the user: check whether the build works in VirtualBox on an M4 MacBook, build an ISO that supports arm64, and build a pre-configured VirtualBox VM file.

What was built:
- `scripts/build-autoinstall-iso.sh` repacks the official Ubuntu 24.04.5 live-server ISO for arm64 (the default on Apple silicon) or amd64. It checks the image against Ubuntu's `SHA256SUMS`, adds the autoinstall and a serial console to the boot menu, and keeps the original boot records (`xorriso -boot_image any replay`).
- The ISO payload is the source, the policy (no passwords), the first-boot unit, and a `family-ctl` wrapper. The autoinstall installs `ubuntu-desktop-minimal`.
- `family-linux-firstboot.service` runs the full apply once, after cloud-init has created the child accounts, then writes `/var/lib/family-linux/firstboot.done`.
- `scripts/build-virtualbox-vm.sh` builds the ISO, creates a VirtualBox VM, installs headless, waits for the first-boot apply on the serial log, shuts down with the ACPI button, and exports an `.ova`.

Defects found by installing for real (QEMU on Apple silicon, then VirtualBox 7.2.20), all fixed:
1. **Logins failed on Python 3.13+.** The autoinstall password hash fell back to a hex SHA-512 digest when `crypt` was missing, which is not a crypt string. Added `provisioner/sha512crypt.py`, checked against glibc vectors from Ubuntu 24.04.
2. **Install aborted with a child account.** Late commands ran `usermod` on children, but cloud-init creates them on first boot. Removed; the first-boot apply sets the group and home permissions.
3. **First-boot unit setting ignored.** `StartLimitIntervalSec` was under `[Service]`; moved to `[Unit]`.
4. **Browser policies missing with no children.** They were written only when a child existed. Now always written.
5. **Services could not import the package.** Only the first-boot unit had `PYTHONPATH`; `family-dnsd` restarted in a loop. A `.pth` file in `/usr/lib/python3/dist-packages` now points to `/opt/family-linux/src`.
6. **Child web rules lost after a reboot (fail open).** The `inet family_linux` table was loaded once with `nft -f` and is not persistent. `family-dnsd` now loads it in `ExecStartPre`, so every start (and boot) restores it. If the gateway stops, the redirect stays and the child has no DNS (fail closed). CI never rebooted, so it did not catch this.
7. **Children hidden on the login screen.** AccountsService treats accounts with a `nologin` shell as system accounts and hides them. A first fix listed `nologin` in `/etc/shells`; the imported appliance showed it had no effect, and it was removed. Provisioning now writes `SystemAccount=false` to the child's AccountsService file (other keys kept). After a reboot, the login screen listed the child.
8. **Exported disks with empty firmware entries.** The disk now also has the removable-media boot path (`EFI/BOOT/BOOTAA64.EFI`).
9. **First boot silently skipped.** Ordering the first-boot unit after `cloud-final.service` made a cycle (`cloud-final` runs after `multi-user.target`, which waits for the unit). systemd logged "Job family-linux-firstboot.service/start deleted to break ordering cycle" and nothing was applied. Now ordered after `cloud-init.service`, which is where the accounts are created.
10. **Headless build could not see the first boot.** The serial console argument was before `---`, so the installed system did not keep it. It is now after `---` and last, so it is `/dev/console` on the installed system.
11. **Every boot waited about 2 minutes** on `systemd-networkd-wait-online`, because the installed system used networkd while the desktop uses NetworkManager. A late command now replaces the installed system's netplan config with `01-network-manager-all.yaml` (as Ubuntu Desktop has) and disables the networkd wait. A first attempt set `renderer: NetworkManager` in the autoinstall network config; that also applies to the live installer, which has no NetworkManager, and the install failed at its network step. Caught by the next VirtualBox build and corrected.

Appliance result (all fixes built in): `scripts/build-virtualbox-vm.sh` ran end to end and exported `dist/family-linux-ubuntu-24.04-arm64.ova` (4.2 GB). Imported as a new VM: it booted in 2.6 seconds, `family-ctl verify` passed every check, and the login screen listed both the parent and the child.

Reboot check (appliance VM, fixes 5-7 built in, fix 9 applied by hand): after `sudo reboot`, the `inet family_linux` table was back, `family-dnsd` was active, and the first-boot unit was skipped by its marker.

Evidence (VirtualBox 7.2.20 on this M4 Mac, arm64 VM, before fixes 5-7 were built into the ISO and then applied by hand):
- The ISO boots in VirtualBox and the install runs unattended. The installed system boots from the disk with the ISO removed.
- The first boot applied the policy (23 actions). `family-ctl verify`: all baseline checks passed.
- Child web filtering: after `family-ctl web block youtube.com --child kid`, the child resolves `youtube.com` to `0.0.0.0`, the parent gets the real address, and the child still resolves `wikipedia.org`.
- The child signs in to the GNOME desktop with the `nologin` shell (open item 5 answered).
- ACPI shutdown works (about 70 seconds).

Limits:
- Serial input does not reach the guest on the VirtualBox ARM VM (output works). The checks above used the VM's screen and virtual keyboard.
- The appliance holds the parent password given at build time. Build it with your own password; an appliance built with a known password should not be shared.
- Every import of the same appliance has the same machine ID.
- The amd64 ISO and appliance paths have not been run.
- The parent rule applies to `passwd`. A password change forced at login (expired password) uses the login service's stack, which does not include the parent rule.

## Session 17: time zone in setup

Found in the Session 16 review: nothing set the time zone, so installed systems ran on UTC (the VirtualBox VM showed 10:57 at 21:57 local time). Curfews and bedtimes are evaluated in local time, so an 8 PM curfew would have applied at the wrong hour.

- `timezones.py`: `is_valid_timezone` (IANA names only, checked with `zoneinfo`; rejects paths and shell characters) and `detect_host_timezone` (TZ, then the `/etc/localtime` link; UTC if unreadable).
- `FamilyPolicy.timezone` (optional; validated; saved in the policy file).
- Installer step 1 asks for the time zone after the language, defaulting to the computer's own, and retries on an unknown name. The summary shows it. Unattended installs take `--timezone`.
- The autoinstall sets `timezone:` (or `geoip` when the policy has none). The apply runs `timedatectl set-timezone`.
- `family-ctl verify` checks that the system time zone matches the policy.
- `build-autoinstall-iso.sh` and `build-virtualbox-vm.sh` take `TIMEZONE`.

Tests: `tests/test_timezone.py` (validation, host detection, policy round trip, autoinstall, apply, unattended and interactive installer). An unattended export on this Mac wrote `timezone: Australia/Melbourne` to both the autoinstall and the policy. Not yet run in a VirtualBox install.

## Session 18: Family Controls, the parent's GNOME app

Request from the user: build in the GNOME GUI. Read as a native GNOME app for the parent (GTK 4 and libadwaita), as the desktop counterpart of the CLI and web dashboard.

- `gnome_app/app.py`: sidebar with website requests and each child; a page per child (account, screen time, websites, apps); add-child dialog; confirmations for removal. Changes run in a background thread so the polkit prompt does not freeze the window.
- `gnome_app/backend.py`: every call is `pkexec /usr/local/sbin/family-ctl ...`. A new polkit action (`org.familylinux.manage`, `auth_admin_keep`) covers it. The app never runs as root and adds no privileged code of its own.
- New CLI pieces it needs: `family-ctl state` (JSON: policy without passwords, website requests, today's usage, installed apps), `user add --password-stdin` (keeps the password out of the process list), `web remove`.
- Installed by the ISO: GTK/libadwaita packages, the launcher, the menu entry, and the polkit action. The app's desktop ID is always blocked for children.
- Found while building it: the always-blocked list held command names (`gnome-terminal`), but Ubuntu 24.04 menus use desktop IDs (`org.gnome.Terminal`, `org.gnome.Settings`, `org.gnome.Software`, `snap-store_snap-store`). A parent could approve Terminal or Settings for a child. Those IDs are now always blocked.

Evidence:
- Unit tests: `tests/test_gnome_app_backend.py`. 218 passed, 5 skipped.
- The interface ran in an Ubuntu 24.04 container (GTK 4.14, libadwaita 1.5, the versions an installed system has) under a virtual display with demo data: requests page, child page with all sections expanded, and the add-child dialog rendered without errors.
- Installed system (the rebuilt arm64 `.ova`, imported into VirtualBox): the parent signed in; GNOME's app search found Family Controls; launching it showed the polkit prompt ("Authentication is required to view or change Family Linux settings", for Family Administrator); after the password, the app showed the real child. Turning "Can sign in" off ran `pkexec family-ctl user disable kid` without a second prompt (the password is remembered), showed "Child account 'kid' disabled.", and the sidebar updated; turning it back on worked the same way. The desktop clock showed local time, confirming the time zone from Session 17.
- Seen in the same session: Ubuntu's release-upgrade notice ("Ubuntu 26.04.1 LTS Upgrade Available") opens in the parent's session, and would in a child's session too. Fixed: the apply now sets `Prompt=never` in `/etc/update-manager/release-upgrades` (keeping the file's comments), and `family-ctl verify` checks it. Security updates are unaffected (unattended-upgrades). The parent can still upgrade on purpose after setting it back to `lts`.
- The backend ran against the real `family-ctl` in the container (without pkexec): state read, block, allow, remove, screen time, add child, disable; each change appeared in the next state, and the child's password did not.

## Session 19: Browser and App Centre missing from the installed system

Found by the user in the rebuilt OVA: no App Centre to download apps, and no web browser.

- Browser: `firefox` was an apt package in the autoinstall. On Ubuntu 24.04 that package only installs the Firefox snap, and that step fails inside the installer, so no browser was installed. Firefox is now installed by the first-boot apply (`snap install firefox`, skipped if present). An autoinstall `snaps:` entry was tried first and did nothing: the installed system had no snaps at all. Children's default approved apps already name Firefox, so it is visible once installed.
- App Centre: `gnome-software` and `gnome-software-plugin-snap` are installed. It was also on the always-blocked list, so children could not see it. It is now allowed and approved by default for every age tier. Children still cannot install silently: snap installs need the parent's authorisation through polkit, and apt installs need an administrator.
- Test change: `test_app_centre_is_visible_to_children_and_approved_by_default` replaces the Session 18 assertion that the App Centre could not be approved.

Evidence:
- Unit tests: 219 passed, 5 skipped.
- Rebuilt arm64 `.ova`, imported into VirtualBox and signed in as the parent: `snap list firefox` shows Firefox 157 (revision 9035, latest/stable); `/usr/share/applications/org.gnome.Software.desktop` exists; `sudo family-ctl verify` reports all baseline checks passed; Firefox shows in the dock.
- The first attempt, an autoinstall `snaps:` entry, left no snaps on the installed system (see above), which is why Firefox moved to the first-boot apply.
- Not yet checked: the amd64 ISO through a full install.

## Session 20: Other browsers (Brave) and the web filter

Reported by the user: in Brave, all web traffic for a child was denied, including allowed sites such as bbc.co.uk.

Reproduced in the arm64 `.ova` in VirtualBox: Brave 1.97.56 from the Snap Store, approved for the child, run in the child's desktop session.

- `curl` as the child reached `https://www.bbc.co.uk` (HTTP 200). The gateway logged `allow (looked up through the gateway)`.
- In Brave the BBC page text loaded but no images did. The gateway log showed no refusals. It showed repeated `upstream connect to 2600:1415:...:443 failed: [Errno 113] No route to host`.
- Cause: VirtualBox's NAT network advertises an IPv6 prefix and default route (`fd17:...`, via `fe80::2`), but IPv6 does not reach the internet. Without Family Linux a browser gets "unreachable" and retries over IPv4. For a child, nftables redirects the connection to the gateway's proxy, which accepts it first; when the proxy's own connection fails it can only close it, so the browser sees a dropped connection and does not retry. Every site the browser reaches over IPv6 fails. The route check is not enough to detect this: the route exists.
- Fix: `tls_proxy.LearnedNameAddresses` records each name's addresses from the child's allowed lookups (`ChildResolver.learned_name_addresses`). When the connection to the original address fails, the proxy tries that name's other addresses, the other family first, up to 4, with a 2-second timeout while others remain. Only addresses the child's own allowed lookups returned for that name are tried, so nothing new becomes reachable.
- Checked in the VM with the patched gateway: Brave as the child loaded bbc.co.uk (redirected to bbc.com) with all images.

Browser settings for other browsers:

- Managed settings were written only for Firefox, Chromium and Chrome. They are now also written for Brave (`/etc/brave/policies/managed/`, with `TorDisabled` added) and Microsoft Edge (`/etc/opt/edge/policies/managed/`). `family-ctl verify` checks the Brave file.
- The Brave snap cannot read them. `brave://policy` showed no policies, and the kernel log showed AppArmor denials for profile `snap.brave.brave` opening `/etc/brave/policies/managed/`. Brave's snap package does not grant access to that folder, and Family Linux cannot change a snap's confinement. The Brave `.deb` from Brave's own repository reads the folder; that path is not tested.
- What this leaves for a child using the Brave snap: the network filter still applies to every connection. Brave's own settings are not enforced: private windows, developer tools, extensions, SafeSearch, and Brave's own secure DNS. Secure DNS and Tor windows fail closed rather than bypass: the addresses they return or use were not returned by the child's lookups, so the proxy refuses them ("address ... not returned by an allowed lookup"). That refusal would also explain a browser where nothing loads.
- Decision (parent's, this session): the Brave snap (`brave_brave`) is always blocked for children, since its settings cannot be enforced. The Brave package from Brave's repository (`brave-browser`) is not blocked.
- Not tested: whether the user's own report had the IPv6 cause or Brave's secure DNS. The gateway log tells them apart (see the parent guide).

Evidence: unit tests, 224 passed, 5 skipped. New tests: the per-name store and its expiry, candidate order and that unlearned addresses are never tried, a full proxy connection that falls back from an unreachable IPv6 address to IPv4, the resolver recording names, and policies written for every supported browser.

## Session 21: Wallpaper, and children's ~/.local owned by root

Request from the user: build their wallpaper into the ISOs and the `.ova`.

- `config/wallpaper/`: one PNG or JPEG. The ISO build copies it into the payload and writes `90_family-linux.gschema.override`, which sets `org.gnome.desktop.background` and `org.gnome.desktop.screensaver` for both the plain and the `:ubuntu` session keys (Ubuntu's own `10_ubuntu-settings` override sets the `:ubuntu` ones). A late command installs both and runs `glib-compile-schemas`; it does nothing when the ISO carries no wallpaper. The build stops if the folder holds more than one image.
- Checked: the image and override are in both ISOs; the child's desktop in the rebuilt `.ova` shows the wallpaper.

Found in the same check: at the child's first login Ubuntu showed "Sorry, Ubuntu 24.04 has experienced an internal error". The crash report was `ibus-table` (`PermissionError: '/home/kid/.local/share/ibus-table'`).

- Cause: `AppGuard.apply_child_desktop_filters` ran `mkdir -p ~/.local/share/applications` as root, so root owned the child's `~/.local` and `~/.local/share`. GNOME and apps keep the Trash, keyring, recent files and app data there, so all of these failed for children, not only `ibus-table`.
- Fix: the apply gives `~/.local` and `~/.local/share` back to the child (`chown kid:`). The `applications` folder of overrides stays root's and is now immutable (`chattr +i`), lifted only while the overrides are rewritten. Without that, the child, who now owns the folder around it, could rename it away and every hidden app would reappear.
- Checked in the VM with the patched file: the child owns `.local` and `.local/share` and can create folders there; `lsattr` shows `i` on `applications`; as the child, `mv` of `applications` and creating a file in it both fail with "Operation not permitted". After clearing the old crash report and the child's session, a fresh child login showed the desktop with no error.

Evidence: unit tests, 228 passed, 5 skipped (new: the late command is guarded and followed by `glib-compile-schemas`; the ownership and lock commands, with the lock last).

- Build failure found on the same day: the arm64 image's `SHA256SUMS` returned 404 from `cdimage.ubuntu.com/releases/24.04/release/`, and the build stopped with no message. Ubuntu had moved the same files to `cdimage.ubuntu.com/ubuntu/releases/24.04/release/` (checksum unchanged). The build now uses the new path, reports a failed checksum download, and accepts `UBUNTU_BASE_URL`.

## Session 22: Repository status and documentation upkeep

Request from the user: say the GitHub status in the README, and keep README, DEV_HIST and STRUCTURE current with every change.

- `gh` shows PR #5 (`arm64-iso` into `main`) **merged** on 12 October 2026 at 03:10 UTC. The earlier notes said it was open; they were out of date.
- Seven commits were pushed to `arm64-iso` after that merge, from `e052a41` to `e968f56`. They are not on `main`, and no pull request is open for them.
- CI runs only on pushes to `main` and on pull requests into `main` (`.github/workflows/ci.yml`). Those seven commits have never run in CI. Their tests were run locally: 228 passed, 5 skipped.
- Branches `harden-prototype` and `snap-install-gate` are merged (PRs #3 and #4). They were not deleted.
- The README said the repository "remains private". GitHub shows it as public. The README now says public, and it says built images are git-ignored and carry their build passwords.
- The README's opening paragraph and its "not yet implemented" list said there was no ISO build; both are rewritten to describe what exists and what is not yet validated.
- STRUCTURE.md was missing `dns_gateway.py`, `tls_proxy.py`, `web_gateway.py`, `desktop_lockdown.py`, `release_upgrades.py`, the parent guide, the wallpaper folder, and the Chrome, Edge, Brave and gateway file paths. These are added, along with new test entries.
- CI found a test-collection error on every unit-test job (PR #6): `test_gnome_app_backend.py` imported `tests.test_cli`, which works under `python -m pytest` but not under plain `pytest`. The `test_ctl` fixture moved to `tests/conftest.py`. Plain `pytest` passes locally (228 passed, 5 skipped).
- Pull request #6 (`arm64-iso` into `main`) carries these commits to CI.
- The first CI run on PR #6 also failed one check: the live-install job's `child lookup example.com -> none`. The child's lookup returned nothing after about six seconds. The same lookup returned an address in a VM built from the same code, and the rerun passed all 13 checks. This looks like the intermittent upstream DNS failure in Session 12, not a regression. It is not yet diagnosed; the check should be made to report the upstream reply if it fails again.
- Open for the parent's decision: open a pull request for `arm64-iso` so these commits go through CI, or push straight to `main`. Nothing has been committed for this session's documentation changes yet.

## Session 23: CLAUDE.md and a priority review

Request from the user: a CLAUDE.md that keeps README.md, DEV_HIST.md and STRUCTURE.md current with each change, and a project review by Opus with a priority list of bugs and improvements for review and action.

- `CLAUDE.md` added at the repository root: the documentation rule, commit and pull request rules, the plain `pytest` rule, VM and build secret handling, and the parent-facing style.
- The review was run by an Opus subagent, read-only. Its findings are recorded under the review's own heading below once they are verified.

## Session 24: Review item 1, a child's symlink gives root a write outside the child's folders

Request from the user: act on the review's list, starting with item 1.

- Defect (P0, introduced in Session 21): the root apply ran `mkdir -p` and `chown` on `/home/<child>/.local` by path. The child owns `.local` and `.local/share`, so the child could replace `share` with a symlink to any root-owned folder, and root then wrote override files there. Checked in the VM: with the Session 21 code, a root apply put seven root-owned `.desktop` files into a canary folder through the child's link.
- Fix: `security/child_dirs.py`. The root path opens each component from the descriptor for the component above it, with `O_NOFOLLOW`. A symlink or a non-directory in the path refuses the whole apply (audit event `APP_OVERRIDES_REFUSED`). Writes go to a temporary name and are renamed into place, which replaces a link at the destination without following it. Removals unlink only. `chown` becomes `fchown` on the descriptor. The overrides folder is locked with `chattr +i` on `/proc/self/fd/N`, so the path is not resolved again.
- Dry runs and tests keep the path-based code, so the recorded command sequence is unchanged.
- Evidence:
  - Unit tests (`tests/test_child_dirs.py`): a symlinked `.local` and `share` are refused with nothing written outside; a symlink at an override name or at the temporary name is replaced, not followed; removal removes the link only; the root path refuses a linked home. These run on real files without root. Note: on macOS `SystemAdapter` forces dry run, so the test adapter clears that flag.
  - Installed system (VM from the current OVA, fixed files copied in): the attack made `share` a link to a root-owned canary folder and ran a root apply. The fixed code wrote nothing to the canary and logged `APP_OVERRIDES_REFUSED`. The same attack on the Session 21 code wrote into the canary.
  - Normal case on the same VM: `.local` and `share` owned by the child, `applications` immutable, 110 managed overrides written.
- Still open from the same review: item 2 (renaming `~/.local/share` brings hidden apps back, because the child owns the folders around the locked one). `chattr` protects the overrides folder only. The review's suggested fix is to block programs where they run, not only in menus.
- Suite: 234 passed, 5 skipped.

## Session 25: Debian stable with KDE Plasma (branch `debian-kde`)

**Request.** Rebuild the project on Debian stable with KDE Plasma instead of Ubuntu, with access to the Debian application repositories. Keep the wallpaper and the family settings: website control and application installation.

**Base.** The branch starts from `origin/arm64-iso`, which holds the wallpaper, the Family Controls app and the web-filter fixes. That branch was PR #6, and it was merged into `main` (commit `57ef875`) while this session was running. The content of `main` and `arm64-iso` is identical, so `debian-kde` is a clean descendant of `main`.

**Changes.**

- Installer: the Ubuntu Subiquity autoinstall is replaced by a Debian Installer preseed and a late-command script (`provisioner/preseed.py`). The preseed installs the `kde-desktop` task and the package list from the Debian repositories (main, contrib and non-free-firmware). The parent is the only sudo user. Children get nologin shells. The late command sets up groups, sudoers, the child accounts, the payload, the wallpaper step, NetworkManager with systemd-resolved, and unattended upgrades. Every interpolated value is shell-quoted.
- ISO: `scripts/build-debian-iso.sh` replaces the Ubuntu builder. It reads the current netinst file name from `SHA512SUMS`, checks the checksum, patches the GRUB entries to read `file=/cdrom/preseed.cfg`, and repacks. The UEFI boot record survives the repack.
- Appliance: `scripts/build-virtualbox-vm.sh` uses the `Debian_arm64` OS type and presses Enter at the boot menu, which waits for a key by design.
- Security: the snap gate is replaced by `security/package_gate.py`, a polkit rule that asks for the parent's password on every PackageKit action by a child. The GNOME dconf locks are replaced by Plasma kiosk restrictions in `/etc/xdg/kdeglobals` (`shell_access`, `run_command`, `action/run_command`, `custom_config`), written as a managed block. The Ubuntu release-upgrade module and the AccountsService login-screen override are removed. SDDM lists users by UID, so it needs no override.
- Browser: Firefox ESR policy is written to `/usr/lib/firefox-esr/distribution/policies.json` and to the two `/etc` locations.
- Parent app: `family_linux/gnome_app` becomes `family_linux/kde_app`, a PyQt6 window. The backend is unchanged.
- Wallpaper: Plasma has no system-wide default. The image is applied once per account at first login by an XDG autostart script (`config/bin/family-linux-set-wallpaper`), using a per-user marker.
- Documentation: README, STRUCTURE, the design documents, the parent guide and CLAUDE.md now describe Debian. CI's ISO job checks the preseed layout.

**Defect 1 (found in the first VM install): the package list named a package that does not exist.** The preseed installed `plasma-discover-backend-packagekit`. Evidence: the installer syslog has `in-target: E: Unable to locate package plasma-discover-backend-packagekit` at 20:34:57, then `main-menu: Configuring 'pkgsel' failed with error code 100` and `Menu item 'pkgsel' failed`. The installer stopped at its main menu with no late command run. The package is not in trixie. Discover's PackageKit support ships in `plasma-discover`, and the separate backends are flatpak, fwupd and snap. **Fix:** the list installs `packagekit` instead. Every other name was checked with `apt-cache show` against the target's own index. Only that one name was missing.

**Defect 2 (the earlier name check proved nothing).** Before the first VM run, package names were checked by HTTP status on packages.debian.org, and every name returned 200. That check cannot tell a real package from a missing one, so it was not evidence. **Fix:** names are checked against the apt index. Keep that rule for any future package change.

**Defect 3 (the VM paused during the install).** `VBox.log` records `VM is paused due to host power management` at 07:36. The Mac had idle sleep set to one minute (`pmset -g`). The paused VM could not be resumed with `controlvm resume`. `savestate` followed by `startvm` restored it, and the install carried on. The build run now keeps the Mac awake with `caffeinate`. This is a host setting, not a product defect. Once restored, the VM's display stayed black, but the installer's second shell was still reachable through the console.

**Checks.**

| Check | Result |
|-------|--------|
| `pytest` (plain) | 243 passed, 5 skipped (baseline on `arm64-iso`: 234 passed, 5 skipped). The new tests cover the preseed and its late script, including `sh -n` on a script with quoted child names, the Plasma kiosk block, the package gate, and the Family Controls window (offscreen) |
| ISO build, arm64, Debian 13.7.0 netinst | Checksum matches `SHA512SUMS`. `preseed.cfg` and `late-command.sh` are on the ISO. Boot entries carry `file=/cdrom/preseed.cfg`. The UEFI El Torito record is kept. The ISO contains no plain-text password |
| VM install, arm64, VirtualBox 7.2.20 (second run, package list fixed) | The package stage completed. The late command ran. First boot printed `First-boot provisioning complete: 24 actions` and no apply warnings. The VM reached `family-linux login:` |
| VM: `smartmontools` | Failed to start (`[FAILED] Failed to start smartmontools.service`). Not investigated. Not expected to matter on a virtual disk |

**CI.** Pull request #7 (`debian-kde` into `main`) was opened to run the workflow, which triggers only on pull requests into `main`. All 13 jobs passed: unit tests on Python 3.9 to 3.13 on Ubuntu and macOS, the privileged Linux integration job, the live-apply job on the Ubuntu runner, and the amd64 ISO build and check. These jobs do not install Debian. The arm64 install was checked in VirtualBox only.

**Appliance.** `scripts/build-virtualbox-vm.sh` built `dist/family-linux-debian-stable-arm64.ova` (4.5 GB) from the same install: parent `parent`, child `child` (tier `pre_teen`). The first boot completed with 24 actions. **Defect 4:** the earlier appliance attempt waited 5 minutes for an ACPI power button that the arm64 guest ignores, so the script exited before the export. **Fix:** after 2 minutes the script powers the VM off and then exports. The first boot had already written its marker, so nothing was left unapplied. The exported appliance has not been imported or booted yet.

**Interactive ISO.** The ISO's Install entry used to run unattended, so the installer never showed the user its screens. `MODE=interactive` (the new default) opens the Debian installer with the preseed answers filled in. `MODE=automated` keeps the old unattended entry, and the appliance build uses it. Both arm64 ISOs were built and checked: the interactive one boots to the Debian installer's language screen in VirtualBox (screenshot checked, temporary VM deleted). The amd64 interactive ISO was built and its GRUB entries checked. Its BIOS (isolinux) menu is not patched, so BIOS boot gets the stock installer without the Family Linux answers.

**Not verified yet.** Each item below is also in the open items.

- Child sign-in at SDDM with a nologin shell. The child is not yet confirmed to appear on the login screen or to start a Plasma session.
- Wallpaper applied at the first login.
- Alt+F2 and Ctrl+Alt+T blocked for a child.
- Discover asking for the parent's password before a child's install.
- Firefox ESR reading its policy file (`about:policies`).
- Contents of `/var/log/family-linux-install.log` on the installed system.
- The NetworkManager and systemd-resolved DNS filter on the running system.
- amd64: no install has run, and the BIOS boot menu is not patched.

## Session 26: review fixes, priority list items 1 to 16 (branch `debian-kde`)

**Request.** Opus 5.5 reviewed the project and gave a priority list (CLAUDE.md, "Review"). The user asked for it to be worked through from item 1. Each item below gives the problem, the fix and the check.

| # | Item | Fix | Checked by |
|---|------|-----|------------|
| 1 | The interactive ISO erased the disk without asking: the preseed answered the partitioning confirmations | `generate_preseed(unattended_disk=False)` leaves them out, and the installer stops at "Write the changes to disks?". `--unattended-disk` (automated builds only) answers them | `test_preseed.py`, including the wizard export |
| 2 | Flatpak (per-user installs, no polkit) or Snap could install apps around the parent's approval | `package_gate.py` purges `flatpak`, `snapd` and Discover's Flatpak and Snap backends if present, and pins them at priority -1. `verify` checks this | `test_package_gate.py`; installed VM: `verify` PASS, pin in place |
| 3 | It was unconfirmed that Discover can install from the Debian repositories | The PackageKit backend ships in `plasma-discover`. No change needed | Installed VM: `.../qt6/plugins/discover/packagekit-backend.so` present |
| 4 | The kiosk lockdown also locked the parent out of a terminal. Worse, a child could bypass it, or run any command at sign-in: SDDM's session script sources `~/.profile` for a nologin shell, and `~/.config/plasma-workspace/env`, `autostart`, `environment.d` and `systemd/user` are child-writable | The kiosk moves to `/etc/xdg/family-linux-children/kdeglobals`, applied to `family-children` only by a PAM rule in `/etc/pam.d/sddm` that sets `XDG_CONFIG_DIRS`; the old system-wide block is removed. `child_startup.py` replaces the child's startup files and folders with empty, root-owned, immutable ones through `O_NOFOLLOW` descriptors | `test_security.py`, `test_child_startup.py`; installed VM: Alt+F2 and Ctrl+Alt+T do nothing for the child, the parent's Ctrl+Alt+T opens Konsole |
| 5 | Late-command failures were silent | Each step reports failure to `/var/lib/family-linux/install-failures` (password hashes redacted) and `install-status`; first boot and `verify` report them | `test_preseed.py` runs the real script against a temporary target. Installed VM: the three `ufw` steps were reported (see defect A) |
| 6 | Desktop behaviour was untested | Installed VM session, below | Screenshots |
| 7 | The appliance was exported after a hard power-off | Appliance builds (`APPLIANCE=1`) write a flag; first boot powers off once when done | `test_firstboot_iso.py`; appliance build: "Appliance build: powering off", then export |
| 8 | The Debian image's signature was not checked | `SHA512SUMS` is verified with `gpgv` against `config/keys/debian-cd-signing.gpg` (fingerprints checked against debian.org/CD/verify) | Real build: "Signature OK"; a tampered `SHA512SUMS` is rejected (gpgv exit 1) |
| 9 | CI never ran on Debian | New `debian` job in `ci.yml` (Debian 13 container: package names against apt's index, tests, integration as root). New `debian-install.yml`: full install of the automated amd64 ISO under QEMU (weekly, on demand, on installer changes) | Not run yet (runs when pushed) |
| 10 | The amd64 BIOS menu was not patched | `isolinux/txt.cfg` and `gtk.cfg` get the same arguments; automated ISOs get a 5-second BIOS timeout | amd64 builds: "Preseed added to 2 BIOS boot entries"; BIOS and UEFI boot records kept |
| 11 | Every `family-ctl` change ran the full apply | The apply is split into named layers; changes re-apply only theirs (website rules: `web`; app approvals: `apps`; sign-in: `accounts`; new child: accounts, web, desktop, apps). The dashboard uses the same sets | `test_provisioning.py` |
| 12 | The GRUB patching was untested inline Python | `provisioner/iso.py`, tested against Debian 13.7's own menus in `tests/fixtures/` | `test_iso.py`; rebuilt ISOs give the same entry counts as before |
| 13 | The lock screen's wallpaper was not set | The wallpaper script also writes `kscreenlockerrc` | `test_firstboot_iso.py` |
| 14 | `docs/roadmap.md` said "31 tests passing" | Points to DEV_HIST for the count | |
| 15 | Automated builds pressed Enter with blind key codes | Automated ISOs have a 5-second GRUB timeout; the key presses are removed | `test_iso.py`; appliance build ran without them |
| 16 | Housekeeping | The earlier build VMs were deleted; the first appliance is kept as `dist/...arm64.previous.ova` | |

**Defects found while checking the installed system (appliance, VirtualBox 7.2.20, arm64).**

- **A. `ufw` cannot run in the installer's chroot.** All three late-command `ufw` steps failed (reported by item 5). The firewall is applied by the first boot anyway (`verify`: "UFW active with deny incoming" PASS). **Fix:** the late command no longer runs `ufw`.
- **B. The immutable flag was never set.** `chattr +i /proc/self/fd/N` fails on Debian 13 (e2fsprogs 1.47.2) with "Operation not supported while reading flags on /proc/self/fd/3". The same flag on the app-menu overrides folder was never set either (`lsattr`: no `i`). The overrides code only logs to the audit file, so this went unnoticed. The startup lock warned about it at first boot. A direct `FS_IOC_SETFLAGS` ioctl on the descriptor worked on the same system (`lsattr`: `----i---`). **Fix:** `child_dirs.set_immutable` uses the ioctl.
- **C. The appliance showed a black screen.** The VM used the `qemuramfb` graphics adapter. Debian's arm64 kernel has no DRM driver for it, so there was no `/dev/dri`, only "EFI VGA", and SDDM had nothing to draw on. Plymouth also crashed. **Fix:** arm64 VMs use VMSVGA (vmwgfx), with 128 MB of video memory. With VMSVGA the same disk showed SDDM and Plasma.
- **D. The exported appliance still showed a black screen, even with VMSVGA.** The export turns the VM's serial port off, but the installed kernel keeps `console=ttyAMA0` from the automated ISO (`/etc/default/grub`: `GRUB_CMDLINE_LINUX="console=ttyAMA0"`). Results on the same disk: with a file-backed serial port SDDM appeared, and with the port off or "disconnected" the screen stayed black. Removing the setting by hand and running `update-grub` brought SDDM back with no serial port. **Fix:** in appliance builds, first boot removes the build's serial console from `/etc/default/grub` and runs `update-grub` before it powers off. The build still watches that first boot on the serial log.
- Not product defects, but each cost time: VirtualBox 7 NAT cannot reach the host's `127.0.0.1` through 10.0.2.2 by default, and VirtualBox's TCP serial mode allows only one connection (a port probe took it). The checks used typed commands, with output through `sudo tee /dev/ttyAMA0` to the serial log file.

**Installed-system results** (first appliance of this session, before fixes A to C; VMSVGA set by hand):

| Check | Result |
|-------|--------|
| SDDM lists the child and the parent ("Family Administrator"); session Plasma (Wayland) | Yes |
| The child signs in with a nologin shell | Yes, Plasma desktop |
| Family wallpaper at first login (child and parent) | Yes |
| Child: Alt+F2 | Nothing opens |
| Child: Ctrl+Alt+T | Nothing opens |
| Parent: Ctrl+Alt+T | Konsole opens |
| Child install (`runuser -u child -- pkcon install cowsay`) | "Failed to obtain authentication"; not installed |
| `family-ctl verify` | All PASS except "Installer finished every step" (defect A) |
| DNS | systemd-resolved active; global DNS 185.228.168.168 and 185.228.169.168 (family); the link also lists the router (192.168.0.1) |
| Firefox ESR policy file | `/usr/lib/firefox-esr/distribution/policies.json` present (not yet checked in `about:policies`) |

**Tests.** 274 passed, 5 skipped (Session 25 ended at 243).

## Session 27: UAT failures, Family Controls and Firefox for children (branch `debian-kde`)

**Request.** In UAT on the appliance, Family Controls failed to load for the parent, and Firefox would not start for the child ("already running", though no copy was open in the parent's account). The investigation used a fresh import of the appliance (VM "Family Linux Review", deleted afterwards), with output sent through `sudo tee /dev/ttyAMA0` to a file-backed serial port.

**Defect 1: Family Controls could not run `pkexec`.** The window showed "Family Controls is locked. Could not run family-ctl: [Errno 2] No such file or directory: '/usr/bin/pkexec'". Debian 13 ships `pkexec` as a separate package (`apt-cache policy pkexec`: Installed (none), Candidate 126-2), and the KDE task does not install it. **Fix:** `pkexec` is in the preseed's package list. **Checked:** after `apt-get install pkexec` in the VM, the app showed the polkit prompt ("Authenticating as Family Administrator (parent)") and, after the password, the child and the website requests.

**Defect 2: the child AppArmor profile stopped Firefox.** Children's approved apps start through `aa-exec -p family-linux-child`. On Ubuntu, Firefox was a snap and was not wrapped; on Debian it is a deb and is. Running Firefox as the child under the profile: `apparmor="DENIED" operation="exec" name="/usr/lib/firefox-esr/firefox-esr"`. The profile allowed only `mr` on `/usr/lib/**`. It also had no `k` (file locks) on the home folder, which is what makes Firefox report another copy as running. It had no network rules either, so all networking was denied, and no display, D-Bus or sound access. **Fix:** a desktop-ready profile: `/usr/lib/** mrix`, `owner @{HOME}/** rwkl`, inet, inet6 and netlink networking, the X, Wayland, DRI, Mesa, audio, D-Bus session, OpenSSL and certificate abstractions, `dbus`, `userns` with `sys_admin` and `sys_chroot` for Firefox's own sandbox (effective only inside its namespace), `/proc` and `/sys` reads. Every deny rule stays: shells, terminals, sudo, su, pkexec, apt, dpkg, sensitive files, and raw inet and packet sockets. **Checked:** iterated in the VM until confined Firefox rendered a page with no AppArmor denials and no sandbox warnings. A confined `env sh` is still refused ("Permission denied"). Firefox then opened for the child from the application launcher.

**Defect 3: children's lookups went around their web filter, so every site failed.** With Firefox running, the child's pages failed with `PR_END_OF_FILE_ERROR`, and the gateway log showed 318 TLS refusals, all "address ... not returned by an allowed lookup", and no lookups from the child at all. `/etc/nsswitch.conf` had `hosts: files myhostname mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns`, with `libnss-resolve` installed (it comes with systemd-resolved on Debian 13). Lookups therefore went to systemd-resolved over D-Bus, not to DNS port 53, which is the only route the per-child gateway redirects. The family DNS servers themselves answered (checked with direct queries). **Fix:** the web layer purges `libnss-resolve` (its removal takes `resolve` out of the hosts line), pins it at -1, and removes any `resolve` still on the line; `verify` checks it. **Checked:** after the purge, `example.com` loaded for the child and `www.tiktok.com` (blocked by default) did not.

**Tests.** 279 passed, 5 skipped.

**Seen but not changed.** Firefox's own background services (`firefox.settings.services.mozilla.com`, `location.services.mozilla.com`) appear in the parent's website requests. Firefox's first-run privacy page on `www.mozilla.org` was also refused while lookups bypassed the gateway. That page should load now, but this was not re-checked. See the open items.

## Session 28: web filtering for any browser, with Google Chrome first; CI on PR #8

**Request.** Make the web filtering work regardless of the browser, focusing on the most installed one. Google Chrome has about 70% of desktop browser share (StatCounter, mid-2026), and Google now ships an arm64 Linux `.deb`.

**Design.** The filter is network-level. The per-child DNS gateway and TLS name check are applied by nftables to each child's user ID, so they cover every browser and every program. A browser with its own DNS-over-HTTPS fails closed: its addresses never came from an allowed lookup. Only the in-browser settings are per browser.

**What Chrome needed** (found by installing Chrome 156 for arm64 on the appliance and running it as the child):

- **The child AppArmor profile stopped Chrome.** Chrome installs to `/opt/google/chrome`, which the profile did not let apps run from. After that was allowed, Chrome's sandbox stopped at start-up ("proc_util ... Permission denied", then "Zygote process exited prematurely"), because the profile allowed `/proc/**` but not the `/proc/` folder itself. **Fix:** `/opt/** mrix`, `@{PROC}/ r`, `/dev/udmabuf rw`; deny `sys_ptrace` (crash reporter) and writes under `/opt`.
- **Encrypted Client Hello (on by default in Chrome) hides the site name the filter checks,** so the filter refused those connections. **Fix:** `EncryptedClientHelloEnabled: false` for Chrome, Chromium, Edge and Brave; `network.dns.echconfig.enabled` and `network.dns.http3_echconfig.enabled` false for Firefox.
- **Guest windows** are private windows by another name. `BrowserGuestModeEnabled` follows the private-window setting. `ForceYouTubeRestrict` replaces `ForceYouTubeSafetyMode`, which `chrome://policy` reported as an error (deprecated).
- **Chrome was not approved by default.** `google-chrome` is added wherever `chromium` is (10 to 13, 14 and over).

**Checked on the appliance** (Chrome 156.0.8078.79, arm64; installed by the parent with `apt install` of Google's `.deb`):

- The child's menu entry appeared by itself, approved and confined (`Exec=aa-exec -p family-linux-child -- /usr/bin/google-chrome-stable`).
- Chrome opened for the child from the launcher and showed "Your device is managed by your organization".
- `example.com` loaded; `www.tiktok.com` gave "This site can't be reached"; `www.cloudflare.com` (an ECH site) loaded.
- `chrome://policy` showed every policy with status OK.

**CI on PR #8 (first run of the new jobs).** The `Debian install` workflow passed: a full install of the automated amd64 ISO under QEMU, plus the first boot. Two jobs failed:

- **Debian 13 container: the parent's password change failed.** `pam_pwquality` reported "/var/cache/cracklib/cracklib_dict.pwd: No such file or directory ... error loading dictionary". The dictionary is in `cracklib-runtime`, which is only a recommended package and is missing from installs without recommends. Without it every password change fails. **Fix:** `cracklib-runtime` is in the preseed and is installed by the password rules; the CI container installs it.
- **Live apply (Ubuntu runner): the children's kiosk check failed.** The runner has no SDDM, so there is no `/etc/pam.d/sddm` to add the rule to. **Fix:** `verify` skips the check when SDDM is not installed. The job's later step grepped the old path `/etc/xdg/kdeglobals`; it now checks `/etc/xdg/family-linux-children/kdeglobals`.

**Parent guide.** `docs/web-filtering-guide.md` explains that the filter covers every browser, lists what was checked per browser, and has steps for installing Chrome.

**Tests.** 282 passed, 5 skipped.

## Session 29: other browsers from Debian's repositories (branch `debian-kde`)

**Request.** Review and check the other web browsers available through the Debian applications store.

**Method.** A test VM (`Family Linux Browsers`, arm64, from the Session 28 build) with Chromium, Falkon, GNOME Web (Epiphany) and Konqueror installed by the parent from Debian's repositories. Each was approved and run as the child. Denials were read from the kernel log on a parent console.

**Findings and fixes.**

- **The filter covers every browser.** It is network-level (Session 28). With Chrome, Firefox, Chromium and Falkon: `example.com` loaded, `www.tiktok.com` was blocked, and `www.cloudflare.com` (ECH) loaded.
- **A new browser is hidden from children until the parent approves it** (Chromium and Chrome are approved by default for 10 and over). Konqueror is hidden by Debian itself (`NoDisplay=true`).
- **Chromium did not start for a child.** `DENIED open /usr/bin/chromium r`: Debian's `/usr/bin/chromium` is a shell script, and the profile allowed `/usr/bin/**` to be run but not read. **Fix:** `/usr/bin/** rix` and `/bin/** rix`, with `deny /usr/** w`.
- **Falkon ran but saved nothing** (settings, bookmarks, ad-block lists). About 40 `link` denials with `info="Failed name lookup - deleted entry"`: Qt's `QSaveFile` writes an unnamed `O_TMPFILE` file and links it into place with `linkat`, and AppArmor refuses a link whose source has no name. Reproduced outside Falkon with a short Python `linkat` test under `aa-exec -p family-linux-child` ("No such file or directory" and the same denial). An `owner link @{HOME}/** -> @{HOME}/**` rule did not help. **Fix:** profile flag `mediate_deleted`, so the link is checked by path. The Python test then linked, and a Falkon session (start, load a page, quit) logged no denials.
- **GNOME Web (Epiphany) does not start for a child.** WebKit's `bwrap` sandbox needs mount and capability changes (`mkdir /proc/`, `setpcap`, `mount` denied, then a core dump). Allowing those capabilities did not make it start, and would loosen the profile. Left unsupported: it fails closed (the browser exits). The same applies to other WebKitGTK browsers (Luakit, surf, vimb); not tested one by one.
- **Proxy settings could carry sites past the filter.** The child's nftables rules accept any port to an allowed address, so a browser set to use a proxy on another port goes around the name check. **Fix for managed browsers:** Chromium family `ProxySettings: {"ProxyMode": "direct"}`; Firefox `Proxy: {"Mode": "none", "Locked": true}`. Checked in the VM: `chrome://policy` lists `ProxySettings` with status OK, and Firefox's `about:policies` lists `Proxy` (Mode "none", Locked). Firefox uses `/etc/firefox/policies/policies.json` before the copy in its distribution folder; the code writes all three, so the Session 25 question about `about:policies` is answered. Unmanaged browsers (Falkon, Konqueror) still have the gap. The user decided not to restrict children's ports; the parent guide carries a disclaimer for those two browsers (open item 28).
- **Chromium shows "Error Loading Extension" at start-up for a child.** Debian's Chromium loads `plasma-browser-integration` with `--load-extension`, which `ExtensionInstallBlocklist ["*"]` refuses. Harmless; the parent guide says so.

**Parent guide.** `docs/web-filtering-guide.md` has the checked results per browser and a "Browsers from Discover" section.

**Tests.** 284 passed, 5 skipped. `config/chromium/family-policy.json` and `config/firefox/policies.json` regenerated.

## Session 30: full review, fixes for items 1 to 21 (branch `debian-kde`)

**Request.** A complete review of the project, as a priority list of what needs fixing and what can be improved; then "start with 1 and work through the list". Model: Opus 5.5.

**Review method.** Read every module, script, unit and workflow; probes run against the code (`pytest` interpreter, scratch scripts, not in the repository). The list had 21 items: 11 to fix, 10 to improve. Correction to Session 29: the README-only commit's CI run was expected to pass and failed (run 41541137994, job "Live apply and verify"); the cause is a control connection from the runner to `9.9.9.9:443` timing out before any child check, not a code defect.

**Findings, cause and fix.**

1. **Screen time never ran on an installed system.** `config/systemd/family-policyd.service` pointed at `/usr/local/bin/family-policyd`, and nothing copied, installed or enabled either; the ISO build copied only the first-boot unit. **Fix:** `screentime/service.py` writes, enables and restarts `family-policyd.service` as a new `screentime` apply layer (in `ALL_LAYERS`, so the first boot installs it); the static unit is removed. A test now fails if any unit in `config/systemd` is not installed by the ISO, or any unit the apply writes is not enabled.
2. **Time warnings never reached the child.** `su - child -c notify-send` cannot run: children have `/usr/sbin/nologin`, and there was no session bus address (and the text went through a shell). **Fix:** `runuser -u child -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus notify-send ...`, arguments as a list.
3. **A bad bedtime stopped limits for every child; a bedtime after midnight locked the child out all day.** Probe: `25:99` passed `validate()` and was saved, then the daemon raised `ValueError: hour must be in 0..23` and the next child's minutes were never counted; `00:30` at 3 pm gave `(False, 'Curfew active (00:30 to 07:00)', 0)`. **Fix:** `TimeLimitPolicy.validate` (24-hour times, daily limit 0 to 1440, warnings 1 to 1440), so neither `family-ctl` nor the app can save one; each child is checked in its own `try` (a failure is logged as `TIME_CHECK_FAILED`); the cycle loop survives errors; curfew is worked out per evening, so a bedtime at or before the wake time counts as after midnight (Friday and Saturday nights use the weekend bedtime, also after midnight); warnings reset each day.
4. **`verify` could pass with protection down.** It did not check `family-dnsd`, the nftables table or the screen-time service, the startup check accepted root-owned without the immutable flag, and the Chrome and Edge policy files were not checked. **Fix:** live checks for both services, for the table and a rule for each child UID (`rules_cover_children`, accepting the UID or the name as nft prints it), for the immutable flag (`child_dirs.is_immutable`, `FS_IOC_GETFLAGS`), and for the Chrome and Edge files.
5. **A child could be unfiltered at first boot, or if the gateway failed.** The first-boot unit was not ordered before the display manager, the children were created with working passwords, and the nftables table was loaded only by the gateway's `ExecStartPre`. **Fix:** the late command creates children locked (`usermod -L`); an apply leaves new children (and any whose password it set) locked and unlocks enabled children only after every selected layer has applied, so a failed apply leaves a new child locked; the first-boot unit has `Before=display-manager.service`; the table is loaded at boot by its own `family-web-rules.service` (before `network-pre.target`), and the gateway no longer loads it.
6. **Removing a signed-in child could leave a live, unfiltered account.** `userdel` fails while the user has processes; its result was ignored, the child left the policy, and the next web apply dropped their rules. **Fix:** lock, `loginctl terminate-user`, `pkill -KILL -u`, then `userdel`; on failure the child stays in the policy (still filtered) and the command fails; on success the child-listing layers are re-applied. The gateway is also applied with no children, so a removed last child's rules are cleared.
7. **Physical access gave root.** No GRUB password: editing the boot entry (`init=/bin/bash`) or the recovery entry gave a root shell. **Fix:** the late command makes Debian's `10_linux` entries `--unrestricted`, then (only if that worked) writes `/etc/grub.d/01_family-linux` with `superusers` set to the parent and a PBKDF2 hash of the parent's build password (`grub_pbkdf2`, the `grub-mkpasswd-pbkdf2` format), sets `GRUB_DISABLE_RECOVERY`, runs `update-grub` and keeps `grub.cfg` at `0600`. The computer starts with no password; editing entries, the GRUB command line, "Advanced options" and the firmware entry need it. The hash never reaches the failure list. Not done: disk encryption (open item 30).
8. **Children could read their siblings' password hashes.** The late command (`useradd -p '$6$...'`) and the policy were copied to `/opt/family-linux`, which every account can read. **Fix:** only `src/` is copied; the policy is installed `0600`; a full apply deletes those two files left by older ISOs.
9. **App approval matched by substring both ways.** Probe with the 10-12 preset: `chromium-bsu` (a game), `google-chrome-beta`, and names like `kde`, `org`, `office` were all shown. **Fix:** `models.approved_entries_matching`, an exact match plus `APP_FAMILIES` (`libreoffice` stands for `libreoffice-*`), used by the menu filter and by Family Controls.
10. **Ways round the desktop lockdown.** The startup lock did not cover `~/.local/share/systemd/user`, session bus service files, Dolphin service menus, Plasma widgets or KWin scripts; and the immutable flag does not stop a child renaming a parent folder they own (such as `~/.config/systemd`) and making a new one. The kiosk did not stop running a saved `.desktop` file or typing a command in Open With, and an approved app marked `DBusActivatable=true` is started by the bus, outside `aa-exec`. **Fix:** the five paths are locked too; `pam_exec` runs the lock again as root at every child sign-in, before `@include common-session` starts the user's systemd manager (a failure refuses the sign-in); `run_desktop_files=false` and `action/openwith=false`; confined entries get `DBusActivatable=false`.
11. **Interpreters and service starters inside the profile.** `/usr/bin/** rix` allowed `python3`, `perl`, `systemd-run` and `systemctl`, and `dbus,` allowed asking the user's systemd manager to start a program outside the profile. **Fix:** deny `x` on interpreters and on `systemd-run`, `systemctl`, `busctl`, `gdbus`, `dbus-send`, `qdbus*`, `dbus-update-activation-environment`, `kstart*`; deny the systemd `Manager` start, reload and environment methods and `UpdateActivationEnvironment` on the session bus. Scripts apps ship with a `#!` line still run. Inkscape extensions that run `python3` directly will not work for children.
12. **Filter speed and reliability.** Two `nft` processes per address per answer (delete, then add) slowed every lookup and left a gap in which a connection was refused (a possible cause of open item 1, not proven); only the provider's first server was used. **Fix:** one `nft -f -` transaction per answer (add, delete, add, so the timeout refreshes with no gap); the second server is tried when the first does not answer. Website rule changes now reload the gateway (SIGHUP, `ExecReload`) instead of restarting it, and the table is reloaded only when its text changes, so children keep the addresses already looked up. Not done: a DNS cache.
13. **The gateway ran as root with no sandbox, and children could reach each other's gateways.** **Fix:** `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges`, `ProtectSystem=strict` with only `/var/lib/family-linux` writable, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, address-family and namespace limits, `UMask=0077`. Each child's rules accept their own two ports on loopback and drop the rest of the gateway range (5301-5499).
14. **Curfew could be sidestepped by signing back in, and locked screens used up time.** **Fix:** `screentime/gate.py`, run by `pam_exec` in SDDM's account stack for children, refuses a sign-in at bedtime, after the day's limit, or when the account is off (and fails closed). Time is counted only for sessions logind reports as active and not locked.
15. **CI and tests.** The control connection to `9.9.9.9` is retried three times. The unit coverage tests from item 1. The ISOs in `dist/` (2026-11-01) predate Sessions 29 and 30 and must be rebuilt with the user's own passwords; not done here.
16. **The parent web dashboard** was not installed, had no requests page, put names into the page unescaped and loaded Google Fonts. Family Controls replaces it. **Removed:** `parent_ui/`, its tests and unit, the `dashboard` launcher command and entry point.
17. **Policy settings that did nothing.** `umask_default`, `disable_guest_account`, `package_verification_required`, `trusted_repositories_only`, `private_home_directories`, `restrict_su_sudo_to_parent`, `terminal_access`, `package_management`, `recovery_mode`, `audit_logging` and `web_filter.enabled` had no effect (`web_filter.enabled: false` left the filter on). **Removed** from the model; old policy files still load (unknown keys are ignored).
18. **Settings that applied to everyone.** The first child's DNS provider was used for all children. **Fix:** each child's gateway uses their own provider. Browser settings are one file per browser for the whole computer; the parent guide says so.
19. **SafeSearch and requests depended on the provider.** `browser.safesearch.enabled` is not a Firefox setting, so Firefox and Falkon had SafeSearch only from providers that force it (CleanBrowsing, AdGuard). Requests were recorded only for NXDOMAIN, and `0.0.0.0` answers were added to the allow list. **Fix:** the gateway answers `www.google.*`, `www.bing.com`, DuckDuckGo and YouTube names with the addresses of their filtered services (`forcesafesearch.google.com`, `strict.bing.com`, `safe.duckduckgo.com`, `restrict.youtube.com`), and an empty answer for other record types, for children with SafeSearch on; the made-up Firefox pref is removed; `0.0.0.0` and `::` answers are recorded as "blocked by family filter" and never allowed.
20. **Logs.** Every hidden app wrote an `APP_BLOCKED` record at every menu refresh. **Fix:** the check writes nothing; `family-ctl` logs `APP_APPROVED` and `APP_REVOKED`. The requests file is written `0600` and keeps the 200 most recent requests per child. The apply also writes `/etc/logrotate.d/family-linux` (weekly, a year kept, `0600`). The parent guide has a new section on firmware passwords and USB start-up.
21. **Tidying.** `family-ctl` prints `[ERROR] ...` instead of a traceback for bad input; a child cannot be added without a password; approving an always-blocked app is refused. CI: Python 3.11 to 3.13 on Ubuntu and 3.13 on macOS (`requires-python >=3.11`); `actions/checkout@v5`, `setup-python@v6`, `upload-artifact@v5` (tags checked with `gh api`). README: the example build password is a placeholder, and the `dist/` and appliance status is corrected. `build-debian-iso.sh` takes `OUTPUT_DIR`.

**Found in the VM and fixed.**

- **Black screen after a forced sign-out.** `loginctl terminate-user` also kills SDDM's helper for the session (`Authentication error: SDDM::Auth::ERROR_INTERNAL "Process crashed"`), and SDDM did not show the sign-in screen again. **Fix:** the service first asks Plasma to sign the child out (`org.kde.Shutdown.logout` on the child's session bus); if the child is still signed in at the next check it forces it, then restarts the display manager when nobody else is signed in.
- **The logout call was lost.** `dbus-send` without `--print-reply` to `org.kde.Shutdown`, which is started on demand, did nothing; with `--print-reply` the parent's session ended at once. The command now waits for the reply.
- **Two warnings at once.** With one minute left, the 5- and 1-minute warnings were sent together; now one per check.

**VM checks** (two fresh unattended installs of the arm64 automated ISO, test passwords, VirtualBox 7.2.20, VM `FL Review Test`, removed afterwards; your `Family Linux Appliance` VM untouched). The ISO was built to the scratch folder with `OUTPUT_DIR`, not `dist/`.

- Install 1 (items 1 to 11): first boot 28 actions, no warnings; GRUB started the system with no password; `family-ctl verify`: "All baseline checks passed", including both services active, the nftables table covering the child, 14 startup paths root-owned and immutable, and every installer step finished. `grub.cfg` `0600` with `superusers`, normal entries `--unrestricted`, no recovery entries; `/opt/family-linux` holds only `src`; under `aa-exec -p family-linux-child`, `python3 -c`, `perl -e` and `systemd-run --user` exit 126 and `true` 0; the re-lock PAM line sits before `@include common-session` and the child signed in with it; the kiosk keys are written. The child signed in at 03:21 UTC (bedtime; the gate was not in this build) and `family-policyd` signed them out within a minute (two `TIME_CURFEW` records; `runuser` opened a session for the warning). That sign-out left the black screen above.
- Install 2 (all items): first boot 28 actions, no warnings. At 04:09 UTC the child's sign-in was refused (`pam_exec(sddm:account): /usr/bin/python3 failed: exit code 1`). With bedtime moved and a 2-minute limit, the child signed in, got the warning, and was signed out at the limit: `sign_out` at 04:16, `terminate_session` at 04:17 (this build still sent the logout without `--print-reply`), and SDDM was restarted and showed the sign-in screen.
- Lost to the test method: changing the serial port of a running VM crashed VirtualBox (an assertion in `Console::i_changeSerialPortAttachment`), and keystrokes did not reach the arm64 guest's serial console. Checks were run from Konsole as the parent instead.

**Not checked in a VM:** the loopback isolation between two children (one child in the VMs), the D-Bus denials (dbus-daemon mediation), SafeSearch answers in a browser, the second-server fallback, reload without restart, the sign-in re-lock after a real folder rename (unit-tested), and the clean Plasma sign-out of a child with `--print-reply` (checked on the parent's session).

**Tests.** 338 passed, 5 skipped (284 before; the 16 dashboard tests were removed). The ISO for the second install was built before the last three changes (the `--print-reply` call, one warning per check, log rotation); those are unit-tested only.

## Session 30 (continued): CI on the commit `69e8128`

**Request.** Commit and push.

**CI run 42561861970 (PR #9) failed; the `Debian install` workflow (42561861985) passed.** Two causes:

- **`family-dnsd` did not start on the runner.** `status=226/NAMESPACE`, "Failed to set up mount namespacing: /var/lib/famil...": `ReadWritePaths=/var/lib/family-linux` makes systemd refuse to start a service when the folder is missing. It existed on the VM installs (the first boot writes there first) but not on a fresh runner, so `verify` reported the service "activating". **Fix:** `StateDirectory=family-linux` (systemd creates the folder and makes it writable), and `ProtectHome=read-only` instead of `yes`, because CI runs the package from the checkout under `/home`. The screen-time unit's `ReadOnlyPaths` now has the `-` prefix, so a missing `/etc/family-linux` cannot stop it either. On an installed Debian system both folders exist before the services start, which is why the VM did not show it.
- **Two screen-time tests depended on the time of day.** CI ran at 04:27 UTC, inside the default bedtime, so the child was signed out instead of warned (locally it was afternoon). **Fix:** those tests allow the whole day.

**CI run on `f144eea`** failed again, for two other reasons. (a) The smoke test added a child with no password, which `family-ctl` now refuses (item 21); it now passes one on standard input. (b) The gateway started but could not import `family_linux`: CI installed the package editable from the checkout under `/home/runner` (mode 0750), and with `CapabilityBoundingSet=CAP_NET_ADMIN` root cannot read another user's folder. An installed system keeps the code in `/opt/family-linux/src`, readable by all, so this is CI only; the live job now installs the package normally instead of loosening the sandbox.

**Tests.** 338 passed, 5 skipped.

## Session 31: starter sites chosen per child, by age

**Request.** Ask whether the installer can pre-fill child-friendly sites. Answer: yes. Each child gets the starter sites for their age, and the installer asks for each child separately (the parent's answer: per child, with age-appropriate lists).

**Cause (why it was needed).** There was no choice. `WebFilterPolicy` put the same five sites (`*.wikipedia.org`, `*.khanacademy.org`, `*.scratch.mit.edu`, `*.nasa.gov`, `*.pbskids.org`) on every child, and nothing in the installer, `family-ctl user add` or the ISO build could change that.

**Fix.**

- `models.py`: `STARTER_SITES` holds one list per age tier. Young child: PBS Kids, Scratch, Khan Academy, NASA. Pre-teen: the old five. Teen: Wikipedia, Khan Academy, NASA, Britannica, Code.org. The names are plain (`pbskids.org`), so each covers the site and its subdomains; a `*.` entry would leave out the bare site. `WebFilterPolicy.for_tier(tier, starter_sites)` and `ChildAccount.create(..., starter_sites=True)` use them. Blocks are the same for every age.
- `installer/wizard.py`: the child step shows the tier's list and asks "Pre-fill these starter sites for this child? (y/n)", default yes, once per child. The non-interactive path takes `--no-starter-sites USERNAME` (repeatable), and an unknown name is an error. The pre-installation summary shows each child's count of allowed sites.
- `scripts/build-debian-iso.sh`: `NO_STARTER_SITES` (usernames separated by spaces) passes `--no-starter-sites` for each name.
- `cli/family_ctl.py`: `user add --no-starter-sites`.
- Children already on a system keep their current lists. The change applies when a child is added.

**Found while writing the parent guide (fixed in the guide).** `docs/web-filtering-guide.md` said `example.com` covers only that exact address. The code (`DomainRules._matches`) says a plain name covers the site and all its subdomains, and only `*.example.com` leaves out the bare address. The guide now says so. Its `family-ctl web remove` example did not work as written: the command matches the exact text in the list, so the entry had to be typed with its `*.`. The starter lists now use plain names, so the example is `pbskids.org`; children set up before this change keep their `*.` names, and the guide says to remove those with the `*.`.

**Review (Opus, medium effort, CLAUDE.md).** No serious defects. Changes made from it:

1. The starter lists store plain names. A `*.` entry did not allow the bare site (`pbskids.org` went through the family filter, not the allow list), so "always allowed" was false for the bare name. A regression test now checks, for all three tiers, that each starter site and its `www.` name are allowed.
2. The model comment said `*.example` covers the site and its subdomains. It does not; corrected.
3. The wizard's starter prompt falls back to the pre-teen list for an unknown tier, as `for_tier` does.
4. The parent guide's sentence about the blocked list was garbled. It now says the sites are always allowed, even if the family filter would block part of them.

Not changed: the review gave PR #9's merge date as 2026-11-02. That is its creation date, which `gh pr list` shows. `gh pr view 9` gives the merge as 2026-11-09. The `getattr` in `family_ctl.py` stays, so hand-built argument objects keep working.

**Checks.**

- `pytest -q` from the repository root: 344 passed, 5 skipped (338 passed before, plus 6 new tests: two for the tier lists and the declined list in `test_models.py`, one for `user add` in `test_cli.py`, three for the installer in `test_installer.py`). After the review: 347 passed, 5 skipped (the bare-name test runs once per tier).
- `bash -n scripts/build-debian-iso.sh`: parses.
- Not run: an ISO build or a VM install. The change touches only the policy values and the installer's questions. The preseed and the first-boot apply read the policy unchanged.

**Not done.** The Family Controls app's Add child dialog has no choice; children it adds get the starter sites for their tier. The lists are a first proposal for a parent to review (see the open items). No commit or push: the change is uncommitted on `debian-kde`.

## Session 32: the parent's HTML guide on the desktop

**Request.** Keep the bundled age lists (no online refresh). Provide an HTML guide in the parent's account, with a link to Google search results for finding age-appropriate sites.

**What it does.** `src/family_linux/parent_guide.py` renders one HTML page: a table of each child (age bracket, the sites allowed at installation, a search link), a Google search link for each age bracket, the steps to allow or block a site (Family Controls and the terminal), Website requests, and a short checklist before allowing a site. The lists come from `STARTER_SITES`, so the guide cannot drift from what the installer offers. The page has no scripts, no stylesheet or image from the internet, and dark-mode colours. The only web links are the three search links.

**Where it goes.**

- At build time, `--export-preseed` writes `family-linux-parent-guide.html` beside the preseed (the same way as the late-command script). `scripts/build-debian-iso.sh` copies it into the payload.
- The late command (step 5b) makes `/home/<parent>/Desktop` and installs the file there, owned by the parent. The parent's home is 0700, so children cannot read it.

**Decisions.**

- The guide is written at installation and not rewritten later, so it shows the sites each child started with. A later change in Family Controls is not reflected (open item 38).
- The search text is "safe educational websites for children under 10" and similar. Google's results are not checked by Family Linux. The guide says so and asks the parent to look at a site first.
- For an ISO install, children come from the build settings (`CHILD_SPECS`), so the guide reflects those.

**Checks.**

- `pytest -q`: 356 passed, 5 skipped (347 before, plus 9 new tests in `tests/test_parent_guide.py`: the lists per age, "none" for a declined child, one Google link per bracket, no scripts or outside loads, escaping of names, the late-command step, and the export writing the file).
- `bash -n scripts/build-debian-iso.sh`: parses.
- A sample page was rendered and read in full.

**Review of PR #10 (Opus, medium effort).** Nothing serious: the late-command lines are quoted and ordered correctly, the parent's home stays 0700, and every value in the page is escaped. Fixed from it:

1. **The guide named a button that does not exist.** It said "press Apply" (and the parent guide said "the tick"). The website boxes have an **Add** button (`kde_app/app.py`, `_rule_entry`), and Enter also works. Fixed in `parent_guide.py` and `docs/web-filtering-guide.md`.
2. **`--no-starter-sites` was ignored in the interactive wizard**, which asks its own question for each child. It is now an error unless the run is `--non-interactive` or `--export-preseed`.
3. **The guide showed a different name from the stored rule.** It stripped `*.`, so an older entry `*.pbskids.org` appeared as `pbskids.org`, which `web remove` does not match. The guide now shows each name as stored.
4. **Weak tests.** The search-link check passed when no links were found; it now requires the links. A new check looks at each child's own table row. The late-command check now matches the whole `install` line and the order mkdir, install, chown.
5. A comment on the `WebFilterPolicy` default (the pre-teen list), which only applies to a child loaded without a `web_filter` block.

Not changed: the review's point that the Desktop folder name can differ in another installer language (open item 39).
- Not run: an ISO build or a VM install (open item 37). Not reviewed by Opus (CLAUDE.md). Not committed.

## Session 32, CI on PR #10: the browser step could not find Chromium

**Symptom.** The `CI` run on PR #10 (run `44507507508`) failed in the `Live apply and verify` job (job `135502838717`), at the step "Measure real browser behaviour for a child". The failing line was `FAIL: child cannot load an allowed site`. Every other job passed, including both Python test matrices and the Debian container.

**Cause (from the job log).** The install step ran `sudo -E ... playwright install --with-deps chromium` with `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright` set in the step's environment. This runner's sudo printed "sudo: preserving the entire environment is not supported, '-E' is ignored", so the variable was dropped. Chromium went to root's default cache. The child's run then looked in `/opt/ms-playwright`, and Playwright's launch failed with "Executable doesn't exist". The browser check never ran, so `RESULT allowed: loaded` was never printed and the grep failed. The change in this PR is not involved: the child's policy and DNS log show the gateway behaving as before (`example.com` allowed through the lookup, `tiktok.com` blocked by parent rule).

**Fix.** `.github/workflows/ci.yml`, the install step: `sudo env PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright "$(which python)" -m playwright install ...`. This passes the path to the command directly, so it does not depend on `-E`. The other two `sudo -E env ...` lines (91 and 122) already pass their variables through `env` and are unaffected.

**Checks.** The workflow still parses as YAML (5 jobs). `pytest -q`: 358 passed, 5 skipped. The browser step is confirmed only by the next CI run on this PR.

**Result.** Run `44508391190` on `51bf0eb`: all eight CI jobs passed, including the live job. The `Debian install` workflow passed on `51bf0eb` (run `44508390932`) and on `7aaa3f1` (run `44508113391`).

**Note.** An earlier watch of this run reported success. That was wrong: the exit code it printed came from `tail`, not from `gh`. The run's own conclusion was `failure`.

## Session 33: README status after PR #10

**Request.** Update the README repository status for the merge of PR #10.

**Change.** Checked with `gh` and `git fetch` on 2026-11-19: `main` is at `3030b4c` (PR #10 merged, CI on that merge passed, run `44511609798`). No pull requests are open. `debian-kde` has no commits that are not on `main`. The status now says so. The earlier lines about an open PR #10 and the uncommitted parent guide are removed.

**Checks.** Documentation only; no code or test changes. Committed on the branch `docs/readme-status-pr10` from `main`, so it goes through its own pull request and CI.

## Session 34: Debian 13.8

**Request.** Look for updates needed after new Debian releases, then install 13.8 in a VM.

**Findings.** Debian 13.8 was released on 2026-11-21 (`dists/stable/Release`: Version 13.8, dated 2026-11-21). Forky (14) is not released. Nothing in the code needed to change:

- `build-debian-iso.sh` reads the image name from `SHA512SUMS` and found `debian-13.8.0-arm64-netinst.iso` and `debian-13.8.0-amd64-netinst.iso`. `SHA512SUMS` for both architectures verifies against `config/keys/debian-cd-signing.gpg` (key `DF9B9C49EAA9298432589D76DA87E80D6294BE9B`, unchanged). Both images match their checksums.
- The boot menus on the 13.8 images (amd64 `boot/grub/grub.cfg`, `isolinux/txt.cfg`, `gtk.cfg` and `isolinux.cfg`; arm64 `boot/grub/grub.cfg`) are byte-for-byte the same as the 13.7 fixtures in `tests/fixtures/`, so the fixtures were kept.
- All 22 names (the preseed's `PACKAGES` and `task-kde-desktop`) are in the trixie `main` index for amd64 and arm64.
- Versions in 13.8: Plasma 6.3.6, Python 3.13.5, kernel 6.12.117, AppArmor 4.1.0. Firefox ESR 153 has been in `trixie-security` since 2026-09-16, so the Session 30 and 32 VM checks already ran it. Chromium is at 156.

**VM check** (VirtualBox 7.2.20, Apple silicon; VM `FL 13.8 Test`, removed afterwards; the `Family Linux Appliance` VM untouched). The arm64 automated ISO was built from `main` to the scratch folder with `OUTPUT_DIR`, test passwords from the environment, one child (`pre_teen`), time zone Australia/Melbourne. Settings as in `build-virtualbox-vm.sh`, without the appliance power-off.

- The unattended install and the first boot took 12 minutes: "First-boot provisioning complete: 29 actions", no warnings in the serial log.
- SDDM listed "Kid" and "Family Administrator", session Plasma (Wayland). The child signed in to Plasma with the Family wallpaper. KDE's Welcome Center opened at the child's first sign-in (Alt+F4 closed it, which also showed the keystrokes were arriving). Ctrl+Alt+T and Alt+F2 did nothing for the child.
- The parent signed in; Ctrl+Alt+T opened Konsole; the parent guide's icon was on the desktop.
- From the parent's Konsole (output sent to the serial log with `sudo sh -c '... > /dev/ttyAMA0'`): `/etc/debian_version` 13.8; kernel `6.12.117+deb13-arm64`; firefox-esr `153.8.0esr-1~deb13u1`; `family-ctl verify`: all 24 checks PASS, "All baseline checks passed". `runuser -u kid -- pkcon -y install cowsay`: "Failed to obtain authentication", exit 7, not installed. `resolvectl dns`: global 185.228.168.168 and 185.228.169.168.
- `apt list --upgradable` showed nine security updates published after the image (krb5, zstd, shadow, kernel 6.12.118); unattended-upgrades is enabled and installs them.

**Tests.** 358 passed, 5 skipped. Documentation only; no code or test changes.

## Session 34 (continued): PR #12 merged; README status

**Request.** Commit the Session 34 documentation on a new branch, open a pull request, and merge it once CI passes; then a follow-up for the README status.

**Change.** `docs/debian-13.8` (from `main`) held the Session 34 commits `c60a2ad` and `b980685`. PR #12: all eight CI checks passed, merged on 2026-12-07 as `87d5a1b`; CI on the merge passed (run 47746654422). The README status now gives `main` at `87d5a1b` and no open pull requests. This update is on `docs/readme-status-pr12` and goes through its own pull request. PR #13 merged it on 2026-12-07 as `121afe6` (CI on the merge passed, run 47747458778). The merged branches `docs/readme-status-pr10`, `docs/debian-13.8` and `docs/readme-status-pr12` were then deleted locally and on GitHub, and the README branch list updated (branch `docs/readme-branches`).

**Checks.** Documentation only; no code or test changes.

## Session 35: Debian + KDE Plasma full review and prioritized fixes

**Request.** Review the rebuilt Debian 13 + KDE Plasma codebase (disregarding Ubuntu) into a priority list of improvements and fixes, then work through the list from P0 downwards.

**Fixes (P0 — security and correctness):**

1. **Closed `~/.local/share` rename bypass for `AppGuard` overrides.** Previously, a child owning `~/.local/share` could rename `applications/` aside to unmask hidden apps and remove `aa-exec` wrappers. `child_dirs.py` adds `ensure_root_owned()` and `overrides_locked()`; `app_guard.py` makes `~/.local/share/applications` root-owned before locking it; `child_startup.py` (`pam_main`) verifies and restores/re-locks `~/.local/share/applications` at every child sign-in (refusing sign-in if restore fails); `family-ctl verify` checks that each child's override folder is root-owned and immutable.
2. **Blocked DNS rebinding and loopback/LAN SSRF in the web gateway.** Previously, an allowed domain resolving to `127.0.0.1`, `::1`, or a LAN RFC1918/link-local address was added to the child's nftables allow set and relayed by the TLS proxy. `dns_gateway.py` adds `BLOCK_SINKHOLE_ADDRESSES` (`0.0.0.0`, `::`, `127.0.0.1`, `::1`) and `is_public_address()` (unwrapping IPv4-mapped IPv6 and requiring global, non-multicast addresses); `tls_proxy.py` `decide()` also refuses any non-public destination address.
3. **Fixed `backup restore` crash on full paths and backup label path traversal.** Previously, passing a full backup path to `family-ctl backup restore` passed the path with `/` into `create_backup(label=...)`, causing `FileNotFoundError`, and `with_suffix(".tmp")` could collide with dotted filenames. `config.py` adds `sanitize_backup_label()`, writes policy and backup files atomically at `0600` via `with_name(name + ".tmp")`, and `restore_backup()` re-serialises through `candidate.to_dict()` (stripping any legacy plaintext passwords).
4. **Fixed false installer failure when building an ISO with no wallpaper.** Previously, when `config/wallpaper/` had no image, the `for image in $PAYLOAD/wallpaper.*; do [ -f "$image" ] && install ...; done` loop exited non-zero on the unmatched glob and tripped `|| fail`. `provisioner/preseed.py` wraps the loop in a subshell `(for image in ...; do [ -f "$image" ] || continue; install ... || exit 1; done)`.
5. **Fixed `web block` leaving exact allow entries behind.** `cli/family_ctl.py` now removes matching entries from `allowed_domains` when blocking a domain and prints a `[WARNING]` to stderr if a broader allow rule still covers it.

**Fixes (P1 — hardening, concurrency, and KDE/screen-time UX):**

6. **Hardened the child AppArmor profile and surfaced load failures.** `security/apparmor.py` denies additional terminals (`yakuake`, `qterminal`, `ptyxis`), desktop/package launchers (`kioclient*`, `kde-open`, `krunner`, `plasmashell`, `pkcon`), and D-Bus calls (`org.kde.PlasmaShell` `evaluateScript`/`evaluateScriptWithResult`, `org.freedesktop.Application` `Activate`/`Open`/`ActivateAction`, `org.kde.KLauncher`), and records `last_load_error` when `apparmor_parser -r` fails so `provisioner/system.py` reports a warning instead of failing silently.
7. **Hardened `family-dnsd` and `tls_proxy` against resource exhaustion and parser edge cases.** `dns_gateway.py` switches `SIGHUP` to set a `threading.Event` and reload safely off-signal, bounds UDP/TCP concurrency with `ThreadPoolExecutor(max_workers=64)`, guards socket replies with `OSError`, and periodically prunes expired store entries. `tls_proxy.py` caps relay threads with `BoundedSemaphore(256)`, adds `prune()` to `_Store` and `LearnedNameAddresses`, reassembles fragmented multi-record TLS ClientHello messages (such as PQ hybrid keyshares), rejects duplicate conflicting HTTP `Host` headers (with bracketed IPv6 support), and rewrites HTTP/1.x port-80 requests to `Connection: close`.
8. **Expanded SafeSearch DNS coverage and locked Firefox policy preferences.** `dns_gateway.py` matches bare, `www.`, `images.`, and `encrypted.` Google domains and adds `bing.com`, `html.duckduckgo.com`, `lite.duckduckgo.com`, `start.duckduckgo.com`, and `music.youtube.com` to `SAFE_SEARCH_TARGETS`. `security/browser.py` and `config/firefox/policies.json` add `"DNSOverHTTPS": {"Enabled": false, "Locked": true}` and wrap Firefox `Preferences` entries as `{"Value": ..., "Status": "locked"}`.
9. **Added cross-process file locks, KDE app UX fixes, and screen-time/disable fixes.** `config.py` adds `file_lock()` (`fcntl.flock`) used by `SystemProvisioner.apply_policy()` and `RequestLog.flush()`/`clear_request()`. `kde_app/app.py` enforces `self.busy` across the toolbar and central widget, escapes `&` as `&&` in `QCheckBox` labels, asks confirmation before revoking an `APP_FAMILIES` suite (e.g. LibreOffice), and adds inline validation, duplicate-username checking, and a starter-sites checkbox to `AddChildDialog`. `kde_app/backend.py` accepts TLD wildcards (`*.adult`) in `normalise_domain()` and passes `--no-starter-sites` from `add_child()`. `screentime/daemon.py` clears warned thresholds when remaining time rises (after usage reset or limit increase) and tracks monotonic elapsed seconds (capped at `2 * interval` across suspend/resume); `screentime/gate.py` logs `SIGN_IN_REFUSED` and `SIGN_IN_CHECK_FAILED` to `AuditLogger`; `screentime/tracker.py` uses atomic `0600` temp-file writes; `screentime/service.py` adds `PrivateTmp`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, and `RestrictNamespaces`; `cli/family_ctl.py` `user disable` immediately terminates active sessions for that child.

**Fixes (P2/P3 — installer, hygiene, and performance):**

10. **Installer, preseed, adapter, hosts, audit, and startup hygiene.** `installer/wizard.py` clarifies Step 4 wording (`automatic partitioning`), checks duplicate child usernames on entry, applies `dns_provider` to children in advanced mode, and adds `--parent-pass-env` and `--child-specs-env`; `scripts/build-debian-iso.sh` uses those env-var flags so secrets stay out of `ps`. `provisioner/preseed.py` validates `self.policy.validate()` and rejects `\r`/`\n` in debconf fields. `security/adapter.py` creates atomic temp files with the target permission mode before `os.replace`. `security/dns_filter.py` strips trailing blank lines before writing the `/etc/hosts` block. `audit/logger.py` creates `audit.log` at `0600` and reads backwards in fixed chunks (`_iter_lines_reversed`) instead of loading the entire log into memory. `security/child_startup.py` sets aside non-empty regular startup files (e.g. `.profile.family-linux-disabled`) instead of deleting them (matching its docstring; symlinks are still unlinked). `config.py` reads the `security` section from `config/default-policy.yaml` in its fallback builder.

**Checks.**

- `pytest -q` from the repository root: **390 passed, 5 skipped** (358 passed before, plus 32 new tests across `test_audit.py`, `test_child_startup.py`, `test_cli.py`, `test_config.py`, `test_dns_gateway.py`, `test_installer.py`, `test_kde_app_backend.py`, `test_preseed.py`, `test_screentime.py`, `test_security.py`, and `test_tls_proxy.py`).
- `bash -n scripts/build-debian-iso.sh` and `python3 -m compileall -q src tests`: passed.
- Local `debian-kde` was fast-forwarded to `origin/main` (`ed2c081`) before committing and pushing. `gh` could not reach GitHub API in this session because of a host TLS certificate trust error (`x509: "api.github.com" certificate is not trusted`).
- Not run: an ISO build or a VM check.

## Open items, in priority order

1. Watch for the intermittent `cloudflare.com` failure in later runs; the repeat loads in CI will show it if it returns (Session 12).
2. Measure a real ECH site once one is found, to see what the real-ECH refusal costs.
3. Closed in Session 30: the web dashboard was removed; Family Controls has the requests page.
4. Session 30, partly done: interpreters and service starters are denied in the profile and D-Bus start calls are denied. Programs started outside the profile (the pinned panel launchers, item 23) are still unconfined.
5. Child login path: answered in Session 16 (a child signs in to GNOME with the `nologin` shell).
6. Extend the VM job to launch each approved app under the profile (only `/bin/true`, `env`, and `cat` have been exercised).
7. Check browser policy on Ubuntu snap builds and move the policy to where snaps read it, if different.
8. Add a pre-apply plan (dry-run diff) and consider rollback.
9. Session 30, done for the services: `family-policyd`, `family-dnsd` and `family-web-rules` are written and enabled by the apply. The console scripts are still wrappers in `config/bin`.
10. Partly done in Session 35: `restore_backup()` now re-serialises through `FamilyPolicy.to_dict()`, stripping legacy plaintext passwords on restore. Pre-existing old backup files on disk still need manual scrubbing if any remain.
11. Session 25, answered in Session 26: a child signs in to Plasma with the nologin shell.
12. Session 25, answered in Session 26: the wallpaper appears at first login; Alt+F2 and Ctrl+Alt+T are blocked for a child.
13. Session 25, partly answered in Session 26: the PackageKit rule refuses a child's install without authentication. Still to see: Discover's password prompt in the child's desktop.
14. Session 25, answered in Session 29 (it reads `/etc/firefox/policies/policies.json` first; all three copies are written): confirm Firefox ESR reads `/usr/lib/firefox-esr/distribution/policies.json` (`about:policies`). The file is in place.
15. Session 25, answered in Session 26: the late command now reports each failed step; the only failures were the `ufw` steps, now removed.
16. Session 25: find out why `smartmontools` fails to start in the VM.
17. Session 25, done in Session 26: Debian 13 container job and a QEMU install workflow. Neither has run yet.
18. Session 25, partly done in Session 26: the amd64 BIOS menu is patched. No amd64 install has run yet; the `Debian install` workflow will do one.
19. Session 25: item 7 above is obsolete: Debian uses firefox-esr, not a snap.
20. Session 26, answered: the rebuilt appliance (fix D, VMSVGA, serial port off as exported) shows SDDM with both accounts.
23. Session 26: the child's panel has a pinned System Settings launcher (Plasma's default panel). The menu override hides System Settings from the menu; check whether the pinned launcher still opens it, and remove it from children's panels if so.
21. Session 26: the parent's DNS also lists the router's server (from DHCP) beside the family servers. Children are unaffected (their DNS goes through the gateway). Decide whether the parent should use only the family servers.
22. Session 26, answered: on the rebuilt appliance `lsattr` shows `i` on `~child/.profile`, `~child/.config/autostart`, `~child/.config/plasma-workspace/env` and `~child/.local/share/applications`, and `family-ctl verify` reports "All baseline checks passed".
24. Session 27: Firefox's background services (`firefox.settings.services.mozilla.com`, which carries Firefox's security blocklists, and `location.services.mozilla.com`) show up as website requests for the parent. Decide whether to allow the Mozilla update and security services for children by default and leave them out of the requests list.
25. Session 27, answered: on a fresh import of the rebuilt appliance (first boot: 26 actions, no warnings), Family Controls opened from the launcher and loaded after the polkit prompt; Firefox opened for the child from the launcher; `example.com` and Firefox's privacy page on mozilla.org loaded.
26. Session 28: Chrome lets a child sign in to a Google account and sync. Decide whether to turn sign-in off for children (`BrowserSignin: 0`, `SyncDisabled`).
27. Session 28, partly answered in Session 29 (Chromium checked): check the Brave and Edge settings in each browser's policy page, as was done for Chrome.
28. Session 29, decided: browsers Family Linux cannot manage (Falkon, Konqueror) can still be set to use a proxy on a port other than 80 and 443, which the child's nftables rules accept. The user chose not to limit children's ports; the parent guide has a disclaimer for the two browsers instead.
29. Session 29: the profile changes (`rix`, `deny /usr/** w`, `mediate_deleted`) were checked by editing the VM's installed profile. Rebuild the appliance and check Chromium and Falkon again from a fresh install.
30. Session 30: disk encryption (LUKS) is not offered. The parent guide now tells parents to set a firmware password and turn off booting from USB ("Keep the computer itself locked"). The GRUB password stays the parent's install password after the parent changes theirs; decide whether a password change should update it.
31. Done in Session 35: the apply writes `/etc/logrotate.d/family-linux` (weekly, 52 kept), `AuditLogger` creates `audit.log` at `0600`, and `get_records()` now reads backwards in chunks instead of loading the whole file into memory.
32. Session 30: check the clean sign-out of a child on a build with `--print-reply`, the D-Bus denials (whether dbus-daemon enforces them on Debian 13), SafeSearch answers in Firefox, and loopback isolation with two children, in a VM.
33. Session 30: the ISOs in `dist/` predate Sessions 29 and 30. Rebuild them with your own passwords.
34. Session 31: the starter lists in `models.py` (`STARTER_SITES`) are a first proposal. The parent should review them, in particular Wikipedia (not on the under-10 list), Britannica and Code.org (teen only). Changing a list means editing the code and the parent guide's table together.
35. Done in Session 35: the Family Controls app's Add child dialog now has a starter-sites checkbox (default checked) wired to `family-ctl user add --no-starter-sites`.
36. Session 31: the change is committed and pushed as `c2ef96c` on `debian-kde`. It has no CI run until a pull request into `main` is open.
37. Session 32, partly answered in Session 34 (the guide's icon is on the parent's desktop): check in a VM that the guide appears on the parent's desktop, opens in the browser, has its Google links working, and that a child cannot open `/home/<parent>/Desktop/family-linux-parent-guide.html` (the parent's home is 0700).
38. Session 32: the guide is a snapshot at installation. Starter-site changes made later are not reflected in it. Decide whether `family-ctl` should rewrite it.
39. Session 32: the guide and the late command use `~/Desktop`. In another installer language, Debian's xdg-user-dirs can name the desktop folder differently, and then Plasma would not show the guide. Read the folder from `xdg-user-dir DESKTOP` at first boot, or check the language case in a VM.
40. Session 35: verify the new AppArmor D-Bus/launcher denials, `family-ctl verify` app-override ownership/immutability check, and expanded Firefox locked preferences on a live Debian 13 VM, and consider adding `ruff` and `mypy` static checks to `.github/workflows/ci.yml`.
