# 0001 Rackhand architecture and v0.1: Run Log

Result words: OK, degraded, failed (no symbols, per the maintainers' rules).

## Run 1: 2026-11-19
- **Started by:** Owen Ravelo ("start running ... don't stop until it's done and be sure to test along the way")
- **Branch:** `design/0001-architecture` (feature branch; continued without asking) - **Starting commit:** `3119d36`
- **Scope:** all steps, T01 to T99 and L1 to L9
- **Stop points:** none (plan)

### Preflight
| Requirement | Check | Result | Notes |
| --- | --- | --- | --- |
| Plan and design approved | headers of `plan.md` and `design.md` | OK | plan approved 2026-11-18 (Owen), design approved 2026-11-18 |
| Branch | `git branch --show-current` | OK | `design/0001-architecture`; default branch `main` |
| Working tree | `git status --short` | OK | clean at start (local-only `HANDOFF.local.md` is excluded) |
| Push access | `git push --dry-run` | OK | pushes to `origin` |
| PR tooling | `gh auth status` | OK | `repo` and `workflow` scopes |
| WSL Ubuntu 22.04 | `uname -r`, `/etc/os-release` | OK | WSL2 kernel 6.18, Ubuntu 22.04.5 |
| System packages | `dpkg -s ...` | OK | installed by the owner 2026-11-18 |
| `/dev/kvm` | QEMU `-accel kvm`, `info kvm` | OK | `kvm support: enabled`; user in group `kvm` |
| Docker Engine | `docker info`, `docker run --rm hello-world`, privileged container | OK | 29.10.0, cgroup v2 |
| Rust stable | `rustc --version` | OK | installed by the run: 1.100.0, pinned in `rust-toolchain.toml` (T01) |
| Rust targets | `rustup target list --installed` | OK | musl x86_64 and aarch64, `x86_64-pc-windows-gnu` |
| Nightly with `rust-src` | `cargo +nightly --version` | OK | installed by the run |
| `bpf-linker` | `bpf-linker --version` | OK | 0.13.0; `cargo install` needs a system libLLVM matching rustc's LLVM 23 (Ubuntu has 14), so the project's static release binary is used instead |
| `cargo-nextest`, `cargo-deny`, `cargo-audit`, `cargo-zigbuild` | `--version` | OK | installed by the run |
| `vmtest`, `zig`, `actionlint`, `pwsh` with Pester 5 | `--version` | see timeline | installed by the run after T01 started |
| `CARGO_TARGET_DIR` | in `~/.profile` | OK | `~/.cache/rackhand-target` (Linux filesystem) |
| Disk | `df -h` | OK | 946 GB free in WSL |
| Baseline | build and tests | OK | empty repository: no code or tests before T01 |

No preflight problems needed the owner. The user-level tools were installed by the run, as the plan allows; that ran in
the background while T01 was written, since T01 needs only Rust.

### Timeline
| Time | Event |
| --- | --- |
| 2026-11-19 | Preflight; user-level toolchain installed |
| 2026-11-19 | T01 started; `arch::` tests failed first (27 compile errors: `Model`, `check`, `load` and the rest missing) |
| 2026-11-19 | T01 done: 5 passed; `arch-check` no violations; build, fmt and clippy clean. Commit `0049131` |
| 2026-11-19 | T02 started; tests failed first (compile errors). Kernels built from pinned tarballs in a container (D3); vmtest needed a container-built rootfs and a clean PATH (D4) |
| 2026-11-19 | T02 done: every tier exits 0 with its smoke test (eBPF on 5.10.274, 6.1.192, 6.17.13). Commit `d782953` |
| 2026-11-19 | T03 done: 6 guard tests, actionlint clean, 6 fixtures as expected (D6, D7). Commit `772eb83` |
| 2026-11-19 | T04: the push ran both workflows with every job skipped (no runner variables). Runner listing needs org admin. T04 `unverified (MV1)`; tiers run in WSL until the owner sets up the profiles |
| 2026-11-19 | L1 started (lab tests failed first: unresolved `config` and `images`). First bring-up failed on Debian 12: its cloud-init 22.4 needs `ds=nocloud-net` for an HTTP seed; fixed, bring-up restarted |
| 2026-11-19 | T05 recorder started on the WSL host at 06:28 UTC for 24 hours; T06 measuring for 30 minutes in a VM; owner asked for the T13 sign-in and the T14 TrueNAS key (OWNER-ACTIONS.local.md) |
| 2026-11-19 | T07 done: git2 chosen (gix can't push). Design 5.3 and 17 updated |
| 2026-11-19 | T08 done: relay admission, server-wide rate and priority work; per-key rate and daily quota not possible (owner decision pending, T82). T09 done: path detection works; masquerade-to-masquerade never goes direct (D9) |
| 2026-11-19 | L1 bring-up fixes: Alpine `lab` account unlocked for sshd; Proxmox phase 1 static DNS and grub preseed; cloud-init disabled before the first reboot; static uplink (no dhclient for ifupdown2). The pve9 node runs kernel 7.0.14, so the eBPF tier's third kernel moved from 6.17 to 7.0 (D5) |
| 2026-11-19 | T10: eBPF capture works on 5.10, 6.1 and 7.0; an MIT-only license is refused (GPL-only helper); LXC part waits for the lab. T11 and T06 re-running (S6's first run was invalid: VM loopback down). T15 done |
| 2026-11-19 | D10: M1 started while T05 (24 h recording), T06, T10 to T14 finish; each M1 step still waits for the spikes in its own Depends on |
| 2026-11-19 | T16 to T18, T20, T21, T23, T24 done (wire format, Net, Store, Audit, Vault, probe buffer, Bus); evidence in plan.md. T24's first commit `208b422` had a clippy error (the exit status was read from the wrong shell); fixed in `95604f1` and the fast tier is now checked by its own output |
| 2026-11-19 | T28 done (`635b7cd`): the worked-example test was corrected before implementing (D19) |
| 2026-11-19 | T29 done (`f4f3b6f`); T30 done (`d3ed31a`, D16: peer down no earlier than silent); T31 done (`0f1aac6`, D17: baseline clock, clearing and freezing) |
| 2026-11-19 | T34 done (`a6c98ae`): jiff with its bundled timezone database; D18 sets the window text and restart rules |
| 2026-11-19 | L1 live run: 5 of 6 passed. pve9's container template was arm64 (`sort -V` put it last), and guest traffic was blackholed because QEMU's multicast socket NIC hands frames back to their sender, so the bridge learned guest MACs on the uplink. Fixed: amd64 template, learning off on the uplink port, and base images re-provision when their inputs change (`5fda043`). Re-provisioning and re-running |
| 2026-11-19 | L1 done: the hub base failed to answer SSH once during re-provisioning (no banner; booted cleanly) and passed on the re-run; live lab 7 of 7 passed, both nodes with nested KVM. T35 done: join contract 9 passed and the hashed-token test 1 passed (D20 rate-limit key for relayed callers, for the owner; D21) |
| 2026-11-19 | T10 done: LXC attribution on pve9 works (`/lxc/100/`); report `spikes/s1.md`; the eBPF licence (MIT is refused) waits for the owner before T68 |
| 2026-11-19 | T11 done: journal-only auth events read on Debian 12 and Ubuntu 24.04; `mem.available_*` counts the ZFS ARC above `c_min` (design 7.4.2 and 17); report `spikes/s11.md` |
| 2026-11-19 | T50 done: runbook and playbook model, command templates and `rackhand hub runbook check` (D23) |
| 2026-11-19 | T54 done: policy decisions, exec step-up patterns, quarantine exclusions and approvals (D24) |
| 2026-11-19 | T12 done: the 7.8.6 role confirmed on PVE 8 and 9; guest rules need the datacenter firewall and the device flag; no conntrack flush in the API (owner decision before T72); report `spikes/s4.md` |
| 2026-11-19 | Review fixes: T50 anchored patterns could be escaped; T54 step-up patterns now match at any word position; T35 admission checked after reload; S4 upgrade wording; S11 also defines `mem.used_*` as total minus available. Open before L3: `lab reset` keeps `extra.qcow2` (the ZFS pool), so it must become an overlay too |
| 2026-11-19 | T36 done: dashboard foundation over HTTPS (ring only), one route table with the first-run gate, permissions and CSRF; first run with setup code, password and TOTP in one write; htmx 2.0.11 and uPlot 1.6.32 vendored from npm with integrity checked (D25: settings as library `config` items, for the owner) |
| 2026-11-19 | T37 done: password and single-use TOTP sign-in, step-up, sessions with idle and absolute limits, limits per source, account and known device, trusted proxies (D26) |
| 2026-11-19 | T22 done: Linux collectors from /proc and /sys with fixtures captured from the lab; `collect --once --json` on the real system found always-full image filesystems, now excluded (D27, for the owner) |
| 2026-11-19 | T51 done: command wrapper and signed command lists, checked behind sudo in a container; the join half of the first-list test moves to T44 (D28) |
| 2026-11-19 | T52 done: detached steps under systemd and OpenRC survive a dropped session; `run receive` with resume and a BLAKE3 check (D29) |
| 2026-11-19 | T53 done: SSH system with russh on ring, POSIX quoting, host key pinning with admin step-up acceptance, 1 MiB output caps; checked against OpenSSH in a container (D30) |
| 2026-11-19 | T56 done: library revisions and drafts, pre-push secret scan, debounced git mirror with git2 checked against a git server, restore-library (D31) |
| 2026-11-19 | Review fixes before T55: the wrapper anchors list regexes itself; job-supervise runs once; fixed wrapper path; step ids match the wrapper format; host key acceptance bound to the shown fingerprint. Noted for T41: mirror on top of the remote branch after a lost work tree, settings changes through the mirror, mirror host key pinning, receive root ownership, setup-code guessing, series-cap ordering |
| 2026-11-19 | T55 done: Actions runs one job per machine (a waiter ends `machine_busy` after 60 s), records each step before it runs, enforces timeouts and publishes `JobFinished`; the Executor runs plain and detached `ssh` steps and assistant `exec` against sshd and the wrapper in a container. Other step kinds wait for their systems (D32); a timed-out plain step is stopped with `timeout` on the machine (D33, design gap pending) |
| 2026-11-19 | T38 part 1: users, roles and devices on the settings page (the last enabled admin is kept by the store); a revoked device's next connection is closed with `0x13`. `collect::once_json_prints_one_sample_set` failed once under load and passed in 4 reruns; carried into T42 as a monotonic-interval test |
| 2026-11-19 | T38 part 2: passkeys with webauthn-rs, offered only with a passkey configuration (trusted certificate); a passkey replaces the code at sign-in and step-up |
| 2026-11-19 | T38 done: OIDC sign-in with PKCE and ring-checked ID tokens (D34: not `openidconnect`, whose `rsa` dependency fails `cargo deny`); OIDC accounts are created by an admin with a TOTP issued (D35, design gap pending) |
| 2026-11-19 | T63 done: the 19 diagnostics of 7.8.3 as built-in templates with limits in their patterns, site and check bindings, 256 KB output, untrusted wrapping; all run read-only against a systemd machine (D36: Windows forms come with T90) |
| 2026-11-19 | T74 done: MCP over `rackhand/mcp/1` with the auth line, personal keys bound to devices and job tokens bound to operators, the 12 read tools, untrusted output, 60 calls a minute and an audit row per call (D37: no rmcp in the hub, pending) |
| 2026-11-19 | T75 done: `run_diagnostic`, `exec` and `run_runbook` go through `decide()` with approvals bound to caller, call and revision and used once; scope, playbook tools, quarantine and monitor rules on every call; drafts, notes and `finish_job` (D38) |
| 2026-11-19 | T75 review fixes: callers checked on every MCP request, failed quarantines refused, quarantine runbooks judged as quarantine, MCP approvals audited, the lower autonomy level used, approvals spent only once the machine is held |
| 2026-11-19 | T58 done: approvals with every bound field and step-up for high risk, job runs with steps and output, library revisions with diffs, validation errors and drafts, patching with policy and window editing as revisions of `config/policies.toml` (D39) |
| 2026-11-19 | T76 done: Assist offers assistant jobs to operators in order with tokens bound to the accepting one, declines and no operator end the job for a person, transcripts up to 5 MB, the daily cap, reattachment after a restart and Resume after a deadline (D40) |
| 2026-11-19 | Lab: the Proxmox nodes' extra disk is an overlay `lab reset` replaces (open since the review before T55); file copies retry after a node's reboot; both nodes provisioned again; live `lab` milestone 7 of 7 |
| 2026-11-20 | T05: S8 analysed on 24 h from the WSL host. Plain Gorilla projects 4.23 GB per 50 machines; the best encoding measured (integer values, samples stamped with their tick) 2.52 GB with G1 retention, 1.88 GB with tier 1 kept 14 days. Over the 2 GB budget, so T05 is blocked on the owner's trade-off (7.4.1); D41. T19 and everything after it wait |
| 2026-11-20 | T05 review: the first integer coder handled large values badly and the row cost was assumed; with an adaptive coder and the row cost measured, the best options project 1.76 to 1.82 GB but each changes chunk sizes, retention or the budget. Design 17 finding added; T05 stays blocked on the owner |
| 2026-11-20 | Owner decisions: S8 tier 2 kept 1 year with integer chunk encoding (D109), S2 one rate per relay (D110), S1 eBPF crate GPL-2.0 OR MIT (D111), S4 conntrack flushed through the hypervisor's enrollment (D112); design updated with change-log rows. T05 done (fixture kept for T19, spike deleted); T19 re-planned for D109 (D42). T08, T10 and T12 no longer pending |
| 2026-11-20 | T19 done: `rackhand-store::series` (codec with three integer coders and f64 Gorilla, per-metric steps, tick snapping, chunk rows by the 120-point and tier 0 hour rules, range queries); 11 tests seen failing first, then passing; the T05 sample within 3% of the spike's figures; fast 252 passed |
| 2026-11-20 | T25 done: Ingest stages and commits before acking, compacts per machine (with backfill rows and dirty ranges), keeps a 35-minute window, corrects clocks by the median offset, limits replay and staging, guards low disk and keeps the latest facts; 12 ingest tests and the carried MCP facts test seen failing first, then passing; fast 265 passed; D43 |
| 2026-11-20 | T26 done: the probe's link and the hub's probe server pass the 13-test `rackhand/probe/1` contract over real endpoints (seen failing first; the run found and fixed an overflow in Ingest's unknown-labels limit); fast 278 passed; D44 |
| 2026-11-20 | T27 done: tier 1 and tier 2 rollups (minute ones from the recent window), dirty ranges recomputed, retention in 10 000-row batches with pauses and a rule registry covering every table; 7 store tests, the window rollup test and the carried `get_vitals` test seen failing first, then passing; fast 287 passed; D45 |
| 2026-11-20 | T32 done: Incidents opens, updates, reopens and resolves condition incidents from the recent window, merges event incidents, honours silences and acknowledgements and reconciles finished jobs; detect's severity can now fall; 10 incident tests and a detect test seen failing first, then passing; fast 298 passed; D46 |
| 2026-11-20 | T33 done: Discord and SMTP callouts with grouping, re-sends, resolutions, retries and `notifier_failed`; the runbook `notify` step goes through Notify; 9 notify tests and the carried IT test seen failing first, then passing (the run found and fixed a lock held across sends); fast 307 passed; D47 |
| 2026-11-20 | Review after T33: fixed dirty marking in compaction, incidents resolving after a restart and SMTP header injection (each with a test seen failing first); added T32b for the rules no step wired; carried restart state and probe events into T41 and T67; deny, audit and it (22 passed) green; fast 310 passed; D48 |
| 2026-11-20 | T32b done: Incidents now evaluates disk-fill and memory-growth forecasts, baselines, machine silence (info only when expected offline) and the counted rules for services, restarts and security updates; 8 tests seen failing first, then passing; fast 318 passed; D49 |
| 2026-11-20 | T39 done: overview health and incidents, machine, site, incidents, audit and notifier pages, vitals through the recent window and chunks; 7 tests seen failing first, then passing; fast 325 passed; D50 |
| 2026-11-20 | T40 done: `/metrics` behind the `metrics_token` bearer token with every series' latest value and the hub internals; 4 tests seen failing first, then passing; fast 329 passed; D51 |
| 2026-11-20 | T41 in progress: T41a (`hub init`, `hub run`, `hub detect replay`, the unit file) done; the unit's checks pass by hand on the lab's Debian 12 hub and move to the live tier (systemd in Docker can't pass a credential to a service user); carried-in wiring done for the disk gate, MCP observations, notifiers from config, and Notify's and Ingest's state across restarts; fast 337 passed; D52 |
| 2026-11-20 | T41 carried-in: first-run setup codes rate-limited per source, the series cap keeps network and disk I/O, dashboard decisions published on the Bus, the probe directory over the machines table end to end, and the minute and hour ticks; fast 342 passed. Left in T41: the git mirror tests, join and host-key events, the file-receive root check |
| 2026-11-20 | T41 done: the git mirror builds on the remote after a lost work tree and pins its host key, settings and policy edits reach it, received files need root-owned directories, `hub run` routes joins (managed setup from the hub's keys and node key, D53) and turns host key and mirror alerts into events; IT 7 passed, fast 346 passed, local smoke ok |
| 2026-11-20 | T42a: the probe daemon (`rackhand-probe run`): collection on its own task, live reports beside a replay task, reconnect backoff, `probe.state`, exit 3 on revoke, hourly retry on `0x12`, a new epoch's label sets defined again, monotonic rate intervals; fast 356 passed; D54. Containers carried to T43, `probe_check` to T46 (owner question) |
| 2026-11-21 | T42 done: the probe daemon against a real hub in containers (vitals in 15 s, a 10-minute outage refilled in 93 s, silence at 60 s, the 1 MB buffer's gap event) and the disk-rule callouts in process; probe settings in `config/hub.toml`; `wait_report` steps through Ingest; D55. All 6 passed: vitals on /metrics after 15 s; the outage refilled 93 s after the restart; silence at 60 s; the 1 MB buffer filled during the outage and the hub recorded probe.data_gap for the dropped range, holding none of it; the disk rule's critical 4.3 minutes into 96% (Discord and STARTTLS mail), the resolution 30 s after 70%, and a warning callout within 6 minutes of the warning opening (warnings join the site's 5-minute group; a severity that falls sends nothing, 7.6) |
| 2026-11-21 | T13 done (spike S5): the runner's flags, with `--strict-mcp-config` required and `--tools ""`; the owner's spike sign-in removed; D56 |
| 2026-11-21 | T43 done: the root helper (`rackhand-probe helper`, its unit): socket for the probe user only, version match with one `helper_version_mismatch`, package lists at nice 19 and idle I/O every 6 hours, the 7.3.3 layout enforced at start, container states from the engine socket; the probe reports containers and updates; a protocol gap fixed (unknown fields on unit requests); fast 370 passed; D57. 33 of 34 passed; probe_hub::outage_backfills_and_live_stays_fresh missed its 15 minutes while the tier ran its other containers beside it, and passed alone with the helper running (filled 76 s after the restart). The tests that time a real hub and probe now run one at a time (a nextest test group, .config/nextest.toml); the tier is rerun as T44's regression |
| 2026-11-21 | T14 done (spike S9): TrueNAS 25.04 answers the driver's reads over REST and JSON-RPC; the driver uses JSON-RPC at `/api/current`; redacted recordings kept as the AC11 simulator data; the owner revokes the key |
| 2026-11-21 | T44 done: `rackhand-release` and `rackhand-verify` (two pinned keys, test keys behind a feature), `rackhand-probe enroll`, `packaging/install.sh` (systemd and OpenRC), the OpenRC scripts; install tests on Debian and Alpine; the hub's SSH test and the offline variant moved to T49; D58. 45 tests: 43 passed on the first run; the two failures were races in the tests under the tier's parallel load: probe_hub::stopped_probe_opens_silent_warning_at_60s measured 60 s from the probe's stop rather than its last report (it fired 54.6 s after the stop, correctly 60 s after the last report; now measured from the last report), and executor::ssh_cut_during_detached_step_recovers cut SSH after a fixed 2 s, before a loaded host had started the step (now it waits for the step's process). Both pass alone and the executor group passes together (8 passed) |
| 2026-11-21 | T45 done: encrypted backups (2 kept) and `hub backup`/`hub restore` restoring the node key, the daily self-watch (quick_check with the hold mode, the binary against the signed manifest, config files, the audit chain), the nightly schedule; a probe reconnects to a restored hub without re-enrolling; D59. 45 tests: 43 passed on the first run; the two failures were races in the tests under the tier's parallel load: probe_hub::stopped_probe_opens_silent_warning_at_60s measured 60 s from the probe's stop rather than its last report (it fired 54.6 s after the stop, correctly 60 s after the last report; now measured from the last report), and executor::ssh_cut_during_detached_step_recovers cut SSH after a fixed 2 s, before a loaded host had started the step (now it waits for the step's process). Both pass alone and the executor group passes together (8 passed) |
| 2026-11-21 | T39b done: Settings: Notifiers adds or replaces a Discord or SMTP notifier with its secret in the Vault (D60); applying without a restart carried into T98. exit 0; fast 390 passed, 1 skipped; no violations |
| 2026-11-21 | L2: `rackhand hub metrics-token` (D61), seen failing first; fast 390 passed |
| 2026-11-21 | L2: the live m1 tests, their fixtures and `lab deploy --restore` written (D62); seen failing without a hub: 9 of 10 failed: the 8 needing the dashboard at the sign-in form or the health check (no hub answers), the 2 carried from T41 at their SSH commands; `tampered_probe_stops_the_install` passed, since it needs only the release files and install.sh (T44), and was seen failing with the byte flip removed (the install got past verification), then passed after `lab reset hub`. The m1 tier now has 10 tests, not 8: the 8 listed and the 2 carried from T41 |
| 2026-11-21 | L2 pass 1: 2 of 10 passed (the master-key check and the tampered install); target's install failed: the join's answer never arrived (`read error: connection lost`), which left target registered without a config, and every test that needed it failed waiting for it; the first sign-in failed, first run answered 303 once done, and the hub and probe wrote no logs at all. Fixed: JSON logs for the hub and probe (D63); QUIC without segmentation offload, which lost the join's answer on the lab's NICs (D64); the sign-in helper retries the whole sign-in; the first-run check accepts the redirect once first run is done; lab builds are release builds |
| 2026-11-21 | L2 passes 2 and 3: 3 of 10 passed: target installed and reported (vitals 17.6 s, services 1.1 s, updates 17.7 s after the install command finished); the cut test passed; the backup test failed on its ownership check (`/var/lib/rackhand/backups` root's, mode 700, after `sudo rackhand hub backup`); the reboot test's transient timer fired 9 s late, so the old system still answered and the test ran into the shutdown, and the tests after it found no hub; then 8 of 10 passed: backup and restore (target reported to the restored hub, probe.toml unchanged), the cut (live 11 s after the heal, the hole filled 12 s after it, live lag at most 10 s during the replay), a critical callout 74 s after the unit failed and the resolution 15 s after it ran again; the reboot test failed (the open critical incident resolved after the restart) and the pause test found no silence warning within 150 s, the hub having just restarted (E44's 3 minutes). Pass 4, on reset machines: 8 of 10 again (install: vitals 17.5 s, services 1.1 s, updates 17.5 s; the cut: live 13 s after the heal, filled 13 s after it, lag at most 6 s); the incident now resolved at the hub's first evaluation, before target reported; the pause test's checks passed (silence warning 71 s after the pause, cleared 62 s after the resume, the clock 67 s behind and set) and it failed only on the reboot test's leftover incident. Fixed: open counted incidents across a restart (D65), backup ownership (D66), the reboot and pause tests (D67) |
| 2026-11-21 | L2 done: the m1 live tier 10 of 10 on the lab (pass 5), xtask lab 9 of 9, the lab regression 7 of 7, fast 396; the MV12 page walk waits for the owner (the in-app browser refuses the hub's self-signed certificate) (D68) |
| 2026-11-21 | After L2: an open silence incident no longer resolves in the start grace after a restart (D69); the container-restarts case carried into T98 |
| 2026-11-21 | T46a done: the ICMP, TCP, HTTP(S), DNS and TLS-expiry drivers behind `Driver`; T46 split in three (D70) |
| 2026-11-21 | T46b done: the hub runs `config/checks.toml` at each check's interval, stores results and series, and opens check-failing and certificate incidents from what is stored (D71); AC10 passes in the integration tier |
| 2026-11-21 | T46c done: `verify` and `api` steps run by Checks (D72) |
| 2026-11-21 | T46d done: `probe_check` steps run on the probe over stream 0 (D73); next the integration tier for T46 as a whole |
| 2026-11-21 | T46 regression: two tier runs at 46 of 47; a lost `job-start` answer failed a running detached step (D74), reproduced 2 of 16 and fixed (16 of 16); the other failure didn't reproduce and is instrumented |
| 2026-11-21 | T46 done: the integration tier 47 of 47 at 1f55869, after the lost-start fix (D74) and containers waiting out their boot (D75) |
| 2026-11-21 | T47 done: the Proxmox driver against answers recorded from the lab's PVE 8 and 9 nodes, and snapshot and rollback steps through it (D76); a T42 daemon test timed out once under the fast tier's load and passed on 20 more runs |
| 2026-11-21 | T48 done: TrueNAS (JSON-RPC, REST fallback), Redfish and SNMP v2c and v3 authPriv drivers against their simulators (D77); the form-added integration test moves into T49 |
| 2026-11-21 | T49a done: guest binding proposed by MAC, confirmed by an admin after a step-up, a mismatch warned once (D78) |
| 2026-11-21 | T49b done: the Add page's install commands per OS, access and mode with an offline variant, and device, operator and peer invites (D79) |
| 2026-11-21 | T49c done: appliance forms per driver, the certificate accepted before any credential is sent, credentials only in the Vault, a Proxmox API attached to its host (D80) |
| 2026-11-21 | T49d done: agentless machines polled every 60 s with the Vault's settings, silent after 2 failed polls and critical after 5; a Proxmox host with an API still silent by its probe (D81) |
| 2026-11-21 | T49e done: the probe reports its MACs, Proxmox polls give each guest's configured MACs, and guest binding judges whichever arrives (D82) |
| 2026-11-21 | T49f done: the hub serves its release files and the offline variant installs from them (D83). Found: `ci win` fails (mingw link in `iroh-relay`, Unix-only modes in `rackhand-net`), left for T89, which owns that tier |
| 2026-11-21 | T49g part 1: the machine's address at join and the hub's SSH test after a managed machine's report, with unit and wiring tests; the Add page list and the integration test follow |
| 2026-11-21 | T49g done: the machine's address at join, the hub's SSH test after a managed machine's report, and the Add page's recently added machines (D84, owner to confirm the enroll-at-join lifecycle) |
| 2026-11-21 | T49h done, and with it T49: Proxmox, TrueNAS, Redfish and SNMP simulators added through the Add page's forms report their readings and are silent (warning) after 2 failed polls |
| 2026-11-21 | L3 done: M2 live 7 passed on a fresh deploy, M1 regression 10 passed; fixed on the way: config files on the Library page (D86, owner to confirm), no false mirror warning, Alpine offline install with wget, the lab's agentless snmpd and target without unattended upgrades (D87). The M2 page walk waits for the owner (self-signed certificate in the pane, as MV12) |
| 2026-11-21 | T57 done: incidents route to the most specific runbook through StartJob, with level 0, 1 and 2 behaviour, the 10-minute clear wait and 2 automatic starts per 24 hours (D88, owner to confirm `targets.machines`) |
| 2026-11-21 | T59a done: patch window selection (D89 splits T59 in five parts) |
| 2026-11-21 | T59b done: the patch precheck and the rollback rules and defaults, as pure decisions the patch steps use |
| 2026-11-21 | Owner review: the filled gaps confirmed; D84 reversed (pending until the SSH test passes), HTTPS check fingerprints, untrusted reported text, assistant exec timeout, Debian full updates only; recorded in the design change log |
| 2026-11-21 | D90: a managed machine stays pending until the hub's SSH test passes (owner); the integration tier found the probe directory dropping a pending machine's reports, fixed |
| 2026-11-21 | D91: HTTPS check fingerprints, machine-reported text untrusted in MCP, assistant exec stopped at its timeout (owner B1, B3, B4) |
| 2026-11-21 | T59c1 done: built-in patch-debian and patch-alpine, seeded into the Library, and the patch verify names (D92) |
| 2026-11-21 | T59c2 done: patch snapshots judged, named and kept to 3 (D93) |
| 2026-11-21 | Correction: design rows the owner hadn't been shown were marked confirmed; they are `owner to confirm` again |
| 2026-11-21 | Integration tier: 49 of 51; the SSH test now retries while a machine reports (D94), and two tests fixed; the tier runs again |
| 2026-11-21 | T59c3's window driver done, not switched on until the reboot step exists (D95) |
| 2026-11-21 | Integration tier rerun: 48 of 51; the silence test's staging race fixed, the enrollment login count and the mirror's 60 s still open; the tier runs again with nothing else running |
| 2026-11-22 | Integration tier: 51 of 51 on c99d22f with nothing else running; the enrollment login count under load stays open |
| 2026-11-22 | T59d's reboot step done (D96); its facts aren't wired in the hub yet |
| 2026-11-22 | T59c3 done: `patch_failed` and the D45 rollback (D97) |
| 2026-11-22 | Integration tier 52 of 52 on 388c641; the reboot step wired in the hub, the window loop still off |
| 2026-11-22 | T59d done: patch integration tests with real apt; `apt-get update` didn't wait for its lock, fixed (D98) |
| 2026-11-22 | Environment blocker: WSL's clock runs 10% fast and is stepped back 4.5 s every 30 s; the integration tier failed 3 of 56 on 5dff0bd. Integration, live and timed work waits for a sound clock (owner: restart WSL) |
| 2026-11-22 | T59e built: silence suppression, the patching page, the window loop on in the hub (D99); not yet through the integration tier (clock) |
| 2026-11-22 | WSL restarted: its clock's rate is right again; its wall clock is still stepped, because the Windows host's clock is 5.22 s ahead (owner: set it) |
| 2026-11-22 | Host clock set by the owner. Integration tier 51 of 56 on ebdd86f: the 5 were a disk stall from unstripped binaries in the containers, not the clock; stripped (D100), full rerun next |
| 2026-11-22 | Integration tier 55 of 56 on da8df7a, no disk stall; the one left asked for 4 minutes where the design's 80% rule gives 3 min 45 s on a machine without history (D101) |
| 2026-11-22 | Owner: a rule's duration can be met by 80% of its samples on a machine without history (D101), confirmed; the design stays |
| 2026-11-22 | T59 done: integration tier 56 of 56 on 14520f2. T60 started |
| 2026-11-22 | T60a done: the Proxmox host and hub host runbooks; hypervisors patched last and never rebooted automatically (D102) |
| 2026-11-22 | At the owner's request: the test build (e3d843a) installed by hand on an LXC of theirs. The packaged unit runs in an unprivileged Debian 13 LXC; `/healthz` ok and first run reachable over the LAN; first run left to the owner |
| 2026-11-22 | Owner: first-run's usability problems and an overhaul of the dashboard go to a session of their own (branch of its own, records in `0002-dashboard-ui`); this run goes on with the plan |
| 2026-11-22 | T60b done: a hypervisor's reboot asked for with its guests listed, once per cluster and window (D103) |
| 2026-11-22 | T60c built: the reboot of the machine the hub runs on, 60 s out, and the job resumed at verify (D104); integration tier next |
| 2026-11-22 | T60 done: integration tier 58 of 58 on ac88ee9. T61 started |
| 2026-11-22 | T61a done: five more built-in runbooks (D105) |
| 2026-11-22 | T61b done: the helper applies signed key updates (D106) |
| 2026-11-22 | Owner agreed to a `hub` step kind. T61c1 done: `sudoers-refresh` (D107) |
| 2026-11-22 | T61 done: `keys-rotate`, `unenroll` and `rackhand-probe uninstall` (D108); its compose integration test moves to L4 (D109) |
| 2026-11-23 | Dashboard branch merged (fast tier 611 passed). T62 done: access-level changes by a one-time command, the store's level guard, the hypervisor guard (D110 to D112) |
| 2026-11-23 | T64 done: `provision-vm`, `provision-lxc` and `run install-guest` (D113, D114); the live pass is L4 |
| 2026-11-23 | T65 done: jobs after a hub restart are adopted or interrupted (D115); the window gate on the rules |
| 2026-11-23 | T66 done: the helper's file hashes, authentication events, socket owners, container names and process scan (D116) |
| 2026-11-23 | T67 done: the sampling capture, its events and capabilities (D117) |
| 2026-11-23 | T69 done: threat lists and GeoIP/ASN, their refresh, air-gapped mode and freshness (D118) |
| 2026-11-23 | T70 done: connection scoring and storage (D119) |
| 2026-11-23 | T71 done: security events, severities and exemptions (D120) |
| 2026-11-23 | T72 done: quarantine, release, the rules and the proposals (D121 to D126) |
| 2026-11-23 | T73 done: the security pages (D127) |
| 2026-11-23 | T77 done: the operator binary, its bridge and runners (D128 to D130) |
| 2026-11-23 | T78 done: incident routing to playbooks, briefs and the built-in playbooks (D131 to D133) |
| 2026-11-23 | T79 done: the assistant pages and settings (D134) |
| 2026-11-23 | T80 done: the peer contract (D135 to D136) |
| 2026-11-23 | T81 done: peer watch, callout election and the dead-man URL (D137 to D138) |
| 2026-11-23 | T82 done: the relay (keys, admission, limits), `rackhand relay run` and `key create`, relay lists (D139 to D142) |
| 2026-11-23 | T83 done: path detection, the peer path status, and the network tier's NAT topology with its hole punching and relay rate tests (D143 to D144) |
| 2026-11-23 | T84 done: tunnels for devices, the remote-mode probe's splice, the hub's SSH to remote-mode machines, and the tunnel step (D145 to D148) |
| 2026-11-23 | T85 done: transfers (chunks, resume, streams), peer backups and export, the transfer step and the backup runbooks (D149 to D153) |
| 2026-11-23 | T86 done: rackhand-cli (login, status, connect, forward, send, mcp), the hub resolving machine names; the Windows build waits for T89 (D154 to D155) |
| 2026-11-23 | T87 done: address changes (config and key updates), set-hub, identity conflicts (D156 to D157) |
| 2026-11-23 | T88 done: peer links (join, connection, push), the Peers and relays page, peer site pages and overview tiles, relay lists, the first schema upgrade (D158 to D162) |
| 2026-11-23 | T89 done: the Windows probe and helper (parsers on recorded outputs, collection, connection tables, pipe, services), the first Windows build, patched iroh and iroh-relay (D163 to D166) |
| 2026-11-23 | T90 done: the Windows installer, dispatcher, scripts and Pester tests, and the hub's Windows steps (D167 to D171) |
| 2026-11-23 | T91 done: release manifest and verifier, xtask release build and repro, the release workflow and its guard, the signing procedure (D172 to D175) |
| 2026-11-23 | T92 done: probe self-update: signed version, apply into the inactive slot, update guard, spool download, the hub's release source, channels and canary rollout, installer slots, IT tests (D176 to D182) |
| 2026-11-24 | T92, Windows: the Windows probe updates itself (the services' binary path as the switch, the guard a SYSTEM scheduled task), the slots shared in `rackhand-release`, and probes offered only the hub's own version (D183) |
| 2026-11-23 | T93 done: the hub, relay and operator updater: self-update, the root updater, the guard with the database put back on a rollback, the Settings page, IT tests (D184 to D189) |
| 2026-11-23 | T94 done: install.sh --hub and rackhand-lxc.sh, with their integration tests (D190 to D191) |
| 2026-11-24 | The owner's test hub updated to the branch at `946b499` (a lab build), by hand: a backup, the binary in slot A of `/usr/local/lib/rackhand-server`, the updater's units and the release manifest installed; `/healthz` answers. The lab release now signs with versions and carries the manifest and the updater units, so the next update can go through the Settings page |
| 2026-11-24 | T95 (1/n): the hub's version rule (own minor and one older), used by the probe server; the other contracts and `xtask compat` follow |
| 2026-11-25 | T95 done: version compatibility: the hub's rule for probes and operators, peers of other minors, xtask compat; the CLI and relay carry no version (AC45 and AC53 unverified until a previous minor release) (D192 to D195) |
| 2026-11-25 | T68 (1/n): the eBPF crate (outside the workspace, its own dated nightly, bpf-linker 0.13.0), the probe's loader and build-time embedding, `xtask ebpf build`, the six eBPF tier tests; as root 5 of 6 pass on 5.10; with only `CAP_BPF` and `CAP_PERFMON` the kernel refuses the hooks, put to the owner |
| 2026-11-25 | T68 (2/n): the owner chose the helper loading the capture (D196): `EbpfCapture` and `EbpfMaps` with the maps' descriptors over the helper socket, the probe on `CAP_BPF` only; the eBPF tier passes 7 of 7 on 5.10, 6.1 and 7.0, including a non-root probe with `CAP_BPF` only reading the helper's capture; the probe's daemon does not use it yet |
| 2026-11-25 | T68 (3/n): the probe's daemon asks the helper for the capture at start and every 5 minutes, drains it at each read (connections counted, starts from temporary directories as events) and says `ebpf` in its Hello (D197); eBPF tier 8 of 8 on 5.10, 6.1 and 7.0; release and lab builds embedding the object follow |
| 2026-11-25 | T68 (4/n): release and lab builds embed the eBPF object (the release refuses a Linux probe without it; repro still gives the same hashes), CI installs the nightly and bpf-linker in its jobs (D198); the release tier passes |
| 2026-11-25 | T68 done: the eBPF capture (helper-loaded, D196 to D198); eBPF tier 8 of 8 on 5.10, 6.1 and 7.0, release tier 2 of 2; the helper under its systemd unit and LXC attribution are checked in L5 and L9 |
| 2026-11-25 | D199: the enrollment SSH test held a machine only during its logins, so a retry before the result was recorded could record a second pass; fixed, with a test |
| 2026-11-25 | D197 changed: sampling keeps running beside the eBPF capture (a connection from before the capture was missing); D199 extended: a retry re-checks the pass once it holds the machine; eBPF tier 8 of 8 on each kernel |
| 2026-11-25 | T99 (1/n): the user pages written; they found gaps between the design and the code (listed under T99) and one bug, fixed (D200: the probe uninstall removed the hub's keys on a hub host) |
| 2026-11-25 | T97 done: offline operation (AC41) through a hub binary on a Docker network with no outside: collection, a LAN email, a runbook, and no outbound attempts when air-gapped (D201 to D204); with sources on it still works and only DNS is tried |
| 2026-11-25 | the fast tier on a quiet machine at `76b2228`: 1022 passed, 4 skipped. T98 (1/n): retention rules for every table of 7.4.1 (D205) |
| 2026-11-25 | T98 (2/n): the shared 100 MB budget for job output and transcripts, oldest first, enforced when a job ends and hourly |
| 2026-11-25 | T98 (3/n): every 7.8.1 setting a key of config/hub.toml with its default and range, applied where used; approval expiry 24 h; ProbeConfig.series_cap (D206, D207); fast tier 1055 passed |
| 2026-12-08 | Docker build caches pruned (about 21 GB) and the run's own stopped test containers removed; containers and volumes of other projects untouched |
| 2026-12-08 | The owner directs the final validation now, with what is left tracked on the maintainers' task board (D209). The first attempt stopped at `cargo deny`: new advisories, fixed by updating (D208); `ci-guard`, `actionlint` and `docs-check` (19 documented commands, 0 failed) passed in it |
| 2026-12-08 | With D208's updates: `cargo xtask ci fast` 1055 passed, 4 skipped (fmt, clippy, arch-check and cargo deny clean); `cargo deny check && cargo audit` clean; `actionlint && cargo xtask ci-guard` clean |
| 2026-12-08 | Passkeys and the dashboard certificate (D210): tests seen failing first, then `web::` 143 passed and `hub_cmd::` 30 passed; `cargo xtask ci fast` (fmt, clippy, arch-check, deny clean) 1061 of 1063 passed while the final validation's heavier tiers ran beside it: `assist::offer_deadline_and_turns_follow_the_settings` (a fixed 200 ms wait for the operator to register) and `probe::unsupported_version_retries_hourly` (a timeout) failed under that load and passed 3 of 3 alone; neither touches this change, and the fast tier runs again after the merge |
| 2026-12-08 | Final validation: `cargo xtask ci it` 110 of 111 passed. `install::hub_ssh_test_completes_enrollment` failed its login count again (the case open since 2026-11-21), and its post-mortem settled the cause: the unfiltered journal holds both logins (`rackhand`, then `rackhand-ai` with `sudo -n true`) and the hub recorded the pass, but `journalctl -u ssh` listed one, as journald files a short-lived session process under the unit only when it reads the process's cgroup in time. The test now counts by sshd's tag (`-t sshd`), still exactly two; then 3 of 3 passed. The network tier 6 passed, the eBPF tier 8 passed, the Windows, release and repro tiers passed, and `ci perf` ran no tests (T96 on the task board) |
