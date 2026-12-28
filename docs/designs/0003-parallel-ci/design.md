# 0003 Parallel CI: test jobs of about 5 minutes on the maintainers' runners

Design lite. Status: **draft** (2026-12-23). Task: TOOLS-487. Plan: [plan.md](plan.md).

## 1. Summary

Rackhand's CI runs each test tier as one long job: `fast` took 19.6 minutes and `it` 21.5 minutes in the last run, and
every push to the pull request runs the whole workflow twice. The maintainers' rule is that test jobs finish in about
5 minutes of running time, run in parallel, fail fast, and use only the self-hosted runners. This design compiles the
workspace once per run, then runs the tests from that build in small parallel jobs, with the tool installs and the
test binaries' own builds taken out of the test jobs. No test is removed, weakened or skipped: every test that runs
today still runs on every event it runs on today.

## 2. Baseline

Run 51177473841 (push of `f8846aa`, 2026-12-22), running time only (first step start to last step end; waiting for a
runner is not counted):

| Job | Runner | Running time | Where the time went |
| --- | --- | --- | --- |
| `fast` | `sm-linux-docker-large` (4 CPUs, 8 GB) | 19.6 min | tool installs 8.2 (`cargo install` of cargo-nextest 4.7 and cargo-deny 3.0), fmt and clippy build 3.9, deny 0.1, test build 4.7, tests 2.2 (1067 tests) |
| `it` | `sm-linux-docker-large` | 21.5 min | image builds, the test build, and 111 tests, several of which run `cargo build` themselves (attempt 2 measures the split; see 2.1) |
| `win` | `sm-linux-docker-large` | 3.1 min | cross build and Pester |
| `runners-*` | each profile | under 0.2 min | runner facts |
| `net`, `ebpf`, `perf` | `sm-linux-kvm` | not run | `RACKHAND_CI_KVM` unset |

The run's running time is its longest test job: 21.5 minutes. Queue time was large as well (`fast` waited 19 minutes,
`it` 41) because `sm-linux-docker-large` admits one job at a time across both runner VMs (`maxConcurrent: 1`), so
Rackhand's five large jobs ran one after another.

### 2.1 The integration tier in detail

Attempt 2 of the same run (2026-12-23, after the runner disk cleanup fix) built the 12 images in 7 s (cached) and the
test binary in 1 min 51 s, then most tests that connect to a container hung to nextest's 600 s limit until the job's
60-minute limit cancelled it. That is a test-harness fault (D223), fixed in plan S1; per-test timings come from the
first green run (S8).

## 3. Problems found

1. **Tests run twice per push.** `ci.yml` runs on `push` to every branch and on `pull_request`, and the two runs have
   different concurrency groups, so a push to a pull request branch runs every job twice.
2. **Tools are compiled in the test job.** `ci/setup-toolchain.sh` runs `cargo install` for cargo-nextest and
   cargo-deny when they are missing from the node's `/cache`, which is cold on each new node: 8.2 minutes.
3. **One job per tier, steps in sequence.** `fast` runs fmt, clippy, arch-check, deny and the tests one after another;
   only 2.2 of its 19.6 minutes are tests.
4. **Builds inside tests.** The integration tests build the hub, probe, CLI and verifier on demand (`tests/it/src/support.rs`,
   about a dozen distinct builds: glibc and musl, the `lab-build`, `test-keys` and `test-smtp-roots` features, version
   stamps), so compiling counts as test time and is repeated by every job that runs them.
5. **Fixed image tags on a shared Docker daemon.** The integration images are tagged `rackhand-it-<name>:latest`. Two
   jobs on one runner VM (two shards, or two runs of different commits) would overwrite each other's images.
6. **One-at-a-time large and KVM profiles.** Every Rackhand job that compiles needs more than `sm-linux`'s 1 GB
   (one compiler process peaks at about 3 GB, D214), and the large profile runs one job at a time across nodes. Parallel
   jobs on that profile would only queue. This is runner capacity, a Zeus matter (section 8), so the design keeps
   compiling jobs on the large profile to as few as possible and runs the tests on the profiles that run in parallel.
7. **Tests bound to the real clock.** Some integration tests wait real minutes by design: AC2's 10-minute outage and
   its replay (`probe_hub::outage_backfills_and_live_stays_fresh`, `callouts::disk_rule_callouts_and_resolution`) and
   AC41's 5-minute disk rule (`offline::`). They cannot finish in 5 minutes without changing what they prove; they get
   jobs of their own and are listed as measured exceptions (section 7).
8. **A GitHub-hosted copy of the workflow.** `ci-github-hosted.yml` (D37) runs the same tiers on `ubuntu-latest` for
   forks when `RACKHAND_GITHUB_HOSTED` is `true`. The studio rule is self-hosted runners only, never a GitHub-hosted
   label. It is off for this repository, so it costs nothing here, but it conflicts with the rule on its face. This
   is the owner's call (Q1); the design leaves it unchanged until then.

### 3.1 What a build-once archive weighs

Measured locally on `f8846aa` (WSL, 24 cores) with `cargo nextest archive`:

| Archive | Debug info | Size (zstd) | Build |
| --- | --- | --- | --- |
| Whole workspace (402 files) | full (today's `dev` and `test` profiles) | 2.79 GB | 7 min 49 s |
| Whole workspace | line tables only | 911 MB | 5 min 49 s |
| `rackhand-it` only (354 files, mostly build-script outputs) | line tables only | 87 MB | (part of the above) |

Artifacts go to GitHub's storage and back over the lab's internet link, so sending 0.9 GB to every unit shard is not
worth it for tests that run in 2.2 minutes. The integration tier's archive is small enough to send to each of its
shards. So the fast tier keeps compiling in its own job, and only the integration tier is built once and fanned out.
Line-tables-only debug info (backtraces still name file and line) is used in CI because it builds faster and makes the
archive a third of the size.

## 4. Proposed layout

```
lint (sm-linux) ──────────────────────────────────────────────────┐
it-build (large) ─┬─ it 1..M (sm-linux-docker) ────────────────────┤
                  ├─ it-timed 1..K (sm-linux-docker) ──────────────┤
                  └─ it-long 1..4 (sm-linux-docker), release tags and manual runs with `long` ┤
clippy (large): clippy, arch-check, ci-guard ──────────────────────┤
unit (large): build and run the fast tier's tests ─────────────────┤
builds (large): Windows tier, release build tests ─────────────────┤
net, ebpf (sm-linux-kvm) ──────────────────────────────────────────┤
runners-* (each profile) ──────────────────────────────────────────┘
```

- **`lint`** on `sm-linux`: `cargo fmt --check` and `cargo deny`. No workspace build, so a format error or a new
  advisory fails in a couple of minutes.
- **`it-build`** on `sm-linux-docker-large`, listed first so the integration shards start as early as possible:
  `cargo nextest archive -p rackhand-it`, plus the product binaries the integration tests use, built by a new
  `cargo xtask it-bins`, uploaded as one workflow artifact for this run. A build job: the 5-minute rule is for tests.
- **`it k/M`** on `sm-linux-docker`: downloads that artifact, builds the images it needs under a per-run tag, and runs
  its share with `--partition`. The real-clock tests (problem 7) and the tests that today run one at a time
  (`test-group = 'timed'`) are left out here.
- **`it-timed k/K`** on `sm-linux-docker`: the short `timed` tests, a few per job, still one at a time within the job.
- **`it-long k/4`** on `sm-linux-docker`: the four long real-clock tests (`LONG` in `xtask/src/tiers.rs`), one per
  job, only before a release (a `v*` tag) and in a manual run started with `long` at the end of a set of feature
  changes (D224). `ci it` and
  `ci it --timed` leave them out.
- **`clippy`** on `sm-linux-docker-large`: clippy with `-D warnings`, `cargo xtask arch-check` and
  `cargo xtask ci-guard`.
- **`unit`** on `sm-linux-docker-large`: builds and runs the fast tier's tests (2.2 minutes of tests in the baseline).
  The three `release_build` tests, which build the hub in release mode themselves, run in `builds` instead.
- **`builds`** on `sm-linux-docker-large`: the Windows tier and the `release_build` tests (both are compile work). The
  tests' builds of the verifier are made first, in a step of their own (`cargo xtask ci verifier-builds`), so the tests
  only run the programs; as build tests they get 5 minutes, every other test 2 (D225).

The four large jobs still run one at a time while that profile admits one job across nodes (section 8). Each is
shorter than today's `fast` or `it`, so a failure shows sooner, and they run side by side once Zeus admits one large
job per node.
- **`net`, `ebpf`** on `sm-linux-kvm`: unchanged commands, turned on by `RACKHAND_CI_KVM=true` (approved). Split
  further only if a measured run is over 5 minutes of test time.
- **Fail fast:** each matrix has `fail-fast: true`, and the `fail-fast` job, on the smallest runner (`sm-linux`), watches
  the run: once a job has finished as failed, it cancels the rest through the Actions API (job permission
  `actions: write`, its alone; for this repository's own pushes and pull requests only; the fork guard is unchanged).
  The failed job keeps its failed mark, and only the jobs still running or waiting show as cancelled (D226).
- **Triggers:** `push` to `main` only, `pull_request`, the nightly schedule and manual runs. Concurrency cancels an
  older run of the same pull request; runs on `main` always finish.
- **Coverage test:** `cargo xtask ci-guard` gains a check that the shard filters together select every test of the
  fast and integration tiers exactly as `cargo xtask ci fast` and `ci it` do, so a new test or tier can't fall between
  jobs.

The numbers of shards (M, K) are set from the integration tier's measured test times and recorded in section 7.

## 5. Contracts and behavior that stay the same

- `cargo xtask ci <tier>` still runs each whole tier locally, as the run log and the plan's verifications use it.
  CI calls narrower entry points (`cargo xtask ci lint`, `ci clippy`, `ci unit`, `ci it-build`,
  `ci it --archive … --partition …`) that together run the same checks and tests.
- `support.rs` still builds a binary on demand when no prebuilt one is given, so `cargo nextest run -p rackhand-it`
  works on a developer machine as today. In CI (`RACKHAND_IT_BINS` set) a binary missing from the prebuilt set is an
  error, not a silent build.
- The fork guard, the runner-variable gates and the checkout-first rule that `ci-guard` checks stay on every job.
- Retries stay at 0 and no timeout is raised.

## 6. Decisions

| Id | Decision | Why |
| --- | --- | --- |
| D218 | Run CI on `push` to `main` only, plus `pull_request`, schedule and manual runs; cancel in-progress runs only for pull requests | A branch push with a pull request ran everything twice (problem 1) |
| D219 | Install cargo-nextest and cargo-deny from their pinned release archives, checked by SHA-256, instead of `cargo install` | 8.2 minutes per cold node (problem 2); the same pattern as bpf-linker (approved 2026-11-25) |
| D220 | Build the integration tier once per run (`it-build`) and pass its nextest archive and prebuilt binaries to the integration shards as one artifact; the fast tier compiles in its own job. CI builds with line-tables-only debug info | Problems 3, 4 and 6; section 3.1's sizes |
| D221 | Tag integration images by content (`rackhand-it-<name>:<first 12 hex digits of a SHA-256 over tests/it/images>`, plus `latest` for local use); tests take the tag from `RACKHAND_IT_TAG`, default `latest`. Docker objects the tests name carry a random tag per test process, not a process id | Problem 5 |
| D222 | Real-clock tests run in jobs of their own and are listed as exceptions with their measured time, not shortened | Problem 7; never weaken a test to save time |
| D224 | The long tests (minutes each alone by design: the disk rule's callouts, the 10-minute outage, the silent-machine warning after its 3-minute grace, the offline mail alerts) run only on a release tag (`v*`, whose `ci` run the maintainer waits for before signing) and in a manual run with `long` (`gh workflow run ci.yml --ref <branch> -f long=true`), one per job; every pull request, push to `main` and nightly run has the short tests | The owner, 2026-12-24: long tests run before every release, and once at the end of a group of feature changes when no more of its tasks are open, not on each change; short tests run on every change in about 5 minutes. No job holding one of them could be near 5 minutes (deviation 6) |
| D223 | When the integration tests run inside a container on the Docker daemon they use (a CI runner), their containers join the test process's own network and reach it at its own address there; on the daemon's host nothing changes (default bridge, its gateway) | Plan S1: in CI the runner container is on the `runners` network, isolated from the default bridge, and the bridge's gateway is the VM, so tests that connected to a container hung for 600 s and containers could not fetch from the test. A test that names its own network (`offline`) keeps it. Trade-off: in CI the test containers share the `runners` network with other jobs' runners, as those runners already share it with each other |
| D225 | The `release_build` tests' builds of the verifier are made ahead in the `builds` job, in a step of their own (`cargo xtask ci verifier-builds` into `$RACKHAND_RELEASE_BUILD_DIR`, the same commands the tests run), and those tests alone get 5 minutes in the `ci` profile | Dec 24 to 27: three cold builds side by side took 113 to 120 s each on a large runner, and `release_build_pins_only_the_release_keys` hit the 2-minute limit (approved by the owner 2026-12-27) |
| D226 | A failure stops the run from a watcher job, not from the failed job: `fail-fast` polls the run attempt's jobs every 15 s and cancels the run once one has finished as failed; it ends by itself when every other job has finished | A job that cancelled the run from its own failure step was marked cancelled too, so the failed test didn't show (approved by the owner 2026-12-27) |
| D227 | The probe logs a warning for every range its buffer deletes unsent ("the buffer dropped unsent reports"), and `buffer_limit_drops_oldest_with_gap_event` waits for that line instead of reading the oldest seq on disk; it keeps the 1 MiB maximum (segment files only) and the `probe.data_gap` checks, and drops the 768 KiB minimum | Run 52166444368: the buffer read 754 KiB, which no cap drop can leave (at least 1 MiB less one 256 KiB segment), so the oldest segment had gone because the hub acknowledged its reports, and the disk check saw a drop that never happened (approved by the owner 2026-12-27) |
| D228 | Tests check the behaviour they are for, not a stand-in: waits on a signal replace fixed sleeps (sshd's port, a listening socket, a running step, the sampler's "first look done" line, a second report, an info event), exact values replace fudge factors (the gap names the range the probe logged), and limits that measure the machine go (the silent warning's 80 s cap, 100 fast-clock reports, the bus's 10 and 50 ms, the helper client's 3 s answer wait, now 30 s) | The owner's test review (2026-12-27): ten checks failed or could fail on a loaded runner without the product being wrong |

## 7. Measured result

Filled in by plan step S10: two green runs, running time per job, the longest job, runner-minutes per run, and a
deliberate format error's time to fail.

## 8. Asks for Zeus (not changed here)

- **Large and KVM profiles one at a time across nodes.** Rackhand's `build`, `builds`, `net` and `ebpf` queue behind
  each other and behind other repositories' large jobs. TOOLS-817 (`maxPerNode`, design 0017) and design 0018 address
  this.
- **Dropped requests.** A request Zeus marks `failed` is never retried and its GitHub job stays queued forever (the
  pull request run 51177485038's `win` job, queued since 2026-12-22 21:43Z).
- **`runner-kvm` image only on .48.** The `linux-kvm` profile's image is not on .52 yet; a KVM job placed there
  depends on Zeus pulling it first.

## 9. Open questions for the owner

- **Q1.** `ci-github-hosted.yml` uses `ubuntu-latest` for forks (D37), which the studio's self-hosted-only rule does
  not allow. Remove it, or keep it as a fork-only copy that is off in this repository?
