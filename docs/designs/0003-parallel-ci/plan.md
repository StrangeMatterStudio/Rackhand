# 0003 Parallel CI: plan

Design: [design.md](design.md). Task: TOOLS-487. Branch: `design/0001-architecture` (pull request 2). Ten steps,
fixed. Each step is tested first where it changes code (the test is seen failing before the change), committed and
pushed when verified. CI runs only on the maintainers' self-hosted runners.

Local runs are in WSL Ubuntu from this checkout. The integration tests need the Docker daemon there; the KVM tiers
are checked in CI.

| Step | What | Tests and verification | Status |
| --- | --- | --- | --- |
| S1 | Read the `it` rerun (run 51177473841 attempt 2) and fix every real failure | Each failure reproduced locally first, then the fix, then `cargo nextest run -p rackhand-it -E 'test(<name>)'` passes; a failure that is the runner's, not the code's, is recorded with its evidence | Fix committed (D223); unit tests 5 of 5 seen failing on stubs then passing; `ssh_it::` 4 of 4 from a container on its own network (timed out at 600 s before); the integration tier in CI follows |
| S2 | Triggers and concurrency (D218): `push` to `main` only, `pull_request`, schedule, manual; cancel older runs only for pull requests | `cargo xtask ci-guard` with a new test that a push to a branch other than `main` starts no job and a pull request does; `actionlint` | Done: `ci_runs_once_per_push` failed on the old `ci.yml`, then ci-guard tests 11 of 11, `cargo xtask ci-guard` clean, actionlint clean |
| S3 | Pinned prebuilt cargo-nextest and cargo-deny (D219) | A test that `setup-toolchain.sh` refuses an archive whose SHA-256 differs; in a clean `ubuntu:24.04` container without sudo the script installs both and `cargo nextest --version` and `cargo deny --version` print the pinned versions | Done: the checksum test failed on the old script, then ci-guard tests 12 of 12; in a clean `ubuntu:24.04` as a user without sudo both tools installed in 14 s and printed 0.9.154 and 0.22.3, and a second call downloaded nothing |
| S4 | Per-run integration image tags (D221) | Unit test: the image name follows `RACKHAND_IT_TAG` and defaults to `latest`; the content tag follows the image files; Docker object names carry a random per-process tag | Done: three new tests seen failing on stubs, then passing (placement tests 7 of 7, `images_tag_follows_the_image_files`); see deviation 1 |
| S5 | Prebuilt integration binaries (D220): `cargo xtask it-bins --out <dir>` and `support.rs` using `RACKHAND_IT_BINS` | Unit tests: a prebuilt binary is used without building; with `RACKHAND_IT_BINS` set, a binary missing from it fails the test naming the missing build; the whole integration tier from an archive and prebuilt binaries passes the same tests as `cargo xtask ci it` | |
| S6 | xtask entry points: `ci lint`, `ci clippy`, `ci unit`, `ci it-build`, `ci it --archive <file> --partition <p> [--timed]`, and a coverage check in `ci-guard` | Test first: a test the shard filters would miss is reported by `ci-guard`; the filters' union equals today's `ci fast` plus `ci it` test lists (`cargo nextest list`) | |
| S7 | The workflow: jobs per design section 4, the artifact, `fail-fast`, the run cancel on a failed test job, line-tables-only debug info | `cargo xtask ci-guard` (fork guard, runner gates and checkout first on every job, the new jobs in the fixtures), `actionlint` | |
| S8 | Push and measure; set the shard counts M and K from measured times; balance | Running time per job from the run's job and step times; every integration shard at or under about 5 minutes of test time except the listed real-clock tests | |
| S9 | Turn on the KVM tiers: `RACKHAND_CI_KVM=true` (approved); split `net` or `ebpf` if over 5 minutes of test time | `net` and `ebpf` green on the PR head; their running times recorded | |
| S10 | Prove and report: two green runs, a deliberate format error (failed in minutes, the rest cancelled, then reverted), the before-and-after table | Design section 7 filled in; the table on TOOLS-487 and in the PR description; PR 2 left for the owner to approve | |

## Deviations

Recorded here as they happen, with the date and why.

1. 2026-12-23, S4: the images are tagged with the content hash of `tests/it/images` (and `latest`) instead of a tag per run. Two runs of the same images share them instead of building twice, two branches with different images do not overwrite each other, and the daemon does not collect a tag per run. `cargo xtask ci it` passes the tag to the tests in `RACKHAND_IT_TAG`.
