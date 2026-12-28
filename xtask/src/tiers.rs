//! `cargo xtask ci <tier>`: the test tiers from design 14, run the same way locally and in CI.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::vm::{self, VmRun, run_checked};
use crate::{kernels, workspace_root};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Fast,
    It,
    Net,
    Ebpf,
    Win,
    Perf,
    Live,
    Release,
    Lint,
    Clippy,
    Unit,
    Builds,
    VerifierBuilds,
    ItBuild,
}

const TIERS: &[(&str, Tier, &str)] = &[
    ("fast", Tier::Fast, "fmt, clippy, dependency rules, cargo deny, unit, contract and collector tests"),
    ("it", Tier::It, "integration tests in Docker containers"),
    ("net", Tier::Net, "network namespace tests inside a QEMU VM"),
    ("ebpf", Tier::Ebpf, "kernel tests inside a QEMU VM per kernel in kernels.toml"),
    ("win", Tier::Win, "Windows cross builds and Pester tests of the shipped PowerShell"),
    ("perf", Tier::Perf, "soak, load and fill tests"),
    ("live", Tier::Live, "the built product in the local lab (--target local) or the real lab (--target real)"),
    ("release", Tier::Release, "static artifacts and a commit built twice in two places with the same hashes"),
    // the parts CI runs side by side (design 0003); together they are `fast`, `win` and `it`
    ("lint", Tier::Lint, "CI: fmt and cargo deny, no build"),
    ("clippy", Tier::Clippy, "CI: clippy, dependency rules and the workflow guards"),
    ("unit", Tier::Unit, "CI: the fast tier's tests but the release builds"),
    ("builds", Tier::Builds, "CI: the Windows tier and the release build tests"),
    (
        "verifier-builds",
        Tier::VerifierBuilds,
        "CI: the release build tests' builds of the verifier, made ahead into $RACKHAND_RELEASE_BUILD_DIR",
    ),
    (
        "it-build",
        Tier::ItBuild,
        "CI: the integration tests' archive and binaries, for `ci it --archive` (it-build <dir>)",
    ),
];

impl Tier {
    pub fn parse(name: &str) -> Result<Tier> {
        match TIERS.iter().find(|(n, _, _)| *n == name) {
            Some((_, tier, _)) => Ok(*tier),
            None => {
                let list: Vec<String> = TIERS.iter().map(|(n, _, what)| format!("  {n:<5} {what}")).collect();
                bail!("unknown tier `{name}`; tiers:\n{}", list.join("\n"))
            }
        }
    }
}

fn cargo() -> Command {
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(workspace_root());
    cmd
}

pub fn run(args: &[String]) -> Result<()> {
    let name = args.first().context("usage: cargo xtask ci <tier>")?;
    match Tier::parse(name)? {
        Tier::Fast => fast(),
        Tier::It => it(&args[1..]),
        Tier::Net => net(&args[1..]),
        Tier::Ebpf => ebpf(&args[1..]),
        Tier::Win => win(),
        Tier::Perf => perf(),
        Tier::Live => live(&args[1..]),
        Tier::Release => release(),
        Tier::Lint => lint(),
        Tier::Clippy => clippy(),
        Tier::Unit => unit(),
        Tier::Builds => builds(),
        Tier::VerifierBuilds => verifier_builds(),
        Tier::ItBuild => it_build(&args[1..]),
    }
}

/// The live milestones in the order `--milestone all` runs them (plan L1 to L8).
pub const LIVE_MILESTONES: &[&str] = &["lab", "m1", "m2", "m3", "m4", "m5", "m6", "m8"];

/// `cargo xtask ci live --target local|real --milestone <name>|all [--no-deploy]`.
fn live(args: &[String]) -> Result<()> {
    let mut target = "local".to_string();
    let mut milestone = None;
    let mut deploy = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                target = args.get(i + 1).context("--target local|real")?.clone();
                i += 1;
            }
            "--milestone" => {
                milestone = Some(args.get(i + 1).context("--milestone <name>")?.clone());
                i += 1;
            }
            "--no-deploy" => deploy = false,
            other => bail!("unknown option `{other}` for ci live"),
        }
        i += 1;
    }
    let milestone = milestone.context("ci live needs --milestone <name>|all")?;
    if target != "local" {
        bail!("--target {target} isn't available yet (L9 adds the real lab)");
    }
    let lab = crate::lab::config::Lab::load()?;
    let list: Vec<&str> = if milestone == "all" {
        LIVE_MILESTONES.to_vec()
    } else if LIVE_MILESTONES.contains(&milestone.as_str()) {
        vec![milestone.as_str()]
    } else {
        bail!("unknown milestone `{milestone}`; milestones: {}, all", LIVE_MILESTONES.join(", "));
    };
    let xtask = std::env::current_exe()?;
    for m in list {
        println!("== live {m} (local)");
        crate::lab::up(&lab, m)?;
        if deploy && m != "lab" {
            crate::lab::deploy::deploy(&lab, "hub")?;
        }
        run_checked(
            cargo()
                .args(["nextest", "run", "-p", "rackhand-live", "--profile", "live", "-E"])
                .arg(format!("test(/^{m}::/)"))
                .env("RACKHAND_XTASK", &xtask)
                .env("RACKHAND_LIVE_TARGET", "local"),
        )?;
    }
    Ok(())
}

fn fast() -> Result<()> {
    run_checked(cargo().args(["fmt", "--all", "--check"]))?;
    run_checked(cargo().args(["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]))?;
    crate::arch::run(&workspace_root())?;
    run_checked(cargo().args(["deny", "--log-level", "error", "check"]))?;
    run_checked(cargo().args(["nextest", "run", "--profile", "ci"]))
}

/// The tests of the `ci` profile that build the hub themselves, in release mode: compile work, run by `ci builds`, and
/// left out of `ci unit`.
pub const RELEASE_BUILDS: &str = "package(rackhand-release) & binary(release_build)";

/// The integration tests that run one at a time (the `timed` group in `.config/nextest.toml`): `ci it --timed` runs
/// them, and `ci it` without `--timed` everything else. `ci-guard` checks the two say the same.
pub const TIMED: &str = "test(probe_hub::) | test(callouts::) | test(checks::) | test(offline::)";

/// The long tests: real-clock tests that take minutes alone by design (a 10-minute outage, a disk rule's minutes, the
/// 3-minute grace before silence, a mail server's alerts). They run at the end of a set of feature changes, not on
/// each (`ci it --long`, the `it-long` job of a manual run); `ci it` and `ci it --timed` leave them out.
pub const LONG: &str = "test(=callouts::disk_rule_callouts_and_resolution) \
    | test(=probe_hub::outage_backfills_and_live_stays_fresh) \
    | test(=probe_hub::stopped_probe_opens_silent_warning_at_60s) \
    | test(=offline::collects_alerts_by_lan_smtp_and_runs_runbooks)";

fn lint() -> Result<()> {
    run_checked(cargo().args(["fmt", "--all", "--check"]))?;
    run_checked(cargo().args(["deny", "--log-level", "error", "check"]))
}

fn clippy() -> Result<()> {
    run_checked(cargo().args(["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]))?;
    crate::arch::run(&workspace_root())?;
    crate::ci_guard::run()
}

fn unit() -> Result<()> {
    run_checked(cargo().args(["nextest", "run", "--profile", "ci", "-E"]).arg(unit_filter()))
}

fn builds() -> Result<()> {
    win()?;
    run_checked(cargo().args(["nextest", "run", "--profile", "ci", "-E", RELEASE_BUILDS]))
}

/// The builds of the verifier that the `release_build` tests make (name, `RACKHAND_RELEASE=1`, features), in the
/// directories they make them in. The `both` build is meant to fail: a release build can't have the test keys.
pub const VERIFIER_BUILDS: &[(&str, bool, &[&str])] =
    &[("lab", false, &["test-keys"]), ("release", true, &[]), ("both", true, &["test-keys"])];

/// `ci verifier-builds`: the `release_build` tests' cargo builds, made ahead in `$RACKHAND_RELEASE_BUILD_DIR` with the
/// same command and settings, so the tests' own cargo runs find them fresh and only run the programs (D225). Compile
/// work in a step of its own; the tests then fit their limit.
fn verifier_builds() -> Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("RACKHAND_RELEASE_BUILD_DIR")
            .context("ci verifier-builds needs RACKHAND_RELEASE_BUILD_DIR")?,
    );
    let manifest = workspace_root().join("crates/rackhand-release/Cargo.toml");
    for (name, release, features) in VERIFIER_BUILDS {
        let mut cmd = cargo();
        cmd.args(["build", "--bin", "rackhand-verify", "--manifest-path"])
            .arg(&manifest)
            .arg("--target-dir")
            .arg(dir.join(name));
        if !features.is_empty() {
            cmd.arg("--features").arg(features.join(","));
        }
        // the same settings as the test's builds (crates/rackhand-release/tests/release_build.rs)
        cmd.env_remove("RACKHAND_RELEASE").env_remove("CARGO_ENCODED_RUSTFLAGS").env_remove("RUSTFLAGS");
        if *release {
            cmd.env("RACKHAND_RELEASE", "1");
        }
        let ok = cmd.status().with_context(|| format!("running cargo for the {name} build"))?.success();
        match (*name, ok) {
            ("both", true) => bail!("the `both` build (RACKHAND_RELEASE=1 with test-keys) must fail"),
            ("both", false) => println!("verifier build `both`: refused, as it must be"),
            (_, true) => println!("verifier build `{name}`: built"),
            (_, false) => bail!("the verifier build `{name}` failed"),
        }
    }
    Ok(())
}

/// What `ci unit` runs: the `ci` profile's tests but the release builds.
pub fn unit_filter() -> String {
    format!("not ({RELEASE_BUILDS})")
}

/// `ci it-build <dir>`: what the integration shards need, in `<dir>`: the archive of the integration tests
/// (`it.tar.zst`), every binary they use (`bins/`), and the `xtask` and `cargo-nextest` that run them, so a shard needs
/// Docker and no toolchain.
fn it_build(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(args.first().context("usage: cargo xtask ci it-build <dir>")?);
    std::fs::create_dir_all(&dir)?;
    run_checked(
        cargo().args(["nextest", "archive", "-p", "rackhand-it", "--archive-file"]).arg(dir.join("it.tar.zst")),
    )?;
    crate::it_bins::run(&[dir.join("bins").to_string_lossy().into_owned()])?;
    std::fs::copy(running_exe("self"), dir.join("xtask")).context("copying the running xtask")?;
    let nextest = which("cargo-nextest").context("cargo-nextest is not on PATH")?;
    std::fs::copy(nextest, dir.join("cargo-nextest"))?;
    Ok(())
}

/// The executable process `pid` (`self` for this one) runs, readable even after the file it started from was replaced on
/// disk, as a concurrent build in a shared target directory does: `current_exe` then names a path that is gone.
fn running_exe(pid: &str) -> PathBuf {
    let proc = PathBuf::from(format!("/proc/{pid}/exe"));
    if proc.exists() { proc } else { std::env::current_exe().unwrap_or_default() }
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(bin)).find(|p| p.is_file())
}

/// `ci it [--archive <file> --bins <dir>] [--partition <p>] [--timed | --long]`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ItOptions {
    pub archive: Option<PathBuf>,
    pub bins: Option<PathBuf>,
    pub partition: Option<String>,
    pub timed: bool,
    pub long: bool,
}

impl ItOptions {
    pub fn parse(args: &[String]) -> Result<ItOptions> {
        let mut opts = ItOptions::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().with_context(|| format!("`ci it {arg}` needs a value"));
            match arg.as_str() {
                "--archive" => opts.archive = Some(value()?.into()),
                "--bins" => opts.bins = Some(value()?.into()),
                "--partition" => opts.partition = Some(value()?.clone()),
                "--timed" => opts.timed = true,
                "--long" => opts.long = true,
                other => bail!(
                    "unknown option `{other}` for ci it (--archive <file> --bins <dir> --partition <p> --timed | --long)"
                ),
            }
        }
        if opts.timed && opts.long {
            bail!("`ci it` takes --timed or --long, not both");
        }
        Ok(opts)
    }

    /// The tests these options select, as a nextest filter; `None` for the whole tier.
    pub fn filter(&self) -> Option<String> {
        if self.long {
            Some(LONG.to_string())
        } else if self.timed {
            Some(format!("({TIMED}) & not ({LONG})"))
        } else if self.partition.is_some() || self.archive.is_some() {
            Some(format!("not ({TIMED})"))
        } else {
            None
        }
    }

    /// The `nextest run` arguments, after `nextest run` (from the archive when there is one).
    pub fn nextest_args(&self, root: &std::path::Path) -> Vec<String> {
        let mut args: Vec<String> = match &self.archive {
            Some(archive) => vec![
                "--archive-file".into(),
                archive.to_string_lossy().into_owned(),
                "--workspace-remap".into(),
                root.to_string_lossy().into_owned(),
            ],
            None => vec!["-p".into(), "rackhand-it".into()],
        };
        args.extend(["--profile".into(), "it".into()]);
        if let Some(p) = &self.partition {
            args.extend(["--partition".into(), p.clone()]);
        }
        if let Some(f) = self.filter() {
            args.extend(["-E".into(), f]);
        }
        args
    }
}

/// `cargo xtask it-images`: builds every `tests/it/images/<name>/Dockerfile` as `rackhand-it-<name>`, tagged both
/// `latest` (for running the tests by hand) and with the images' content tag (D221), and returns that tag. A run tests
/// against the content tag, so a runner VM's daemon can hold other commits' images beside it without either
/// overwriting the other's.
pub fn build_it_images() -> Result<String> {
    let images = workspace_root().join("tests/it/images");
    if !images.is_dir() {
        return Ok("latest".into());
    }
    let tag = images_tag(&images)?;
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&images)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("Dockerfile").exists())
        .collect();
    dirs.sort();
    let names: Vec<String> =
        dirs.iter().map(|d| d.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()).collect();
    let present = |image: &str| {
        Command::new("docker")
            .args(["image", "inspect", image])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let missing = images_to_build(&names, &tag, present);
    for (dir, name) in dirs.iter().zip(&names) {
        let image = format!("rackhand-it-{name}:{tag}");
        if missing.contains(name) {
            println!("building {image}");
            run_checked(
                Command::new("docker")
                    .args(["build", "-q", "-t", &image, "-t", &format!("rackhand-it-{name}:latest")])
                    .arg(dir),
            )?;
        } else {
            println!("{image} is here");
            run_checked(Command::new("docker").args(["tag", &image, &format!("rackhand-it-{name}:latest")]))?;
        }
    }
    Ok(tag)
}

/// The images to build: those whose content tag this Docker host doesn't have yet. The tag follows every image file,
/// so an image under it was built from these same files.
fn images_to_build(names: &[String], tag: &str, present: impl Fn(&str) -> bool) -> Vec<String> {
    names.iter().filter(|name| !present(&format!("rackhand-it-{name}:{tag}"))).cloned().collect()
}

/// The content tag of the integration images: the first 12 hex digits of a SHA-256 over every file under `dir`, by
/// relative path and contents.
pub fn images_tag(dir: &std::path::Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() { walk(&path, out)? } else { out.push(path) }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, &mut files)?;
    files.sort();
    let mut hasher = Sha256::new();
    for file in files {
        let rel = file.strip_prefix(dir).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let body = std::fs::read(&file)?;
        // lengths first, so no two different sets of files hash the same
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((body.len() as u64).to_le_bytes());
        hasher.update(&body);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().take(6).map(|b| format!("{b:02x}")).collect())
}

fn it(args: &[String]) -> Result<()> {
    let opts = ItOptions::parse(args)?;
    let tag = build_it_images()?;
    let root = workspace_root();
    let mut cmd = match &opts.archive {
        // a shard: the nextest from the it-build artifact, beside the archive; no cargo
        Some(archive) => {
            let beside = archive.with_file_name("cargo-nextest");
            Command::new(if beside.is_file() { beside } else { PathBuf::from("cargo-nextest") })
        }
        None => cargo(),
    };
    cmd.args(["nextest", "run"]).args(opts.nextest_args(&root)).current_dir(&root).env("RACKHAND_IT_TAG", tag);
    if let Some(bins) = &opts.bins {
        cmd.env("RACKHAND_IT_BINS", std::path::absolute(bins)?);
    }
    run_checked(&mut cmd)
}

/// Builds a package's test binaries and returns their paths.
fn test_binaries(package: &str) -> Result<Vec<PathBuf>> {
    test_binaries_with(package, &[])
}

/// The test binaries of `package`, built with `env` set (the eBPF tier embeds the probe's program this way).
fn test_binaries_with(package: &str, env: &[(&str, &std::ffi::OsStr)]) -> Result<Vec<PathBuf>> {
    let mut cmd = cargo();
    for (key, value) in env {
        cmd.env(key, value);
    }
    let out = cmd
        .args(["test", "-p", package, "--no-run", "--message-format=json"])
        .stderr(std::process::Stdio::inherit())
        .output()?;
    if !out.status.success() {
        bail!("building the tests of {package} failed");
    }
    let mut bins = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if msg["reason"] == "compiler-artifact" && msg["profile"]["test"] == true {
            if let Some(exe) = msg["executable"].as_str() {
                bins.push(PathBuf::from(exe));
            }
        }
    }
    if bins.is_empty() {
        bail!("{package} has no test binaries");
    }
    Ok(bins)
}

/// The guest command that runs each test binary in turn, one test at a time.
fn guest_command(bins: &[PathBuf]) -> String {
    let list: Vec<String> = bins.iter().map(|b| format!("'{}'", b.display())).collect();
    format!("set -e; cd /tmp; for b in {}; do \"$b\" --test-threads=1; done", list.join(" "))
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| workspace_root().join("target"))
}

/// `--spike <id> [-- <args>]` on the net and eBPF tiers: a throwaway spike crate in `spikes/<id>/` (plan, Spikes).
struct Spike {
    id: String,
    args: Vec<String>,
}

fn parse_spike(args: &[String]) -> Result<Option<Spike>> {
    match args.first().map(String::as_str) {
        None => Ok(None),
        Some("--spike") => {
            let id = args.get(1).context("--spike <id>")?.clone();
            let rest = args.iter().skip(2).skip_while(|a| *a == "--").cloned().collect();
            Ok(Some(Spike { id, args: rest }))
        }
        Some(other) => bail!("unknown option `{other}`; use --spike <id> [-- <args>]"),
    }
}

impl Spike {
    fn root() -> PathBuf {
        vm::cache_dir()
            .parent()
            .map(|p| p.join("rackhand-spikes"))
            .unwrap_or_else(|| PathBuf::from("/tmp/rackhand-spikes"))
    }

    fn out_dir(&self) -> PathBuf {
        Self::root().join(format!("{}-out", self.id))
    }

    fn target_dir(&self) -> PathBuf {
        Self::root().join(&self.id)
    }

    /// Builds `spikes/<id>` (package and binary named `<id>`) and returns the binary.
    fn build(&self) -> Result<PathBuf> {
        let dir = workspace_root().join("spikes").join(&self.id);
        let target = self.target_dir();
        run_checked(
            cargo()
                .args(["build", "--release", "--manifest-path"])
                .arg(dir.join("Cargo.toml"))
                .env("CARGO_TARGET_DIR", &target),
        )?;
        std::fs::create_dir_all(self.out_dir())?;
        Ok(target.join("release").join(&self.id))
    }

    /// Writes the report on the host from what the VM measured: `<bin> report --out <dir> <args>`.
    fn report(&self, bin: &std::path::Path) -> Result<()> {
        run_checked(
            Command::new(bin)
                .arg("report")
                .arg("--out")
                .arg(self.out_dir())
                .args(&self.args)
                .current_dir(workspace_root()),
        )
    }

    fn guest_command(&self, bin: &std::path::Path, extra: &str) -> String {
        format!(
            "set -e; cd /tmp; ip link set lo up; '{}' measure --out '{}' {extra}",
            bin.display(),
            self.out_dir().display()
        )
    }
}

fn net(args: &[String]) -> Result<()> {
    let kernel = kernels::ensure_series("6.1")?;
    if let Some(spike) = parse_spike(args)? {
        let bin = spike.build()?;
        vm::run(&VmRun {
            name: &format!("net spike {}", spike.id),
            kernel: &kernel,
            command: spike.guest_command(&bin, ""),
            env: vec![("RACKHAND_TIER", "net".into())],
            mounts: vec![(target_dir(), false), (spike.target_dir(), false), (spike.out_dir(), true)],
            memory: "2G",
            cpus: 2,
        })?;
        return spike.report(&bin);
    }
    let bins = test_binaries("rackhand-net-tests")?;
    vm::run(&VmRun {
        name: "net 6.1",
        kernel: &kernel,
        command: guest_command(&bins),
        env: vec![("RACKHAND_TIER", "net".into())],
        mounts: vec![(target_dir(), false)],
        memory: "2G",
        cpus: 2,
    })
}

fn ebpf(args: &[String]) -> Result<()> {
    let spike = parse_spike(args)?;
    let spike_bin = spike.as_ref().map(Spike::build).transpose()?;
    let bins = if spike.is_none() {
        let object = crate::ebpf::build()?;
        test_binaries_with("rackhand-ebpf-tests", &[("RACKHAND_PROBE_EBPF", object.as_os_str())])?
    } else {
        Vec::new()
    };
    for kernel in kernels::load()? {
        let image = kernels::ensure(&kernel)?;
        println!("== eBPF tier on {}", kernel.version);
        let (command, mut mounts) = match (&spike, &spike_bin) {
            (Some(s), Some(bin)) => (
                s.guest_command(bin, &format!("--kernel {}", kernel.series)),
                vec![(s.out_dir(), true), (s.target_dir(), false)],
            ),
            _ => (guest_command(&bins), Vec::new()),
        };
        mounts.push((target_dir(), false));
        vm::run(&VmRun {
            name: &format!("ebpf {}", kernel.series),
            kernel: &image,
            command,
            env: vec![("RACKHAND_TIER", "ebpf".into()), ("RACKHAND_EXPECT_KERNEL", kernel.series.clone())],
            mounts,
            memory: "2G",
            cpus: 2,
        })?;
    }
    if let (Some(s), Some(bin)) = (&spike, &spike_bin) {
        s.report(bin)?;
    }
    Ok(())
}

fn win() -> Result<()> {
    run_checked(cargo().args([
        "build",
        "--target",
        "x86_64-pc-windows-gnu",
        "-p",
        "rackhand-probe",
        "-p",
        "rackhand-cli",
    ]))?;
    let scripts = workspace_root().join("packaging/windows");
    if scripts.is_dir() {
        run_checked(
            Command::new("pwsh")
                .args(["-NoProfile", "-Command"])
                .arg("$c = New-PesterConfiguration; $c.Run.Path = 'packaging/windows'; $c.Run.Exit = $true; Invoke-Pester -Configuration $c")
                .current_dir(workspace_root()),
        )?;
    } else {
        println!("no packaging/windows scripts yet: Pester tests skipped");
    }
    Ok(())
}

/// `cargo xtask ci release`: the release artifacts are static and a commit builds to the same bytes twice (AC43). Builds the hub
/// and the probe several times, so it is not part of the fast tier.
fn release() -> Result<()> {
    run_checked(cargo().args([
        "nextest",
        "run",
        "-p",
        "xtask",
        "--profile",
        "release",
        "-E",
        "test(release::slow_tests::)",
    ]))
}

fn perf() -> Result<()> {
    run_checked(cargo().args([
        "nextest",
        "run",
        "-p",
        "rackhand-perf",
        "--profile",
        "perf",
        "--release",
        "--no-tests=pass",
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn a_running_binary_replaced_on_disk_is_still_copied() {
        let dir = std::env::temp_dir().join(format!("rackhand-running-exe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("sleeper");
        std::fs::copy("/bin/sleep", &exe).unwrap();
        let mut child = Command::new(&exe).arg("30").spawn().unwrap();
        // what a concurrent build does to the binary it runs from
        std::fs::remove_file(&exe).unwrap();
        let copied = std::fs::copy(running_exe(&child.id().to_string()), dir.join("copy"));
        let _ = child.kill();
        let _ = child.wait();
        assert!(copied.is_ok(), "{copied:?}");
        assert_eq!(std::fs::read(dir.join("copy")).unwrap(), std::fs::read("/bin/sleep").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_tier_fails_with_list_of_tiers() {
        let err = Tier::parse("nope").unwrap_err().to_string();
        for name in
            ["fast", "it", "net", "ebpf", "win", "perf", "release", "lint", "clippy", "unit", "builds", "it-build"]
        {
            assert!(err.contains(name), "`{err}` should name tier `{name}`");
        }
        assert_eq!(Tier::parse("ebpf").unwrap(), Tier::Ebpf);
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn it_shards_split_the_tier_by_the_timed_group() {
        let shard = ItOptions::parse(&strings(&[
            "--archive",
            "/a/it.tar.zst",
            "--bins",
            "/a/bins",
            "--partition",
            "count:2/3",
        ]))
        .unwrap();
        assert_eq!(
            shard,
            ItOptions {
                archive: Some("/a/it.tar.zst".into()),
                bins: Some("/a/bins".into()),
                partition: Some("count:2/3".into()),
                timed: false,
                long: false
            }
        );
        assert_eq!(shard.filter().as_deref(), Some(format!("not ({TIMED})").as_str()));
        assert_eq!(
            shard.nextest_args(std::path::Path::new("/src")),
            strings(&[
                "--archive-file",
                "/a/it.tar.zst",
                "--workspace-remap",
                "/src",
                "--profile",
                "it",
                "--partition",
                "count:2/3",
                "-E",
                &format!("not ({TIMED})"),
            ])
        );
        let timed = ItOptions::parse(&strings(&["--partition", "count:1/2", "--timed"])).unwrap();
        let short_timed = format!("({TIMED}) & not ({LONG})");
        assert_eq!(timed.filter().as_deref(), Some(short_timed.as_str()));
        assert_eq!(
            timed.nextest_args(std::path::Path::new("/src")),
            strings(&["-p", "rackhand-it", "--profile", "it", "--partition", "count:1/2", "-E", &short_timed])
        );
        // the whole tier, as before
        let all = ItOptions::parse(&[]).unwrap();
        assert_eq!(all.filter(), None);
        assert_eq!(all.nextest_args(std::path::Path::new("/src")), strings(&["-p", "rackhand-it", "--profile", "it"]));
        assert!(ItOptions::parse(&strings(&["--archive"])).is_err());
        assert!(ItOptions::parse(&strings(&["--shard", "1"])).is_err());
    }

    #[test]
    fn long_tests_run_only_in_their_own_shards() {
        let shard = |extra: &[&str]| {
            let mut args = vec!["--partition", "count:1/2"];
            args.extend_from_slice(extra);
            ItOptions::parse(&strings(&args)).unwrap().filter().unwrap()
        };
        assert_eq!(shard(&[]), format!("not ({TIMED})"), "the rest leave out the timed group, long tests and all");
        assert_eq!(
            shard(&["--timed"]),
            format!("({TIMED}) & not ({LONG})"),
            "the timed shards leave out the long ones"
        );
        assert_eq!(shard(&["--long"]), LONG);
        assert!(ItOptions::parse(&strings(&["--timed", "--long"])).is_err(), "a shard is timed or long, not both");
        // every long test is in the timed group, so a run of the whole tier still runs them one at a time
        for term in LONG.split('|') {
            let name = term.trim().trim_start_matches("test(=").trim_end_matches(')');
            let module = name.split("::").next().unwrap();
            assert!(TIMED.contains(&format!("test({module}::)")), "{name} is not in the timed group");
        }
    }

    #[test]
    fn unit_leaves_only_the_release_builds_to_builds() {
        assert_eq!(unit_filter(), format!("not ({RELEASE_BUILDS})"));
    }

    #[test]
    fn only_images_this_host_lacks_are_built() {
        let names: Vec<String> = ["sshd", "systemd", "web"].iter().map(|s| s.to_string()).collect();
        let here = ["rackhand-it-sshd:0123456789ab", "rackhand-it-web:ffffffffffff"];
        let build = images_to_build(&names, "0123456789ab", |image| here.contains(&image));
        assert_eq!(build, ["systemd", "web"], "web is here only under another tag");
        assert!(images_to_build(&names, "0123456789ab", |_| true).is_empty());
    }

    #[test]
    fn images_tag_follows_the_image_files() {
        let base = std::env::temp_dir().join(format!("rackhand-images-tag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let make = |name: &str, files: &[(&str, &str)]| {
            let dir = base.join(name);
            for (path, body) in files {
                let p = dir.join(path);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, body).unwrap();
            }
            dir
        };
        let a = make("a", &[("sshd/Dockerfile", "FROM debian:12-slim\n"), ("web/Dockerfile", "FROM alpine:3.20\n")]);
        let same =
            make("same", &[("web/Dockerfile", "FROM alpine:3.20\n"), ("sshd/Dockerfile", "FROM debian:12-slim\n")]);
        let edited =
            make("edited", &[("sshd/Dockerfile", "FROM debian:13-slim\n"), ("web/Dockerfile", "FROM alpine:3.20\n")]);
        let moved =
            make("moved", &[("sshd/Dockerfile", "FROM alpine:3.20\n"), ("web/Dockerfile", "FROM debian:12-slim\n")]);
        let tag = images_tag(&a).unwrap();
        assert_eq!(tag.len(), 12, "{tag}");
        assert!(tag.bytes().all(|b| b.is_ascii_hexdigit()), "{tag}");
        assert_eq!(images_tag(&same).unwrap(), tag, "the same files in another order");
        assert_ne!(images_tag(&edited).unwrap(), tag, "an edited Dockerfile");
        assert_ne!(images_tag(&moved).unwrap(), tag, "the same contents under other names");
        let _ = std::fs::remove_dir_all(&base);
    }
}
