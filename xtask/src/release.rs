//! `cargo xtask release build|repro` (design 5.2, 13, D90, T91): release artifacts built the same way wherever they are built.
//!
//! `build` makes static binaries for each target with the flags that keep the build directory out of them (path remapping, the
//! commit's time for anything that wants a date, no incremental state) and `RACKHAND_RELEASE=1`, which makes the lab's
//! `lab-build` feature (the test release keys) fail the build. It writes the files, the rendered installers and an unsigned
//! `manifest.json` to a directory. It never holds a signing key: the maintainer signs offline (`docs/maintainers/signing.md`).
//!
//! `repro` builds a commit twice, from two copies at different paths, and compares the hashes. `repro --against <dir>` takes the
//! release that `build` left in a directory for the first of the two, so only one more build is needed (D234).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::workspace_root;

pub const LINUX_X86_64: &str = "x86_64-unknown-linux-musl";
pub const LINUX_AARCH64: &str = "aarch64-unknown-linux-musl";
pub const WINDOWS: &str = "x86_64-pc-windows-gnu";

/// What a target builds: package, binary, and the name the release gives it (`<name>-<target>[.exe]`).
fn binaries(target: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    if target == WINDOWS {
        vec![
            ("rackhand-probe", "rackhand-probe", "rackhand-probe"),
            ("rackhand-cli", "rackhand-cli", "rackhand-cli"),
            ("rackhand-release", "rackhand-verify", "rackhand-verify"),
        ]
    } else {
        vec![
            ("rackhand", "rackhand", "rackhand"),
            ("rackhand-probe", "rackhand-probe", "rackhand-probe"),
            ("rackhand-cli", "rackhand-cli", "rackhand-cli"),
            ("rackhand-release", "rackhand-verify", "rackhand-verify"),
        ]
    }
}

fn artifact_name(name: &str, target: &str) -> String {
    if target == WINDOWS { format!("{name}-{target}.exe") } else { format!("{name}-{target}") }
}

/// Where release builds happen: one path, the same on every machine. OpenSSL, built by a build script, keeps the directory it was
/// installed to in the binary (its modules path), so the hub differs byte for byte if its target directory does.
pub fn release_target_dir() -> PathBuf {
    PathBuf::from("/tmp/rackhand-release-target")
}

pub struct Options {
    /// The source tree to build.
    pub src: PathBuf,
    /// Where cargo builds.
    pub target_dir: PathBuf,
    /// Where the release files go.
    pub out: PathBuf,
    pub targets: Vec<String>,
    /// Seconds since the epoch of the commit being built, for `SOURCE_DATE_EPOCH`.
    pub epoch: String,
    /// Only these `<name>` of `<name>-<target>` (for `repro`, which compares the two programs that matter most).
    pub only: Option<Vec<String>>,
    /// The channel the manifest names (13).
    pub channel: rackhand_release::manifest::Channel,
}

fn home(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| {
        let user = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        user.join(default)
    })
}

/// The flags that keep where a build happened out of what it makes: the source tree, the cargo registry and the toolchain are
/// each given a fixed name, for the compiler and for C code built by build scripts.
pub fn rustflags(src: &Path) -> String {
    let (cargo, rustup) = (home("CARGO_HOME", ".cargo"), home("RUSTUP_HOME", ".rustup"));
    format!(
        "--remap-path-prefix={}=/build/src --remap-path-prefix={}=/build/cargo --remap-path-prefix={}=/build/rustup",
        src.display(),
        cargo.display(),
        rustup.display()
    )
}

fn cflags(src: &Path) -> String {
    let (cargo, rustup) = (home("CARGO_HOME", ".cargo"), home("RUSTUP_HOME", ".rustup"));
    [(src, "/build/src"), (cargo.as_path(), "/build/cargo"), (rustup.as_path(), "/build/rustup")]
        .iter()
        .map(|(from, to)| {
            format!("-ffile-prefix-map={}={to} -fdebug-prefix-map={}={to}", from.display(), from.display())
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// What `cargo` is asked for one binary of a release: no features, so nothing test-only is in it.
fn cargo_args(target: &str, package: &str, bin: &str) -> Vec<String> {
    ["build", "--release", "--locked", "-q", "-p", package, "--bin", bin, "--target", target, "--message-format=json"]
        .map(String::from)
        .to_vec()
}

/// The fixed part of a release build's environment: `RACKHAND_RELEASE=1` makes the build scripts refuse the test-only
/// features (`lab-build`, `test-smtp-roots`).
fn release_env() -> [(&'static str, &'static str); 5] {
    [("RACKHAND_RELEASE", "1"), ("CARGO_INCREMENTAL", "0"), ("ZERO_AR_DATE", "1"), ("TZ", "UTC"), ("LC_ALL", "C")]
}

/// `cargo build --release --locked` of one binary for one target, as a release is built; returns its path. `ebpf` is the
/// eBPF object a Linux probe embeds.
fn cargo_build(o: &Options, target: &str, package: &str, bin: &str, ebpf: Option<&Path>) -> Result<PathBuf> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut command = Command::new(cargo);
    match ebpf {
        Some(object) => command.env("RACKHAND_PROBE_EBPF", object),
        None => command.env_remove("RACKHAND_PROBE_EBPF"),
    };
    let out = command
        .current_dir(&o.src)
        .args(cargo_args(target, package, bin))
        .arg("--target-dir")
        .arg(&o.target_dir)
        .envs(release_env())
        .env("SOURCE_DATE_EPOCH", &o.epoch)
        .env("CARGO_ENCODED_RUSTFLAGS", rustflags(&o.src).replace(' ', "\x1f"))
        .env_remove("RUSTFLAGS")
        .env("CFLAGS", cflags(&o.src))
        .stderr(Stdio::inherit())
        .output()
        .context("running cargo")?;
    if !out.status.success() {
        bail!("building {bin} for {target} failed");
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .with_context(|| format!("cargo made no executable for {bin}"))
}

/// What the program headers of an ELF file say: it asks for no interpreter and needs no shared library.
pub fn elf_is_static(bytes: &[u8]) -> Result<bool, String> {
    let u16_at = |at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let u64_at = |at: usize| bytes.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])) as usize);
    if bytes.get(..4) != Some(b"\x7fELF") || bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
        return Err("not a 64-bit little-endian ELF file".into());
    }
    let (off, size, count) = (u64_at(0x20), u16_at(0x36), u16_at(0x38));
    let (Some(off), Some(size), Some(count)) = (off, size, count) else { return Err("truncated ELF header".into()) };
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const DT_NEEDED: usize = 1;
    for i in 0..count {
        let at = off + i * size;
        let (Some(kind), Some(p_off), Some(p_size)) = (u32_at(at), u64_at(at + 8), u64_at(at + 32)) else {
            return Err("truncated program header".into());
        };
        if kind == PT_INTERP {
            return Ok(false);
        }
        if kind == PT_DYNAMIC {
            let mut entry = p_off;
            while entry + 16 <= p_off + p_size {
                match u64_at(entry) {
                    Some(0) | None => break,
                    Some(DT_NEEDED) => return Ok(false),
                    _ => entry += 16,
                }
            }
        }
    }
    Ok(true)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// A zip of `files` (name, bytes), stored without compression, in the order given, with the fixed time of 1980-01-01: the same
/// bytes for the same files wherever it is made.
pub fn zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    const DOS_TIME: u16 = 0;
    const DOS_DATE: u16 = (1 << 5) | 1;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let (crc, size, offset) = (crc32(data), data.len() as u32, out.len() as u32);
        let name_bytes = name.as_bytes();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&DOS_TIME.to_le_bytes());
        central.extend_from_slice(&DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The shipped Windows scripts as the files of the zip the installer unpacks into `C:\Program Files\Rackhand`, sorted by name.
fn windows_scripts(src: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let base = src.join("packaging/windows");
    let mut files = vec![("dispatch.ps1".to_string(), std::fs::read(base.join("dispatch.ps1"))?)];
    for dir in ["scripts", "schemas"] {
        let mut names: Vec<_> =
            std::fs::read_dir(base.join(dir))?.filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
        names.sort();
        for name in names {
            files.push((format!("{dir}/{}", name.to_string_lossy()), std::fs::read(base.join(dir).join(&name))?));
        }
    }
    Ok(files)
}

/// Builds every selected artifact of `o.targets` into `o.out`; returns the file names and hashes.
pub fn build(o: &Options) -> Result<BTreeMap<String, String>> {
    std::fs::create_dir_all(&o.out)?;
    let wanted = |name: &str| o.only.as_ref().is_none_or(|only| only.iter().any(|n| n == name));
    // a Linux probe carries the eBPF capture (T68), built once with the same path remaps as the rest
    let ebpf = if wanted("rackhand-probe") && o.targets.iter().any(|t| t != WINDOWS) {
        let dir = o.src.join("crates").join("rackhand-probe-ebpf");
        let object = crate::ebpf::build_in(&dir, &o.target_dir.join("rackhand-probe-ebpf"), Some(&rustflags(&o.src)))?;
        Some((std::fs::read(&object)?, object))
    } else {
        None
    };
    for target in &o.targets {
        for (package, bin, name) in binaries(target) {
            if !wanted(name) {
                continue;
            }
            let embeds = ebpf.as_ref().filter(|_| package == "rackhand-probe" && target != WINDOWS);
            let built = cargo_build(o, target, package, bin, embeds.map(|(_, path)| path.as_path()))?;
            // a release binary needs nothing of the machine it runs on (AC43)
            if target != WINDOWS {
                let bytes = std::fs::read(&built).with_context(|| built.display().to_string())?;
                if elf_is_static(&bytes) != Ok(true) {
                    bail!("{bin} for {target} isn't statically linked");
                }
                if let Some((object, _)) = embeds {
                    if !crate::ebpf::carries(&bytes, object) {
                        bail!("{bin} for {target} doesn't carry the eBPF capture");
                    }
                }
            }
            std::fs::copy(&built, o.out.join(artifact_name(name, target)))
                .with_context(|| format!("copying {}", built.display()))?;
        }
    }
    if o.only.is_none() {
        let packaging = o.src.join("packaging");
        for (from, name) in [
            ("systemd/rackhand-hub.service", "rackhand-hub.service"),
            ("systemd/rackhand-probe.service", "rackhand-probe.service"),
            ("systemd/rackhand-probe-helper.service", "rackhand-probe-helper.service"),
            ("systemd/rackhand-relay.service", "rackhand-relay.service"),
            ("systemd/rackhand-updater.path", "rackhand-updater.path"),
            ("systemd/rackhand-updater.service", "rackhand-updater.service"),
            ("systemd/rackhand-relay-updater.path", "rackhand-relay-updater.path"),
            ("systemd/rackhand-relay-updater.service", "rackhand-relay-updater.service"),
            ("openrc/rackhand-probe", "rackhand-probe.openrc"),
            ("openrc/rackhand-probe-helper", "rackhand-probe-helper.openrc"),
        ] {
            std::fs::copy(packaging.join(from), o.out.join(name)).with_context(|| from.to_string())?;
        }
        let version = std::fs::read_to_string(o.src.join("Cargo.toml"))?
            .lines()
            .find_map(|l| l.strip_prefix("version = ").map(|v| v.trim_matches('"').to_string()))
            .context("the workspace version")?;
        let verify_hash = |target: &str| {
            std::fs::read(o.out.join(artifact_name("rackhand-verify", target)))
                .map(|b| sha256(&b))
                .unwrap_or_else(|_| "0".repeat(64))
        };
        let script = std::fs::read_to_string(packaging.join("install.sh"))?
            .replace("__VERSION__", &version)
            .replace("__VERIFY_SHA256_X86_64__", &verify_hash(LINUX_X86_64))
            .replace("__VERIFY_SHA256_AARCH64__", &verify_hash(LINUX_AARCH64));
        std::fs::write(o.out.join("install.sh"), script)?;
        // the site bootstrap on a Proxmox host (7.7.4)
        let lxc = std::fs::read_to_string(packaging.join("rackhand-lxc.sh"))?.replace("__VERSION__", &version);
        std::fs::write(o.out.join("rackhand-lxc.sh"), lxc)?;
        if o.targets.iter().any(|t| t == WINDOWS) {
            let script = std::fs::read_to_string(packaging.join("windows/install.ps1"))?
                .replace("__VERSION__", &version)
                .replace("__VERIFY_SHA256__", &verify_hash(WINDOWS));
            std::fs::write(o.out.join("install.ps1"), script)?;
            std::fs::write(o.out.join("rackhand-windows-scripts.zip"), zip(&windows_scripts(&o.src)?))?;
        }
        let manifest = rackhand_release::manifest::Manifest::of_dir(&version, &o.out)?.with_channel(o.channel);
        std::fs::write(o.out.join(rackhand_release::manifest::NAME), manifest.to_json())?;
    }
    let mut hashes = BTreeMap::new();
    for entry in std::fs::read_dir(&o.out)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            hashes.insert(entry.file_name().to_string_lossy().into_owned(), sha256(&std::fs::read(entry.path())?));
        }
    }
    Ok(hashes)
}

fn commit_epoch(src: &Path) -> Result<String> {
    if let Ok(e) = std::env::var("SOURCE_DATE_EPOCH") {
        return Ok(e);
    }
    let out = Command::new("git").current_dir(src).args(["log", "-1", "--format=%ct"]).output().context("git log")?;
    if !out.status.success() {
        bail!("git log failed; set SOURCE_DATE_EPOCH");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn parse_targets(args: &[String]) -> Result<Vec<String>> {
    let mut targets = vec![LINUX_X86_64.to_string()];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--targets" {
            let list = it.next().context("--targets takes a comma-separated list")?;
            targets = list.split(',').map(str::to_string).collect();
        }
    }
    for t in &targets {
        if ![LINUX_X86_64, LINUX_AARCH64, WINDOWS].contains(&t.as_str()) {
            bail!("no release target {t}; targets: {LINUX_X86_64}, {LINUX_AARCH64}, {WINDOWS}");
        }
    }
    Ok(targets)
}

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// `--channel stable|beta` (stable when it isn't given).
fn parse_channel(args: &[String]) -> Result<rackhand_release::manifest::Channel> {
    use rackhand_release::manifest::Channel;
    match option(args, "--channel") {
        None | Some("stable") => Ok(Channel::Stable),
        Some("beta") => Ok(Channel::Beta),
        Some(other) => bail!("--channel is stable or beta, not `{other}`"),
    }
}

/// `--against <dir>`, the only thing `release repro` takes.
fn parse_against(args: &[String]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, dir] if flag == "--against" => Ok(Some(PathBuf::from(dir))),
        _ => bail!("usage: cargo xtask release repro [--against <dir>]"),
    }
}

/// `release build [--out <dir>] [--targets <list>] [--channel stable|beta]`.
fn build_command(args: &[String]) -> Result<()> {
    let src = workspace_root();
    let out = option(args, "--out").map(PathBuf::from).unwrap_or_else(|| src.join("dist"));
    // a release is built in the fixed directory, clean: another path changes what OpenSSL embeds in the hub
    let target_dir = option(args, "--target-dir").map(PathBuf::from).unwrap_or_else(release_target_dir);
    let o = Options {
        epoch: commit_epoch(&src)?,
        src,
        target_dir,
        out,
        targets: parse_targets(args)?,
        only: None,
        channel: parse_channel(args)?,
    };
    let hashes = build(&o)?;
    for (name, hash) in hashes {
        println!("{hash}  {name}");
    }
    Ok(())
}

/// A copy of the commit's files at `dir` (a tag's source, without a `.git`).
fn export(src: &Path, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let archive = Command::new("git")
        .current_dir(src)
        .args(["archive", "--format=tar", "HEAD"])
        .stdout(Stdio::piped())
        .spawn()
        .context("git archive")?;
    let status = Command::new("tar")
        .arg("-x")
        .arg("-C")
        .arg(dir)
        .stdin(archive.stdout.context("git archive output")?)
        .status()
        .context("tar")?;
    if !status.success() {
        bail!("unpacking the source failed");
    }
    Ok(())
}

/// The artifacts `repro` builds and compares.
pub const REPRO: [&str; 2] = ["rackhand", "rackhand-probe"];

/// The hashes of [`REPRO`] as `release build` left them in `dir`.
fn released_hashes(dir: &Path) -> Result<BTreeMap<String, String>> {
    REPRO
        .iter()
        .map(|name| {
            let file = artifact_name(name, LINUX_X86_64);
            let path = dir.join(&file);
            let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            Ok((file, sha256(&bytes)))
        })
        .collect()
}

/// Two builds of [`REPRO`] from the last commit, made in different directories, as each build's hashes. The first is the release
/// in `against` when one is given (D234); otherwise both are built here.
pub fn repro_hashes(against: Option<&Path>) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>)> {
    // read before anything is built, so a wrong directory fails at once
    let released = against.map(released_hashes).transpose()?;
    let src = workspace_root();
    let epoch = commit_epoch(&src)?;
    // RACKHAND_REPRO_KEEP=<dir> leaves the builds there, to find what differs
    let keep = std::env::var_os("RACKHAND_REPRO_KEEP").map(PathBuf::from);
    let base =
        keep.clone().unwrap_or_else(|| std::env::temp_dir().join(format!("rackhand-repro-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&base);
    let build_in = |which: &str| -> Result<BTreeMap<String, String>> {
        let dir = base.join(which);
        let tree = dir.join("source");
        export(&src, &tree)?;
        // each build starts from nothing in the same directory, so the only difference between them is where the source is
        let _ = std::fs::remove_dir_all(release_target_dir());
        let o = Options {
            src: tree,
            target_dir: release_target_dir(),
            out: dir.join("out"),
            targets: vec![LINUX_X86_64.to_string()],
            epoch: epoch.clone(),
            only: Some(REPRO.iter().map(|s| s.to_string()).collect()),
            channel: Default::default(),
        };
        let hashes = build(&o)?;
        let _ = std::fs::remove_dir_all(release_target_dir());
        Ok(hashes)
    };
    let first = match released {
        Some(hashes) => hashes,
        None => build_in("first")?,
    };
    let second = build_in("second-in-another-place")?;
    if keep.is_none() {
        let _ = std::fs::remove_dir_all(&base);
    }
    Ok((first, second))
}

/// The names whose hash isn't the same in both builds, or that only one of them has.
fn differing(first: &BTreeMap<String, String>, second: &BTreeMap<String, String>) -> Vec<String> {
    let names: BTreeSet<&String> = first.keys().chain(second.keys()).collect();
    names.into_iter().filter(|n| first.get(*n) != second.get(*n)).cloned().collect()
}

/// `release repro [--against <dir>]`: prints the hashes of two builds of the last commit and fails when any differs.
fn repro_command(args: &[String]) -> Result<()> {
    let against = parse_against(args)?;
    let (first, second) = repro_hashes(against.as_deref())?;
    for (name, hash) in &first {
        let other = second.get(name).map(String::as_str).unwrap_or("missing");
        println!("{hash}  {name}\n{other}  {name} (second build)");
    }
    let differ = differing(&first, &second);
    if differ.is_empty() { Ok(()) } else { bail!("the two builds differ: {}", differ.join(", ")) }
}

pub fn run(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("build") => build_command(&args[1..]),
        Some("repro") => repro_command(&args[1..]),
        _ => bail!(
            "usage: cargo xtask release build [--out <dir>] [--targets <list>] [--channel stable|beta] | release repro [--against <dir>]"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal 64-bit little-endian ELF with the given program headers (type, offset, size) and a dynamic section.
    fn elf(headers: &[(u32, u64, u64)], dynamic: &[(u64, u64)]) -> Vec<u8> {
        let phoff = 64usize;
        let data_at = phoff + headers.len() * 56;
        let mut out = vec![0u8; data_at];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out[0x38..0x3a].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for (i, (kind, off, size)) in headers.iter().enumerate() {
            let at = phoff + i * 56;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 8..at + 16].copy_from_slice(&(data_at as u64 + off).to_le_bytes());
            out[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        }
        for (tag, value) in dynamic {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    #[test]
    fn release_elf_checks_find_an_interpreter_or_a_needed_library() {
        // a static program: loadable segments only
        assert_eq!(elf_is_static(&elf(&[(1, 0, 0)], &[])), Ok(true));
        // static-pie: a dynamic section for its own relocation, naming no library
        assert_eq!(elf_is_static(&elf(&[(1, 0, 0), (2, 0, 32)], &[(0x1d, 0), (0, 0)])), Ok(true));
        // a dynamically linked program: an interpreter, or only a needed library
        assert_eq!(elf_is_static(&elf(&[(3, 0, 0), (1, 0, 0)], &[])), Ok(false));
        assert_eq!(elf_is_static(&elf(&[(2, 0, 32)], &[(1, 1), (0, 0)])), Ok(false));
        assert!(elf_is_static(b"MZ\x90\0").is_err());
        assert!(elf_is_static(&[]).is_err());
    }

    #[test]
    fn the_zip_is_the_same_for_the_same_files_and_unpacks() {
        let files = vec![("a.txt".to_string(), b"hello".to_vec()), ("dir/b.txt".to_string(), vec![0u8; 1000])];
        let first = zip(&files);
        assert_eq!(first, zip(&files), "no time or order of ours in it");
        assert_eq!(&first[..4], b"PK\x03\x04");
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926, "the standard check value");
        // the end record says two entries
        let end = first.len() - 22;
        assert_eq!(&first[end..end + 4], b"PK\x05\x06");
        assert_eq!(u16::from_le_bytes([first[end + 10], first[end + 11]]), 2);
    }

    #[test]
    fn rustflags_name_the_source_the_registry_and_the_toolchain() {
        let flags = rustflags(Path::new("/tmp/some/src"));
        assert!(flags.contains("--remap-path-prefix=/tmp/some/src=/build/src"), "{flags}");
        assert!(flags.contains("=/build/cargo") && flags.contains("=/build/rustup"), "{flags}");
        assert!(cflags(Path::new("/tmp/some/src")).contains("-ffile-prefix-map=/tmp/some/src=/build/src"));
    }

    #[test]
    fn the_channel_is_stable_unless_beta_is_asked_for() {
        use rackhand_release::manifest::Channel;
        assert_eq!(parse_channel(&[]).unwrap(), Channel::Stable);
        assert_eq!(parse_channel(&["--channel".into(), "stable".into()]).unwrap(), Channel::Stable);
        assert_eq!(parse_channel(&["--channel".into(), "beta".into()]).unwrap(), Channel::Beta);
        assert!(parse_channel(&["--channel".into(), "nightly".into()]).is_err());
    }

    /// D113, T97: a release names no features, so no test-only one (`lab-build`, `test-smtp-roots`) is ever in it, and
    /// `RACKHAND_RELEASE=1` makes the build scripts refuse them if they were.
    #[test]
    fn release_builds_name_no_features() {
        for target in [LINUX_X86_64, LINUX_AARCH64, WINDOWS] {
            for (package, bin, _) in binaries(target) {
                let args = cargo_args(target, package, bin);
                assert!(args.iter().all(|a| !a.contains("features")), "{target} {bin}: {args:?}");
                assert!(args.contains(&"--release".to_string()) && args.contains(&"--locked".to_string()));
            }
        }
        assert!(release_env().contains(&("RACKHAND_RELEASE", "1")));
    }

    /// D234: `--against <dir>` takes the first build from a directory, and nothing else is taken for it, so a typo can't
    /// pass for a check of the files that are there.
    #[test]
    fn repro_compares_with_a_directory_only_when_one_is_named() {
        let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_against(&[]).unwrap(), None);
        assert_eq!(parse_against(&args(&["--against", "dist"])).unwrap(), Some(PathBuf::from("dist")));
        for wrong in [&["--against"][..], &["--agianst", "dist"], &["dist"], &["--against", "dist", "more"]] {
            assert!(parse_against(&args(wrong)).is_err(), "{wrong:?}");
        }
    }

    /// D234: the first build is the files as they are in the directory, and one that isn't there is an error, not a match.
    #[test]
    fn repro_reads_the_hashes_of_the_release_in_a_directory() {
        let dir = std::env::temp_dir().join(format!("rackhand-against-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (hub, probe) = (artifact_name("rackhand", LINUX_X86_64), artifact_name("rackhand-probe", LINUX_X86_64));
        std::fs::write(dir.join(&hub), b"the hub").unwrap();
        std::fs::write(dir.join("install.sh"), b"not compared").unwrap();
        let missing = released_hashes(&dir).unwrap_err();
        assert!(format!("{missing:#}").contains(&probe), "{missing:#}");
        std::fs::write(dir.join(&probe), b"the probe").unwrap();
        let hashes = released_hashes(&dir).unwrap();
        assert_eq!(hashes, BTreeMap::from([(hub, sha256(b"the hub")), (probe, sha256(b"the probe"))]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hash_that_differs_or_is_in_one_build_only_is_found() {
        let of = |list: &[(&str, &str)]| {
            list.iter().map(|(n, h)| (n.to_string(), h.to_string())).collect::<BTreeMap<_, _>>()
        };
        let first = of(&[("hub", "aa"), ("probe", "bb")]);
        assert_eq!(differing(&first, &first), Vec::<String>::new());
        assert_eq!(differing(&first, &of(&[("hub", "aa"), ("probe", "cc")])), ["probe"]);
        assert_eq!(differing(&first, &of(&[("hub", "aa")])), ["probe"]);
        assert_eq!(differing(&of(&[("hub", "aa")]), &first), ["probe"]);
    }

    #[test]
    fn unknown_targets_are_refused() {
        assert!(parse_targets(&["--targets".into(), "i686-pc-windows-msvc".into()]).is_err());
        assert_eq!(parse_targets(&[]).unwrap(), [LINUX_X86_64]);
        assert_eq!(parse_targets(&["--targets".into(), format!("{LINUX_X86_64},{WINDOWS}")]).unwrap().len(), 2);
    }
}

#[cfg(test)]
mod slow_tests {
    use super::*;

    fn target_dir() -> PathBuf {
        std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| workspace_root().join("target"))
    }

    /// AC43: every artifact of the release is static: no interpreter, no shared library to need. This builds them as a release
    /// is built (`cargo xtask ci release`).
    #[test]
    fn artifacts_are_static() {
        let src = workspace_root();
        let out = std::env::temp_dir().join(format!("rackhand-static-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let o = Options {
            epoch: commit_epoch(&src).unwrap(),
            src,
            target_dir: target_dir(),
            out: out.clone(),
            targets: vec![LINUX_X86_64.to_string()],
            only: None,
            channel: Default::default(),
        };
        let hashes = build(&o).unwrap();
        for name in ["rackhand", "rackhand-probe", "rackhand-cli", "rackhand-verify"] {
            let file = format!("{name}-{LINUX_X86_64}");
            assert!(hashes.contains_key(&file), "{file} is a release artifact");
            let bytes = std::fs::read(out.join(&file)).unwrap();
            assert_eq!(elf_is_static(&bytes), Ok(true), "{file} is statically linked");
        }
        // the manifest lists exactly what is there, and the installer has its verifier's hash in it
        let manifest =
            rackhand_release::manifest::Manifest::parse(&std::fs::read_to_string(out.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest.check_dir(&out), Ok(()));
        let install = std::fs::read_to_string(out.join("install.sh")).unwrap();
        assert!(!install.contains("__VERIFY_SHA256") && !install.contains("__VERSION__"), "the installer is rendered");
        let lxc = std::fs::read_to_string(out.join("rackhand-lxc.sh")).unwrap();
        assert!(!lxc.contains("__VERSION__"), "and the LXC script (7.7.4)");
        for unit in ["rackhand-updater.path", "rackhand-updater.service"] {
            assert!(out.join(unit).is_file(), "{unit} ships with the release");
        }
        let _ = std::fs::remove_dir_all(&out);
    }

    /// AC43: building the same commit in two places gives the same bytes, for the hub and the probe.
    mod repro {
        #[test]
        fn two_builds_identical_hashes() {
            let (first, second) = super::super::repro_hashes(None).unwrap();
            // the names sort as strings: `rackhand-probe-...` before `rackhand-x86_64-...`
            assert_eq!(
                first.keys().collect::<Vec<_>>(),
                [&format!("rackhand-probe-{}", super::LINUX_X86_64), &format!("rackhand-{}", super::LINUX_X86_64)]
            );
            assert_eq!(first, second, "the hash of each artifact is the same from the other directory");
        }
    }
}
