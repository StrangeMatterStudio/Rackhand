//! Helpers for the integration tier: workspace binaries, and containers removed when dropped.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

/// Builds a workspace binary (once per test process) and returns its path.
pub fn binary(package: &str, bin: &str) -> PathBuf {
    build(package, bin, None)
}

/// The same without its symbols, as a release ships it, for a container.
pub fn container_binary(package: &str, bin: &str) -> PathBuf {
    stripped(&build(package, bin, None))
}

/// The same, as a static musl binary (for Alpine containers).
pub fn musl_binary(package: &str, bin: &str) -> PathBuf {
    stripped(&build(package, bin, Some("x86_64-unknown-linux-musl")))
}

/// `exe` without its symbols, kept next to it for the other test processes. With them the probe is 270 MB: two dozen
/// containers each writing a copy left the disk minutes behind, and everything that syncs (a container's systemd
/// booting, the hub's database) waited for it.
pub fn stripped(exe: &std::path::Path) -> PathBuf {
    static STRIPPING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = STRIPPING.lock().unwrap_or_else(|e| e.into_inner());
    let meta = std::fs::metadata(exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let built = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    // Named for the build it came from: another build of the same path never finds it.
    let out = exe.with_extension(format!("{built}-{}.stripped", meta.len()));
    if !out.exists() {
        let part = exe.with_extension(format!("{}.part", std::process::id()));
        let strip = Command::new("strip").arg("-o").arg(&part).arg(exe).status();
        assert!(strip.is_ok_and(|s| s.success()), "strip {}", exe.display());
        std::fs::rename(&part, &out).unwrap();
    }
    out
}

/// A host binary built with `features`, copied out of the target directory (a later build without the features writes
/// the same path).
pub fn binary_with(package: &str, bin: &str, features: &str) -> PathBuf {
    static BUILT: OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> = OnceLock::new();
    let key = format!("{bin}+{features}");
    let cache = BUILT.get_or_init(Default::default);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.get(&key) {
        return p.clone();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "-q", "-p", package, "--bin", bin, "--features", features, "--message-format=json"])
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cargo build {bin}: {e}"));
    assert!(out.status.success(), "building {bin} with {features} failed");
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("no executable for {bin}"));
    let copy = std::env::temp_dir().join(format!("{bin}-{}-{}", features.replace([',', '/'], "-"), std::process::id()));
    std::fs::copy(&built, &copy).unwrap_or_else(|e| panic!("copying {bin}: {e}"));
    cache.insert(key, copy.clone());
    copy
}

/// A static musl binary built with `features`, copied out of the target directory (a later build without the
/// features writes the same path).
pub fn musl_binary_with(package: &str, bin: &str, features: &str) -> PathBuf {
    static BUILT: OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> = OnceLock::new();
    let key = format!("{bin}+{features}");
    let cache = BUILT.get_or_init(Default::default);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.get(&key) {
        return p.clone();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "-q", "-p", package, "--bin", bin, "--features", features, "--message-format=json"])
        .args(["--target", "x86_64-unknown-linux-musl"])
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cargo build {bin}: {e}"));
    assert!(out.status.success(), "building {bin} with {features} failed");
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("no executable for {bin}"));
    let copy = std::env::temp_dir().join(format!("{bin}-{}-{}", features.replace([',', '/'], "-"), std::process::id()));
    std::fs::copy(stripped(&built), &copy).unwrap_or_else(|e| panic!("copying {bin}: {e}"));
    cache.insert(key, copy.clone());
    copy
}

fn build(package: &str, bin: &str, target: Option<&str>) -> PathBuf {
    static BUILT: OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> = OnceLock::new();
    let key = format!("{bin}@{}", target.unwrap_or("host"));
    let cache = BUILT.get_or_init(Default::default);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.get(&key) {
        return p.clone();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "-q", "-p", package, "--bin", bin, "--message-format=json"]);
    if let Some(t) = target {
        cmd.args(["--target", t]);
    }
    let out = cmd.stderr(Stdio::inherit()).output().unwrap_or_else(|e| panic!("cargo build {bin}: {e}"));
    assert!(out.status.success(), "building {bin} failed");
    let path = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("no executable for {bin}"));
    cache.insert(key, path.clone());
    path
}

/// A running container from a `rackhand-it-<image>` image, removed on drop.
pub struct Container {
    pub name: String,
}

impl Container {
    pub fn start(image: &str) -> Container {
        Container::start_with(image, &[])
    }

    /// With systemd as PID 1, as the S11 containers ran.
    pub fn start_systemd(image: &str) -> Container {
        Container::start_systemd_with(image, &[])
    }

    /// The same, with more `docker run` arguments.
    pub fn start_systemd_with(image: &str, extra: &[&str]) -> Container {
        let mut args = vec![
            "--privileged",
            "--cgroupns=host",
            "-v",
            "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
        ];
        args.extend_from_slice(extra);
        let c = Container::start_with(image, &args);
        // Booted before the test uses it: under the tier's load a container's systemd can take a while, and a test
        // racing its boot (systemd-run blocks until the boot ends) fails in ways that say nothing about Rackhand.
        let start = std::time::Instant::now();
        while !c.root("systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'").status.success() {
            if start.elapsed() > std::time::Duration::from_secs(60) {
                let state = c.root("systemctl is-system-running; systemctl list-jobs --no-pager | head -20");
                panic!("{image}: systemd didn't finish booting in 60 s: {}", String::from_utf8_lossy(&state.stdout));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        c
    }

    pub fn start_with(image: &str, extra: &[&str]) -> Container {
        let name = format!("rackhand-it-{image}-{}-{}", run_tag(), ulid_like());
        let out = Command::new("docker")
            .args(["run", "-d", "--name", &name])
            .args(network_args(extra, own_network()))
            .args(extra)
            .arg(image_ref(image))
            .output();
        let out = out.unwrap_or_else(|e| panic!("docker run: {e}"));
        assert!(
            out.status.success(),
            "docker run {image}: {} (run `cargo xtask it-images`)",
            String::from_utf8_lossy(&out.stderr)
        );
        Container { name }
    }

    pub fn copy_in(&self, from: &std::path::Path, to: &str) {
        let out = Command::new("docker")
            .arg("cp")
            .arg(from)
            .arg(format!("{}:{to}", self.name))
            .output()
            .unwrap_or_else(|e| panic!("docker cp: {e}"));
        assert!(out.status.success(), "docker cp: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Runs a command as `user` (or root), with optional standard input.
    pub fn exec(&self, user: Option<&str>, args: &[&str], stdin: Option<&[u8]>) -> Output {
        use std::io::Write;
        let mut cmd = Command::new("docker");
        cmd.arg("exec").arg("-i");
        if let Some(u) = user {
            cmd.args(["-u", u]);
        }
        cmd.arg(&self.name).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap_or_else(|e| panic!("docker exec: {e}"));
        if let Some(mut input) = child.stdin.take() {
            if let Some(bytes) = stdin {
                let _ = input.write_all(bytes);
            }
        }
        child.wait_with_output().unwrap_or_else(|e| panic!("docker exec: {e}"))
    }

    /// The container's address and the test process's address as the container sees it (where the test connects
    /// from and serves on): its network's gateway when the test runs on the Docker host, or the test process's own
    /// address when it runs in a container on the same network (D223).
    pub fn ip_and_gateway(&self) -> (String, String) {
        let out = Command::new("docker")
            .args([
                "inspect",
                "-f",
                "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAddress}} {{$v.Gateway}}{{end}}",
                &self.name,
            ])
            .output()
            .unwrap_or_else(|e| panic!("docker inspect: {e}"));
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut parts = text.split(' ');
        let (Some(network), Some(ip), Some(gw)) = (parts.next(), parts.next(), parts.next()) else {
            panic!("no address: {text}")
        };
        (ip.to_string(), host_address(network, gw, own_network()))
    }

    /// Starts a command as `user` in the background (`docker exec -d`); it lives until it ends or is killed.
    pub fn spawn_detached(&self, user: &str, script: &str) {
        let out = Command::new("docker")
            .args(["exec", "-d", "-u", user, &self.name, "sh", "-c", script])
            .output()
            .unwrap_or_else(|e| panic!("docker exec -d: {e}"));
        assert!(out.status.success(), "docker exec -d: {}", String::from_utf8_lossy(&out.stderr));
    }

    pub fn root(&self, script: &str) -> Output {
        self.exec(None, &["sh", "-c", script], None)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.name]).output();
    }
}

fn ulid_like() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

/// The integration image `name` at the tag `cargo xtask it-images` gave it (D221): `RACKHAND_IT_TAG`, which `ci it`
/// sets to the images' content tag, or `latest` when run by hand.
pub fn image_ref(name: &str) -> String {
    image_ref_with(name, std::env::var("RACKHAND_IT_TAG").ok().as_deref())
}

fn image_ref_with(name: &str, tag: Option<&str>) -> String {
    let tag = tag.filter(|t| !t.is_empty()).unwrap_or("latest");
    format!("rackhand-it-{name}:{tag}")
}

/// A random tag for this test process, for the names of the Docker objects it makes (D221). A process id is not
/// enough: every runner container has its own process ids, and runners share one Docker daemon.
pub fn run_tag() -> &'static str {
    use std::hash::{BuildHasher, Hasher};
    static TAG: OnceLock<String> = OnceLock::new();
    TAG.get_or_init(|| {
        // RandomState is seeded from the operating system's random source once per process
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(ulid_like());
        format!("{:012x}", h.finish() & 0xffff_ffff_ffff)
    })
}

/// Where the test process sits relative to the Docker daemon its containers run on (D223). On the daemon's own host
/// (a developer machine) containers go on the default bridge and reach the test process at their network's gateway.
/// Inside a container on that daemon (a CI runner) the default bridge is isolated from the test process's network and
/// its gateway is the daemon's host, so containers go on the test process's own network and reach it at its address
/// there. `None` on the daemon's host.
fn own_network() -> Option<&'static OwnNetwork> {
    static OWN: OnceLock<Option<OwnNetwork>> = OnceLock::new();
    OWN.get_or_init(|| {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let id = container_id_from_mountinfo(&mountinfo)
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string()))?;
        let out = Command::new("docker")
            .args([
                "inspect",
                "-f",
                "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAddress}}\n{{end}}",
                &id,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        own_network_from_inspect(&String::from_utf8_lossy(&out.stdout))
    })
    .as_ref()
}

/// The test process's network on the daemon and its address there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnNetwork {
    name: String,
    ip: String,
}

/// The id of the container this process runs in, from the bind mounts Docker gives every container (`hostname`,
/// `hosts`, `resolv.conf` under `.../containers/<id>/`).
fn container_id_from_mountinfo(mountinfo: &str) -> Option<String> {
    mountinfo.lines().find_map(|line| {
        let root = line.split_whitespace().nth(3)?;
        let (_, rest) = root.split_once("/containers/")?;
        let id = rest.split('/').next()?;
        (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_string())
    })
}

/// The first network with an address in `docker inspect`'s `<name> <ip>` lines.
fn own_network_from_inspect(text: &str) -> Option<OwnNetwork> {
    text.lines().find_map(|line| {
        let (name, ip) = line.trim().split_once(' ')?;
        let ip = ip.trim();
        (!name.is_empty() && !ip.is_empty()).then(|| OwnNetwork { name: name.to_string(), ip: ip.to_string() })
    })
}

/// The `docker run` network arguments for a test container: none on the daemon's host, or when the test names its
/// own network; otherwise the test process's network.
fn network_args(extra: &[&str], own: Option<&OwnNetwork>) -> Vec<String> {
    let names_one = extra
        .iter()
        .any(|a| matches!(*a, "--network" | "--net") || a.starts_with("--network=") || a.starts_with("--net="));
    match own {
        Some(own) if !names_one => vec!["--network".to_string(), own.name.clone()],
        _ => Vec::new(),
    }
}

/// The address a container on `network` reaches the test process at: the test process's own address when the
/// container is on its network, else the network's gateway.
fn host_address(network: &str, gateway: &str, own: Option<&OwnNetwork>) -> String {
    match own {
        Some(own) if own.name == network => own.ip.clone(),
        _ => gateway.to_string(),
    }
}

/// A static musl binary built with `features` and told it is `version` (`RACKHAND_PROBE_VERSION`, which a `lab-build` of
/// the probe honors), to play a newer release in the update tests.
pub fn musl_binary_versioned(package: &str, bin: &str, features: &str, version: &str) -> PathBuf {
    musl_binary_versioned_by(package, bin, features, "RACKHAND_PROBE_VERSION", version)
}

/// The same, with the version in `var` (`RACKHAND_LAB_VERSION` for `rackhand`).
pub fn musl_binary_versioned_by(package: &str, bin: &str, features: &str, var: &str, version: &str) -> PathBuf {
    static BUILT: OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> = OnceLock::new();
    let key = format!("{bin}+{features}@{version}");
    let cache = BUILT.get_or_init(Default::default);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.get(&key) {
        return p.clone();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "-q", "-p", package, "--bin", bin, "--features", features, "--message-format=json"])
        .args(["--target", "x86_64-unknown-linux-musl"])
        .args(["--config", &format!("env.{var}=\"{version}\"")])
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cargo build {bin}: {e}"));
    assert!(out.status.success(), "building {bin} {version} failed");
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("no executable for {bin}"));
    let copy = std::env::temp_dir().join(format!("{bin}-{version}-{}", std::process::id()));
    std::fs::copy(stripped(&built), &copy).unwrap_or_else(|e| panic!("copying {bin}: {e}"));
    // the next build of the same path, without the version, mustn't be taken for this one
    cache.insert(key, copy.clone());
    copy
}

/// A host binary built with `features` and `var=version` in its build's environment (a lab build that plays a newer release).
pub fn binary_versioned(package: &str, bin: &str, features: &str, var: &str, version: &str) -> PathBuf {
    static BUILT: OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> = OnceLock::new();
    let key = format!("{bin}+{features}@{version}");
    let cache = BUILT.get_or_init(Default::default);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.get(&key) {
        return p.clone();
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "-q", "-p", package, "--bin", bin, "--features", features, "--message-format=json"])
        .args(["--config", &format!("env.{var}=\"{version}\"")])
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| panic!("cargo build {bin}: {e}"));
    assert!(out.status.success(), "building {bin} {version} failed");
    let built = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("no executable for {bin}"));
    let copy = std::env::temp_dir().join(format!("{bin}-{features}-{version}-{}", std::process::id()));
    std::fs::copy(&built, &copy).unwrap_or_else(|e| panic!("copying {bin}: {e}"));
    cache.insert(key, copy.clone());
    copy
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    const ID: &str = "0c6c160b0232496eb909d4490f70bae7c49df49e32ff8df86258d2c0439980aa";

    fn own() -> OwnNetwork {
        OwnNetwork { name: "runners".into(), ip: "172.18.0.6".into() }
    }

    #[test]
    fn image_ref_follows_the_tag_and_defaults_to_latest() {
        assert_eq!(image_ref_with("systemd", None), "rackhand-it-systemd:latest");
        assert_eq!(image_ref_with("systemd", Some("3f9a2c1b0d4e")), "rackhand-it-systemd:3f9a2c1b0d4e");
        assert_eq!(image_ref_with("systemd", Some("")), "rackhand-it-systemd:latest");
    }

    #[test]
    fn run_tag_is_random_hex_and_fixed_for_the_process() {
        let tag = run_tag();
        assert_eq!(tag.len(), 12, "{tag}");
        assert!(tag.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{tag}");
        assert_eq!(run_tag(), tag);
        assert!(!tag.contains(&std::process::id().to_string()), "{tag} is built from the process id");
    }

    #[test]
    fn container_id_read_from_dockers_bind_mounts() {
        let mountinfo = format!(
            "1290 1270 0:52 / / rw,relatime master:1 - overlay overlay rw\n\
             1301 1290 8:3 /var/lib/docker/containers/{ID}/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sda3 rw\n\
             1302 1290 8:3 /var/lib/docker/containers/{ID}/hostname /etc/hostname rw,relatime - ext4 /dev/sda3 rw\n"
        );
        assert_eq!(container_id_from_mountinfo(&mountinfo).as_deref(), Some(ID));
    }

    #[test]
    fn no_container_id_on_the_daemons_host() {
        let mountinfo = "22 1 8:3 / / rw,relatime shared:1 - ext4 /dev/sda3 rw\n\
                         25 22 0:23 / /proc rw,nosuid shared:12 - proc proc rw\n";
        assert_eq!(container_id_from_mountinfo(mountinfo), None);
        // a path that only looks like one: not 64 hex digits
        assert_eq!(container_id_from_mountinfo("30 22 8:3 /home/u/containers/abc/hostname /x rw - ext4 /d rw\n"), None);
    }

    #[test]
    fn own_network_is_the_first_with_an_address() {
        assert_eq!(own_network_from_inspect("none \nrunners 172.18.0.6\n"), Some(own()));
        assert_eq!(own_network_from_inspect("host \n"), None);
        assert_eq!(own_network_from_inspect(""), None);
    }

    #[test]
    fn containers_join_the_test_processs_network_unless_the_test_names_one() {
        assert_eq!(network_args(&["--privileged"], Some(&own())), vec!["--network".to_string(), "runners".to_string()]);
        assert!(network_args(&["--network", "offline-net"], Some(&own())).is_empty());
        assert!(network_args(&["--network=offline-net"], Some(&own())).is_empty());
        assert!(network_args(&["--net", "x"], Some(&own())).is_empty());
        assert!(network_args(&["--privileged"], None).is_empty());
    }

    #[test]
    fn a_container_reaches_the_test_process_at_its_own_address_on_its_network() {
        assert_eq!(host_address("runners", "172.18.0.1", Some(&own())), "172.18.0.6");
        // a network of the test's own, or the daemon's host: the gateway, as before
        assert_eq!(host_address("offline-net", "172.20.0.1", Some(&own())), "172.20.0.1");
        assert_eq!(host_address("bridge", "172.17.0.1", None), "172.17.0.1");
    }
}
