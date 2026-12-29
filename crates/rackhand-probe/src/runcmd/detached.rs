//! Detached steps (7.3.7, D97): `job-start` matches the command as usual, then starts a supervisor in its own unit
//! (`systemd-run`), as an OpenRC background daemon (`start-stop-daemon`), or in a new session. The supervisor runs the
//! command without a shell, appends its output to a file and records the exit code, so no SSH session, hub restart or
//! network break stops it. `job-status`, `job-stop` and `job-clean` take only hub-generated ids.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use super::matcher::{CommandList, matching};

pub const JOBS: &str = "/var/lib/rackhand-run/jobs";
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// The most output one status poll returns.
const MAX_CHUNK: u64 = 1 << 20;
/// How long a step waits for its supervisor, in seconds, before `job-status` gives it up (D233). Far longer than a busy
/// machine takes to start a process; giving up is safe in any case, since a supervisor that comes later runs nothing.
const START_LIMIT: u64 = 120;
/// What `supervisor` holds instead of a process when the step was given up, or stopped, before its supervisor came.
const NOBODY: &str = "none";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRef {
    pub job: String,
    pub step: String,
}

impl JobRef {
    fn dir(&self) -> PathBuf {
        Path::new(JOBS).join(&self.job).join(&self.step)
    }

    fn unit(&self) -> String {
        format!("rackhand-job-{}-{}", self.job.to_ascii_lowercase(), self.step)
    }

    fn text(&self) -> String {
        format!("{}/{}", self.job, self.step)
    }
}

/// `<job>/<step>`: a ULID (Crockford base32, upper case) and a step id (`a-z`, `0-9`, `-`, not starting with `-`).
pub fn parse_ref(s: &str) -> Option<JobRef> {
    let (job, step) = s.split_once('/')?;
    let ulid =
        job.len() == 26 && job.bytes().all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)));
    let step_ok = (1..=64).contains(&step.len())
        && step.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !step.starts_with('-');
    (ulid && step_ok).then(|| JobRef { job: job.into(), step: step.into() })
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn fail(msg: &str, code: u8) -> ExitCode {
    eprintln!("run: {msg}");
    ExitCode::from(code)
}

/// `job-start <job>/<step> -- <args...>`.
pub fn start(list: &CommandList, args: &[String]) -> ExitCode {
    let (Some(r), Some("--")) = (args.first().and_then(|a| parse_ref(a)), args.get(1).map(String::as_str)) else {
        return fail("usage: job-start <job>/<step> -- <command...>", 2);
    };
    let argv = match matching(list, &args[2..]) {
        Ok(a) => a,
        Err(refusal) => return fail(&refusal.to_string(), 126),
    };
    let dir = r.dir();
    if dir.exists() {
        return fail("that step has already been started", 1);
    }
    let written = private_dir(Path::new(JOBS))
        .and_then(|_| private_dir(&dir))
        .and_then(|_| std::fs::write(dir.join("argv.json"), serde_json::to_vec(&argv).unwrap_or_default()))
        .and_then(|_| uptime().map_or(Ok(()), |now| write_atomic(&dir.join("queued"), &now.to_string())));
    if let Err(e) = written {
        return fail(&format!("job directory: {e}"), 1);
    }
    // The fixed path, so the supervisor starts in wrapper mode however this binary was invoked.
    let supervise = [super::WRAPPER.to_string(), "job-supervise".into(), r.text()];
    let started = if Path::new("/run/systemd/system").exists() {
        Command::new("systemd-run")
            .args(["--quiet", "--collect", &format!("--unit={}", r.unit()), "--"])
            .args(&supervise)
            .env_clear()
            .env("PATH", PATH)
            .status()
            .map(|s| s.success())
    } else if which("start-stop-daemon") {
        let pidfile = dir.join("supervisor.pid");
        Command::new("start-stop-daemon")
            .args(["--start", "--background", "--make-pidfile", "--pidfile"])
            .arg(&pidfile)
            .arg("--exec")
            .arg(&supervise[0])
            .arg("--")
            .args(&supervise[1..])
            .env_clear()
            .env("PATH", PATH)
            .status()
            .map(|s| s.success())
    } else {
        Command::new("setsid")
            .args(&supervise)
            .env_clear()
            .env("PATH", PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| true)
    };
    match started {
        Ok(true) => {
            println!("started {}", r.text());
            ExitCode::SUCCESS
        }
        _ => {
            let _ = std::fs::remove_dir_all(&dir);
            fail("the supervisor didn't start", 1)
        }
    }
}

fn which(program: &str) -> bool {
    PATH.split(':').any(|d| Path::new(d).join(program).exists())
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}

/// `job-supervise <job>/<step>`: runs the command recorded at `job-start` and records how it ended.
pub fn supervise(args: &[String]) -> ExitCode {
    let Some(r) = args.first().and_then(|a| parse_ref(a)) else { return fail("bad job id", 2) };
    supervise_in(&r.dir())
}

fn supervise_in(dir: &Path) -> ExitCode {
    if !dir.join("argv.json").exists() {
        return fail("no recorded command", 1);
    }
    // Who records the end: `job-status` judges the step by this process, which outlives the command (D229).
    let Some(me) = Recorded::of(std::process::id()) else { return fail("this process can't be identified", 1) };
    // Once only: a step that has started (or ended, or was given up) can't be run again by calling this through sudo.
    // `supervised` is an older wrapper's claim.
    if dir.join("supervised").exists() || dir.join("exit").exists() {
        return fail("that step has already been supervised", 1);
    }
    match claim(dir, &me.to_string()) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return fail("that step has already been supervised", 1),
        Err(e) => return fail(&format!("job directory: {e}"), 1),
    }
    if dir.join("stopped").exists() {
        return fail("that step has been stopped", 1);
    }
    let argv: Vec<String> =
        match std::fs::read(dir.join("argv.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            Some(a) => a,
            None => return fail("no recorded command", 1),
        };
    let Some((program, rest)) = argv.split_first() else { return fail("empty command", 1) };
    let output = match OpenOptions::new().create(true).append(true).open(dir.join("output")) {
        Ok(f) => f,
        Err(e) => return fail(&format!("output file: {e}"), 1),
    };
    let Ok(err) = output.try_clone() else { return fail("output file", 1) };
    let child = Command::new(program)
        .args(rest)
        .env_clear()
        .env("PATH", PATH)
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(err)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let _ = write_atomic(&dir.join("exit"), "127");
            return fail(&format!("{program}: {e}"), 127);
        }
    };
    // Not waited for yet, so its pid is still its own even if it has ended.
    let record = Recorded::of(child.id()).map_or_else(|| child.id().to_string(), |c| c.to_string());
    let _ = write_atomic(&dir.join("pid"), &record);
    // A `job-stop` that came before the record found nothing to signal.
    if dir.join("stopped").exists() {
        stop_command(dir);
    }
    let code = match child.wait() {
        Ok(s) => match s.code() {
            Some(c) => c.to_string(),
            None => "signal".to_string(),
        },
        Err(_) => "unknown".to_string(),
    };
    let _ = write_atomic(&dir.join("exit"), &code);
    ExitCode::SUCCESS
}

/// Makes `text` the step's `supervisor`, whole, unless it has one: of a supervisor that starts and a `job-status` or
/// `job-stop` that gives the step up, exactly one gets it.
fn claim(dir: &Path, text: &str) -> std::io::Result<()> {
    let own = dir.join(format!("claim.{}", std::process::id()));
    let claimed = std::fs::write(&own, text).and_then(|_| std::fs::hard_link(&own, dir.join("supervisor")));
    let _ = std::fs::remove_file(own);
    claimed
}

/// A process as the job files name it, `<pid> <start> <boot id>`: a pid alone may be another process's later, above all
/// after a reboot (D232).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Recorded {
    pid: u32,
    start: u64,
    /// `None` in a record from before D232.
    boot: Option<String>,
}

impl std::fmt::Display for Recorded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.pid, self.start)?;
        self.boot.as_ref().map_or(Ok(()), |b| write!(f, " {b}"))
    }
}

impl Recorded {
    /// The process that has this pid now (ended or not, as long as it hasn't been waited for).
    fn of(pid: u32) -> Option<Recorded> {
        Some(Recorded { pid, start: stat(pid)?.1, boot: boot_id() })
    }

    fn parse(text: &str) -> Option<Recorded> {
        let mut parts = text.split_whitespace();
        let (pid, start) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        Some(Recorded { pid, start, boot: parts.next().map(str::to_string) })
    }

    /// Whether it still runs: the same start in the same boot, and not a zombie (a parent that doesn't reap mustn't keep
    /// a dead supervisor running).
    fn lives(&self) -> bool {
        stat(self.pid).is_some_and(|(ended, start)| !ended && start == self.start)
            && (self.boot.is_none() || self.boot == boot_id())
    }
}

/// Whether a process has ended and waits to be reaped, and when it started, in clock ticks since boot
/// (`/proc/<pid>/stat` fields 3 and 22). `None` when there is no such process.
fn stat(pid: u32) -> Option<(bool, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name, in parentheses, may hold spaces and parentheses itself; the fields after it start at field 3.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let ended = matches!(fields.next()?, "Z" | "X" | "x");
    Some((ended, fields.nth(18)?.parse().ok()?))
}

fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|b| b.trim().to_string())
}

/// Seconds since the machine started. Not the time of day, which may be set while a step waits.
fn uptime() -> Option<u64> {
    std::fs::read_to_string("/proc/uptime").ok()?.split(['.', ' ']).next()?.parse().ok()
}

/// The step's state, and the recorded exit code's text once there is one.
fn state(dir: &Path) -> (&'static str, Option<String>) {
    state_at(dir, uptime())
}

fn state_at(dir: &Path, now: Option<u64>) -> (&'static str, Option<String>) {
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    if dir.join("stopped").exists() {
        return ("stopped", read("exit"));
    }
    if let Some(exit) = read("exit") {
        return ("exited", Some(exit));
    }
    let pid = read("pid");
    let running = match (read("supervisor"), &pid) {
        (Some(s), _) if s == NOBODY => return ("not_started", None),
        // The supervisor writes the exit code after the command ends, so the command being gone says nothing yet.
        (Some(s), _) => Recorded::parse(&s).is_some_and(|p| p.lives()),
        // Started by a wrapper from before D229, which recorded only the command's pid.
        (None, Some(p)) => Path::new("/proc").join(p.trim()).exists(),
        (None, None) => return (awaited(dir, now), None),
    };
    match (running, pid.is_some()) {
        (true, true) => ("running", None),
        (true, false) => ("starting", None),
        // Gone: it may have recorded the end since the first look, or went away without (rebooted, killed).
        (false, _) => match read("exit") {
            Some(exit) => ("exited", Some(exit)),
            None => ("lost", None),
        },
    }
}

/// The state of a step that no supervisor has claimed: `starting` for `START_LIMIT` after `job-start`, then
/// `not_started`, and claimed here so that a supervisor that comes after all runs nothing (D233).
fn awaited(dir: &Path, now: Option<u64>) -> &'static str {
    let Some(now) = now else { return "starting" };
    let queued = dir.join("queued");
    let Some(at) = std::fs::read_to_string(&queued).ok().and_then(|q| q.trim().parse::<u64>().ok()) else {
        // An older wrapper's start, or one that was cut off: the wait counts from this poll.
        let _ = write_atomic(&queued, &now.to_string());
        return "starting";
    };
    // Up for less long than at the start: the machine has rebooted, and the supervisor to come went with it.
    if now >= at && now - at < START_LIMIT {
        return "starting";
    }
    match claim(dir, NOBODY) {
        // The supervisor was first: the next poll judges it.
        Err(e) if e.kind() == ErrorKind::AlreadyExists => "starting",
        // A disk that can't take this claim can't take the supervisor's either.
        _ => "not_started",
    }
}

/// `job-status <job>/<step> <offset>`: the state, the exit code and the output from the offset, as JSON.
pub fn status(args: &[String]) -> ExitCode {
    let (Some(r), Some(offset)) =
        (args.first().and_then(|a| parse_ref(a)), args.get(1).and_then(|o| o.parse::<u64>().ok()))
    else {
        return fail("usage: job-status <job>/<step> <offset>", 2);
    };
    let dir = r.dir();
    if !dir.join("argv.json").exists() {
        println!("{}", serde_json::json!({ "state": "unknown", "exit_code": null, "output": "", "next_offset": 0 }));
        return ExitCode::SUCCESS;
    }
    let (state, exit) = state(&dir);
    let exit_code: Option<i64> = exit.and_then(|e| e.trim().parse().ok());
    let (output, next) = if state == "not_started" {
        let why = format!(
            "run: the step's supervisor didn't start within {START_LIMIT} s, or the machine rebooted first; the command never ran\n"
        );
        (why.into_bytes(), offset)
    } else {
        read_from(&dir.join("output"), offset)
    };
    println!(
        "{}",
        serde_json::json!({ "state": state, "exit_code": exit_code, "output": String::from_utf8_lossy(&output), "next_offset": next })
    );
    ExitCode::SUCCESS
}

fn read_from(path: &Path, offset: u64) -> (Vec<u8>, u64) {
    let Ok(mut f) = std::fs::File::open(path) else { return (Vec::new(), offset) };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if offset >= len || f.seek(SeekFrom::Start(offset)).is_err() {
        return (Vec::new(), offset.min(len));
    }
    let mut buf = Vec::new();
    let _ = f.take(MAX_CHUNK).read_to_end(&mut buf);
    let next = offset + buf.len() as u64;
    (buf, next)
}

/// `job-stop <job>/<step>`: ends the command (an approval at normal risk on the hub's side).
pub fn stop(args: &[String]) -> ExitCode {
    let Some(r) = args.first().and_then(|a| parse_ref(a)) else { return fail("usage: job-stop <job>/<step>", 2) };
    let dir = r.dir();
    if !dir.join("argv.json").exists() {
        return fail("no such step", 1);
    }
    let _ = write_atomic(&dir.join("stopped"), "1");
    if Path::new("/run/systemd/system").exists() {
        let _ = Command::new("systemctl").args(["stop", &r.unit()]).env_clear().env("PATH", PATH).status();
    }
    if !stop_command(&dir) {
        return fail("the step's process can't be told from another one with its pid, so it wasn't signalled", 1);
    }
    println!("stopped {}", r.text());
    ExitCode::SUCCESS
}

/// Keeps a command that hasn't started from starting, and ends one that runs. `false` when the record doesn't say enough
/// to know that the process with its pid is the command (an older wrapper's, the pid alone): nothing is signalled then.
fn stop_command(dir: &Path) -> bool {
    let _ = claim(dir, NOBODY);
    let Ok(pid) = std::fs::read_to_string(dir.join("pid")) else { return true };
    match Recorded::parse(&pid) {
        Some(p) if p.boot.is_some() => {
            terminate(&p);
            true
        }
        _ => !Path::new("/proc").join(pid.trim()).exists(),
    }
}

/// SIGTERM to the recorded process (no `kill` binary needed: minimal images have none), and to no other: it is held by a
/// descriptor before it is compared with the record, so its pid can't pass to another process in between.
#[cfg(target_os = "linux")]
fn terminate(process: &Recorded) {
    use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal};
    let Some(pid) = i32::try_from(process.pid).ok().and_then(Pid::from_raw) else { return };
    let held = pidfd_open(pid, PidfdFlags::empty());
    if !process.lives() {
        return;
    }
    let _ = match held {
        Ok(fd) => pidfd_send_signal(fd, Signal::TERM),
        // A kernel before 5.3 has no such descriptors.
        Err(_) => kill_process(pid, Signal::TERM),
    };
}

#[cfg(not(target_os = "linux"))]
fn terminate(_process: &Recorded) {}

/// `job-clean <job>/<step>`: removes the files once the step has ended.
pub fn clean(args: &[String]) -> ExitCode {
    let Some(r) = args.first().and_then(|a| parse_ref(a)) else { return fail("usage: job-clean <job>/<step>", 2) };
    let dir = r.dir();
    if !matches!(state(&dir).0, "exited" | "stopped" | "not_started") {
        return fail("the step hasn't ended", 1);
    }
    if let Err(e) = std::fs::remove_dir_all(&dir) {
        return fail(&format!("removing: {e}"), 1);
    }
    let _ = std::fs::remove_dir(Path::new(JOBS).join(&r.job));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{JobRef, parse_ref};
    #[cfg(target_os = "linux")]
    use super::{Recorded, START_LIMIT, state_at, stop_command, supervise_in};
    #[cfg(target_os = "linux")]
    use std::process::ExitCode;

    /// A job directory of its own for one test, as `job-start` leaves it (the recorded command).
    #[cfg(target_os = "linux")]
    fn job_dir(name: &str, argv: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rackhand-detached-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("argv.json"), serde_json::to_vec(argv).unwrap()).unwrap();
        dir
    }

    /// The window between the command's end and its exit code being written (CI run 52202246831: a patch's `update`
    /// that had succeeded came back `lost`). A FIFO where the supervisor writes the exit code holds it there, with the
    /// command already reaped, until the test reads it; no poll in that time may say `lost`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_command_that_ended_is_not_lost_before_its_exit_code_is_written() {
        let dir = job_dir("window", &["/bin/sh", "-c", "echo done"]);
        assert!(std::process::Command::new("mkfifo").arg(dir.join("exit.new")).status().unwrap().success());
        let supervisor = std::thread::spawn({
            let dir = dir.clone();
            move || super::supervise_in(&dir)
        });
        // The command has ended and been reaped once its output is there and its pid is gone from /proc.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let pid = std::fs::read_to_string(dir.join("pid")).unwrap_or_default();
            let ended = super::Recorded::parse(&pid).is_some_and(|p| super::stat(p.pid).is_none());
            if ended && std::fs::read_to_string(dir.join("output")).unwrap_or_default() == "done\n" {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "the command didn't end");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let during = super::state(&dir);
        // Let the supervisor write the code (into the FIFO, read here) and finish.
        let code = std::fs::read_to_string(dir.join("exit.new")).unwrap();
        assert_eq!(supervisor.join().unwrap(), std::process::ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, "0");
        assert_eq!(during, ("running", None), "the supervisor is still recording the end");
    }

    /// A supervisor that went away without recording an end (killed, or the machine rebooted) is `lost`, also when its
    /// pid has been taken by another process since.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_supervisor_that_died_is_lost() {
        let mut gone = std::process::Command::new("/bin/true").spawn().unwrap();
        let dead = Recorded::of(gone.id()).unwrap();
        gone.wait().unwrap();
        let dir = job_dir("died", &["/bin/true"]);
        std::fs::write(dir.join("pid"), dead.to_string()).unwrap();
        let me = Recorded::of(std::process::id()).unwrap();
        // Ended and not yet reaped: a supervisor killed under a parent that doesn't reap.
        let mut zombie = std::process::Command::new("/bin/true").spawn().unwrap();
        let zombie_record = Recorded::of(zombie.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while super::stat(zombie.id()).is_some_and(|(ended, _)| !ended) {
            assert!(std::time::Instant::now() < deadline, "the child didn't end");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for (supervisor, why) in [
            (dead, "its pid is gone"),
            (Recorded { start: me.start + 1, ..me.clone() }, "its pid is another process's"),
            (Recorded { boot: Some("an-earlier-boot".into()), ..me.clone() }, "its pid was from before a reboot"),
            (zombie_record, "it has ended (a zombie)"),
        ] {
            std::fs::write(dir.join("supervisor"), supervisor.to_string()).unwrap();
            assert_eq!(super::state(&dir), ("lost", None), "{why}");
        }
        std::fs::write(dir.join("supervisor"), Recorded { boot: None, ..me }.to_string()).unwrap();
        assert_eq!(super::state(&dir), ("running", None), "a record from before D232 has no boot");
        std::fs::write(dir.join("supervisor"), "not a record").unwrap();
        assert_eq!(super::state(&dir), ("lost", None));
        zombie.wait().unwrap();
        std::fs::write(dir.join("exit"), "0").unwrap();
        assert_eq!(super::state(&dir), ("exited", Some("0".into())), "an end recorded before it went away");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole run: the output and the exit code recorded, the supervisor's own identity kept for `job-status`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_supervised_command_ends_exited_with_its_code() {
        let dir = job_dir("ends", &["/bin/sh", "-c", "echo out; echo err >&2; exit 3"]);
        assert_eq!(super::supervise_in(&dir), std::process::ExitCode::SUCCESS);
        assert_eq!(super::state(&dir), ("exited", Some("3".into())));
        assert_eq!(std::fs::read_to_string(dir.join("output")).unwrap(), "out\nerr\n");
        let supervisor = std::fs::read_to_string(dir.join("supervisor")).unwrap();
        assert_eq!(supervisor, Recorded::of(std::process::id()).unwrap().to_string());
        assert_eq!(super::supervise_in(&dir), std::process::ExitCode::from(1), "once only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether a program ends within a moment of being stopped; it is gone afterwards either way.
    #[cfg(target_os = "linux")]
    fn was_stopped(mut program: std::process::Child) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        let mut ended = None;
        while ended.is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
            ended = program.try_wait().unwrap();
        }
        let _ = program.kill();
        let _ = program.wait();
        ended.is_some()
    }

    /// `job-stop` signals the recorded process and no other: one that has only its pid (after a reboot, any program can)
    /// is left alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn stopping_signals_only_the_process_that_was_recorded() {
        let dir = job_dir("reused", &["/bin/true"]);
        for (what, known, stopped) in [
            ("the command itself", true, true),
            ("a later process with its pid", true, false),
            ("a process with its pid and start after a reboot", true, false),
            // An older wrapper's record: whose the pid is now can't be told, and `job-stop` says so.
            ("the pid alone", false, false),
        ] {
            let program = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let itself = Recorded::of(program.id()).unwrap();
            let record = match what {
                "the command itself" => itself.to_string(),
                "a later process with its pid" => Recorded { start: itself.start - 1, ..itself }.to_string(),
                "the pid alone" => itself.pid.to_string(),
                _ => Recorded { boot: Some("an-earlier-boot".into()), ..itself }.to_string(),
            };
            std::fs::write(dir.join("pid"), record).unwrap();
            assert_eq!(stop_command(&dir), known, "{what}");
            assert_eq!(was_stopped(program), stopped, "{what}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A step that really runs still stops, by the record its own supervisor made.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_step_stops() {
        let dir = job_dir("stops", &["/bin/sleep", "60"]);
        let supervisor = std::thread::spawn({
            let dir = dir.clone();
            move || supervise_in(&dir)
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while super::state(&dir).0 != "running" {
            assert!(std::time::Instant::now() < deadline, "the command didn't start");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(stop_command(&dir));
        assert_eq!(supervisor.join().unwrap(), ExitCode::SUCCESS);
        assert_eq!(super::state(&dir), ("exited", Some("signal".into())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stopped before its supervisor came: the command doesn't run after all.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_step_stopped_before_it_started_never_runs() {
        let dir = job_dir("early", &["/bin/sh", "-c", "echo ran"]);
        std::fs::write(dir.join("stopped"), "1").unwrap();
        assert!(stop_command(&dir));
        assert_eq!(supervise_in(&dir), ExitCode::from(1));
        assert!(!dir.join("output").exists(), "the command ran");
        assert_eq!(super::state(&dir), ("stopped", None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A supervisor that hasn't come is waited for, for a bounded time; once the step is given up, one that comes after
    /// all runs nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_supervisor_that_never_starts_ends_the_step() {
        let dir = job_dir("never", &["/bin/sh", "-c", "echo ran"]);
        std::fs::write(dir.join("queued"), "1000").unwrap();
        for waited in [0, 5, START_LIMIT - 1] {
            assert_eq!(state_at(&dir, Some(1000 + waited)), ("starting", None), "{waited} s");
        }
        assert_eq!(state_at(&dir, Some(1000 + START_LIMIT)), ("not_started", None));
        assert_eq!(state_at(&dir, Some(1000)), ("not_started", None), "for good");
        assert_eq!(supervise_in(&dir), ExitCode::from(1), "too late");
        assert!(!dir.join("output").exists(), "the command ran");
        assert_eq!(super::state(&dir), ("not_started", None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reboot before the supervisor came: it won't, however short the wait so far.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reboot_before_the_supervisor_starts_ends_the_step() {
        let dir = job_dir("rebooted", &["/bin/true"]);
        std::fs::write(dir.join("queued"), "1000").unwrap();
        assert_eq!(state_at(&dir, Some(30)), ("not_started", None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A slow start on a busy machine: the supervisor comes at the last moment, and the step is judged by it from then on.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_supervisor_that_starts_late_still_runs_the_step() {
        let dir = job_dir("slow", &["/bin/sh", "-c", "echo ran"]);
        std::fs::write(dir.join("queued"), "1000").unwrap();
        assert_eq!(state_at(&dir, Some(1000 + START_LIMIT - 1)), ("starting", None));
        // The supervisor has claimed the step and not started the command yet: no longer a matter of time.
        super::claim(&dir, &Recorded::of(std::process::id()).unwrap().to_string()).unwrap();
        assert_eq!(state_at(&dir, Some(1000 + 10 * START_LIMIT)), ("starting", None));
        std::fs::remove_file(dir.join("supervisor")).unwrap();
        assert_eq!(supervise_in(&dir), ExitCode::SUCCESS);
        assert_eq!(state_at(&dir, Some(1000 + 10 * START_LIMIT)), ("exited", Some("0".into())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An older wrapper's start left no time to count from: the wait counts from the first poll.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_step_without_a_start_time_waits_from_the_first_poll() {
        let dir = job_dir("unstamped", &["/bin/true"]);
        assert_eq!(state_at(&dir, Some(5000)), ("starting", None));
        assert_eq!(state_at(&dir, Some(5000 + START_LIMIT - 1)), ("starting", None));
        assert_eq!(state_at(&dir, Some(5000 + START_LIMIT)), ("not_started", None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ids_must_be_hub_format() {
        let ok = parse_ref("01JH9X4M7Z8KQ2V3W5Y6T1R0PA/install-updates").unwrap();
        assert_eq!(ok, JobRef { job: "01JH9X4M7Z8KQ2V3W5Y6T1R0PA".into(), step: "install-updates".into() });
        for bad in [
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/../../etc",
            "../01JH9X4M7Z8KQ2V3W5Y6T1R0PA/step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/step;rm",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/$(id)",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/Step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA",
            "01jh9x4m7z8kq2v3w5y6t1r0pa/step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0P/step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PU/step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/-step",
            "01JH9X4M7Z8KQ2V3W5Y6T1R0PA/step/more",
            "",
        ] {
            assert!(parse_ref(bad).is_none(), "{bad:?} accepted");
        }
    }
}
