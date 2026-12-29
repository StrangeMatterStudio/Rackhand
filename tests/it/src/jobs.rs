//! Detached steps and file receive through the command wrapper (7.3.7, 7.3.11), in containers.

use std::time::{Duration, Instant};

use crate::support::{Container, container_binary, musl_binary};

const JOB: &str = "01JH9X4M7Z8KQ2V3W5Y6T1R0PA";

/// A container with the wrapper installed and a command list allowing `slow-echo <n>`.
fn with_wrapper(c: Container, musl: bool) -> Container {
    let probe = if musl {
        musl_binary("rackhand-probe", "rackhand-probe")
    } else {
        container_binary("rackhand-probe", "rackhand-probe")
    };
    c.copy_in(&probe, "/usr/local/lib/rackhand/run");
    assert!(
        c.root("chown root:root /usr/local/lib/rackhand/run && chmod 0755 /usr/local/lib/rackhand/run")
            .status
            .success()
    );
    let list = serde_json::json!({
        "version": 1,
        "transfer_roots": ["/var/lib/rackhand-run/incoming"],
        "commands": [{"runbook": "t", "step": "slow", "args": [{"literal": "/usr/local/bin/slow-echo"},
            {"param": "n", "regex": "^(?:[0-9]+)$", "allow_leading_dash": false}]}]
    });
    let w = c.exec(None, &["sh", "-c", "cat > /etc/rackhand/commands.json"], Some(list.to_string().as_bytes()));
    assert!(w.status.success());
    c
}

fn run(c: &Container, args: &[&str]) -> std::process::Output {
    let mut all = vec!["sudo", "-n", "/usr/local/lib/rackhand/run"];
    all.extend_from_slice(args);
    c.exec(Some("rackhand"), &all, None)
}

fn status(c: &Container, step: &str, offset: u64) -> serde_json::Value {
    let out = run(c, &["job-status", &format!("{JOB}/{step}"), &offset.to_string()]);
    assert!(out.status.success(), "job-status: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

fn wait_for(c: &Container, step: &str, state: &str, limit: Duration) -> serde_json::Value {
    let start = Instant::now();
    loop {
        let s = status(c, step, 0);
        if s["state"] == state || start.elapsed() > limit {
            return s;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Starts a 10-second job from a session, kills the whole session, and checks the job finished anyway.
fn survives_session_kill(c: &Container) {
    // The session leads its own process group, as an SSH session does; killing the group is dropping the session.
    let session = format!(
        "exec setsid sh -c 'sudo -n /usr/local/lib/rackhand/run job-start {JOB}/survive -- /usr/local/bin/slow-echo 10; echo $$ > /tmp/session; sleep 300'"
    );
    c.spawn_detached("rackhand", &session);
    let start = Instant::now();
    while !c.root("test -s /tmp/session").status.success() {
        if start.elapsed() > Duration::from_secs(20) {
            let state = c.root(
                "systemctl is-system-running; ls -la /var/lib/rackhand-run/jobs/*/* 2>&1 | head;                  ps -ef | grep -E '[s]udo|[r]un job|[s]ystemd-run|[s]low-echo'; journalctl --no-pager -n 30 | tail -30",
            );
            panic!(
                "the session never started the job:
{}",
                String::from_utf8_lossy(&state.stdout)
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // `kill -9 -<pgid>`: dash and busybox both take a negative pid this way (dash refuses `--` before it).
    assert!(c.root("kill -9 -$(cat /tmp/session)").status.success(), "killing the session");
    std::thread::sleep(Duration::from_millis(300));
    assert!(!c.root("kill -0 -$(cat /tmp/session)").status.success(), "the session is gone");
    assert_eq!(status(c, "survive", 0)["state"], "running", "still running after the session died");
    let done = wait_for(c, "survive", "exited", Duration::from_secs(40));
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit_code"], 0);
    let output = done["output"].as_str().unwrap();
    for i in 1..=10 {
        assert!(output.contains(&format!("line {i}\n")), "{output}");
    }
    assert!(output.ends_with("done\n"), "{output}");
}

mod detached {
    use super::*;

    #[test]
    fn job_survives_ssh_disconnect() {
        let c = with_wrapper(Container::start_systemd("systemd"), false);
        survives_session_kill(&c);
    }

    #[test]
    fn status_offsets_return_only_new_output() {
        let c = with_wrapper(Container::start_systemd("systemd"), false);
        assert!(
            run(&c, &["job-start", &format!("{JOB}/offsets"), "--", "/usr/local/bin/slow-echo", "3"]).status.success()
        );
        let all = wait_for(&c, "offsets", "exited", Duration::from_secs(20));
        assert_eq!(all["output"], "line 1\nline 2\nline 3\ndone\n");
        let end = all["next_offset"].as_u64().unwrap();
        assert_eq!(end, 26);
        assert_eq!(status(&c, "offsets", 7)["output"], "line 2\nline 3\ndone\n", "from the second line");
        let rest = status(&c, "offsets", end);
        assert_eq!((rest["output"].as_str(), rest["next_offset"].as_u64()), (Some(""), Some(end)));
        // The internal supervisor can't be replayed through sudo to run the step again.
        let replay = run(&c, &["job-supervise", &format!("{JOB}/offsets")]);
        assert!(!replay.status.success(), "replayed");
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(status(&c, "offsets", 0)["next_offset"], 26, "nothing ran again");
        // Clean removes the files once the result is recorded.
        assert!(run(&c, &["job-clean", &format!("{JOB}/offsets")]).status.success());
        assert!(!c.root(&format!("test -e /var/lib/rackhand-run/jobs/{JOB}/offsets")).status.success());
    }

    #[test]
    fn job_stop_ends_unit() {
        let c = with_wrapper(Container::start_systemd("systemd"), false);
        assert!(
            run(&c, &["job-start", &format!("{JOB}/stop"), "--", "/usr/local/bin/slow-echo", "60"]).status.success()
        );
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(status(&c, "stop", 0)["state"], "running");
        assert!(run(&c, &["job-stop", &format!("{JOB}/stop")]).status.success());
        let s = wait_for(&c, "stop", "stopped", Duration::from_secs(15));
        assert_eq!(s["state"], "stopped", "{s}");
        // The bracket keeps pgrep from matching the shell that runs it.
        assert!(!c.root("pgrep -f 'slow-ech[o] 60'").status.success(), "the command is gone");
        let units = c.root("systemctl list-units --all --plain --no-legend 'rackhand-job-*'");
        assert!(
            String::from_utf8_lossy(&units.stdout).trim().is_empty(),
            "the unit is gone: {}",
            String::from_utf8_lossy(&units.stdout)
        );
        // A request outside the list is refused before anything starts.
        let refused = run(&c, &["job-start", &format!("{JOB}/bad"), "--", "/usr/bin/id"]);
        assert_eq!(refused.status.code(), Some(126));
        assert!(!c.root(&format!("test -e /var/lib/rackhand-run/jobs/{JOB}/bad")).status.success());
    }

    /// Nothing starts the supervisor (a stand-in for `systemd-run` that only says it did): the step is given up, a
    /// supervisor that comes after all runs nothing, and the files can be cleaned (D233).
    #[test]
    fn a_supervisor_that_never_starts_ends_the_step() {
        let c = with_wrapper(Container::start_systemd("systemd"), false);
        assert!(c.root("printf '#!/bin/sh\\nexit 0\\n' > /usr/bin/systemd-run").status.success());
        let job = format!("{JOB}/never");
        assert!(run(&c, &["job-start", &job, "--", "/usr/local/bin/slow-echo", "1"]).status.success());
        assert_eq!(status(&c, "never", 0)["state"], "starting");
        assert!(!run(&c, &["job-clean", &job]).status.success(), "it may still start");
        // As after a reboot: up for less long than when the step was queued.
        let queued = format!("/var/lib/rackhand-run/jobs/{job}/queued");
        assert!(c.root(&format!("test -s {queued} && echo 999999999999 > {queued}")).status.success());
        let s = status(&c, "never", 0);
        assert_eq!((s["state"].as_str(), s["exit_code"].as_i64()), (Some("not_started"), None), "{s}");
        assert!(s["output"].as_str().unwrap().contains("never ran"), "{s}");
        assert!(!run(&c, &["job-supervise", &job]).status.success(), "too late");
        assert!(!c.root(&format!("test -e /var/lib/rackhand-run/jobs/{job}/output")).status.success(), "it ran");
        assert!(run(&c, &["job-clean", &job]).status.success());
        assert_eq!(status(&c, "never", 0)["state"], "unknown");
    }

    /// Without systemd to stop a unit, `job-stop` signals the command itself, and only the command: not another process
    /// that has its pid by now (D232).
    #[test]
    fn job_stop_without_systemd_signals_only_the_command() {
        let c = with_wrapper(Container::start_with("openrc", &["--init"]), true);
        let job = format!("{JOB}/stop");
        assert!(run(&c, &["job-start", &job, "--", "/usr/local/bin/slow-echo", "60"]).status.success());
        assert_eq!(wait_for(&c, "stop", "running", Duration::from_secs(20))["state"], "running");
        c.spawn_detached("root", "exec sleep 611");
        let gone = |pattern: &str| {
            let start = Instant::now();
            while c.root(&format!("pgrep -f '{pattern}'")).status.success() {
                if start.elapsed() > Duration::from_secs(3) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            true
        };
        // The record with another program's pid, as if it had been taken since.
        let taken = c.root(&format!(
            "cd /var/lib/rackhand-run/jobs/{job} && cp pid own && other=$(pgrep -f '[s]leep 611' | head -1) && sed \"s/^[0-9]*/$other/\" own > pid && cat own pid"
        ));
        assert!(taken.status.success(), "{taken:?}");
        assert!(run(&c, &["job-stop", &job]).status.success());
        assert!(!gone("[s]leep 611"), "another program was stopped: {}", String::from_utf8_lossy(&taken.stdout));
        assert!(!gone("[s]low-echo 60"));
        assert!(c.root(&format!("cd /var/lib/rackhand-run/jobs/{job} && mv own pid")).status.success());
        assert!(run(&c, &["job-stop", &job]).status.success());
        assert!(gone("[s]low-echo 60"), "the command still runs");
        assert_eq!(status(&c, "stop", 0)["state"], "stopped");
    }

    #[test]
    fn openrc_variant_same_behaviour() {
        // An init that reaps orphans, as on a real machine (`sleep` as PID 1 would leave the killed session as zombies).
        let c = with_wrapper(Container::start_with("openrc", &["--init"]), true);
        survives_session_kill(&c);
    }
}

mod receive {
    use super::*;

    fn blake3_hex(data: &[u8]) -> String {
        blake3::hash(data).to_hex().to_string()
    }

    #[test]
    fn outside_transfer_roots_refused() {
        let c = with_wrapper(Container::start("runcmd"), false);
        let before = c.root("sha256sum /etc/passwd");
        let data = b"root::0:0::/root:/bin/sh\n";
        let out = c.exec(
            Some("rackhand"),
            &["sudo", "-n", "/usr/local/lib/rackhand/run", "receive", "/etc/passwd", &blake3_hex(data), "0"],
            Some(data),
        );
        assert_eq!(out.status.code(), Some(126), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(c.root("sha256sum /etc/passwd").stdout, before.stdout);
        assert!(!c.root("ls /etc/passwd.rackhand-partial").status.success());
    }

    #[test]
    fn hash_mismatch_keeps_temp_and_no_rename() {
        let c = with_wrapper(Container::start("runcmd"), false);
        let dest = "/var/lib/rackhand-run/incoming/backup.bin";
        let whole: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let hash = blake3_hex(&whole);
        let send = |chunk: &[u8], offset: usize| {
            c.exec(
                Some("rackhand"),
                &["sudo", "-n", "/usr/local/lib/rackhand/run", "receive", dest, &hash, &offset.to_string()],
                Some(chunk),
            )
        };
        // The first part: the hash doesn't match yet, so nothing is renamed and the part is kept.
        let first = send(&whole[..100_000], 0);
        assert_eq!(first.status.code(), Some(3), "{}", String::from_utf8_lossy(&first.stderr));
        assert!(!c.root(&format!("test -e {dest}")).status.success(), "destination untouched");
        let size = c.root(&format!("stat -c %s {dest}.rackhand-partial"));
        assert_eq!(String::from_utf8_lossy(&size.stdout).trim(), "100000", "partial kept for resume");
        // Resuming at the wrong offset is refused; at the right one it completes.
        assert!(!send(&whole[100_000..], 50_000).status.success());
        let done = send(&whole[100_000..], 100_000);
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        let stat = c.root(&format!("stat -c '%U %a %s' {dest}"));
        assert_eq!(String::from_utf8_lossy(&stat.stdout).trim(), "root 640 300000");
        assert!(!c.root(&format!("test -e {dest}.rackhand-partial")).status.success());
    }

    #[test]
    fn root_not_owned_by_root_refused() {
        let c = with_wrapper(Container::start("runcmd"), false);
        let dest = "/var/lib/rackhand-run/incoming/drop/file.bin";
        let data = b"payload";
        let send = || {
            c.exec(
                Some("rackhand"),
                &["sudo", "-n", "/usr/local/lib/rackhand/run", "receive", dest, &blake3_hex(data), "0"],
                Some(data),
            )
        };
        // a directory on the way that another user can write: they could swap it for a link while root writes
        assert!(
            c.root(
                "mkdir -p /var/lib/rackhand-run/incoming/drop && chown rackhand /var/lib/rackhand-run/incoming/drop"
            )
            .status
            .success()
        );
        let out = send();
        assert_eq!(out.status.code(), Some(126), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!c.root(&format!("test -e {dest}")).status.success(), "nothing written");
        // the transfer root itself world-writable: refused too
        assert!(
            c.root("chown root /var/lib/rackhand-run/incoming/drop && chmod 0777 /var/lib/rackhand-run/incoming")
                .status
                .success()
        );
        assert_eq!(send().status.code(), Some(126));
        // owned by root and not writable by others: accepted
        assert!(c.root("chmod 0755 /var/lib/rackhand-run/incoming").status.success());
        let ok = send();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    }
}
