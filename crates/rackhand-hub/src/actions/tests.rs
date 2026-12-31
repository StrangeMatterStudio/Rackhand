use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rackhand_store::{Db, Row, RowWrite, WriteCmd};
use rusqlite::types::Value;
use tokio::sync::Notify;

use super::runner::{BoxFuture, StepCtx, StepOutcome, StepResult, StepRunner};
use super::{Actions, ActionsError, JobKind, StartJob};
use crate::audit::Audit;
use crate::bus::{Bus, BusEvent, Delivery, JobOutcome};
use crate::library::items::{Kind, Library};
use crate::policy::approvals::{ApprovalRequest, Approvals, Decider, Role};
use rackhand_runbook::runbook::{Risk, Step};

const RUNBOOK: &str = r#"name = "restart-web"
description = "Restart the web service"
identity = "automation"
risk = "low"
autonomy = 2
[params.unit]
type = "string"
pattern = "[a-z]+\\.service"
[[step]]
id = "restart"
kind = "ssh"
cmd = ["sudo", "/usr/local/lib/rackhand/run", "/usr/bin/systemctl", "restart", "{{unit}}"]
timeout = "30s"
"#;

/// A step runner the tests control.
#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    release: Notify,
    block: bool,
    panic: bool,
}

impl StepRunner for Fake {
    fn run<'a>(&'a self, _ctx: &'a StepCtx, _step: &'a Step, argv: Option<&'a [String]>) -> BoxFuture<'a, StepResult> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.panic {
                panic!("injected crash inside the step");
            }
            if self.block {
                self.release.notified().await;
            }
            StepResult {
                outcome: StepOutcome::Succeeded,
                command: argv.map(|a| a.join(" ")),
                exit_code: Some(0),
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
            }
        })
    }
}

async fn setup(name: &str, access: &str, runner: Arc<Fake>) -> (Arc<Db>, Actions, Bus) {
    let dir = std::env::temp_dir().join(format!("rackhand-actions-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    db.writer()
        .send(WriteCmd::Batch(vec![
            RowWrite::insert(
                "sites",
                Row::from([
                    ("id", Value::Text("s".into())),
                    ("name", Value::Text("home".into())),
                    ("timezone", Value::Text("UTC".into())),
                ]),
            ),
            RowWrite::insert(
                "machines",
                Row::from([
                    ("id", Value::Text("m1".into())),
                    ("site_id", Value::Text("s".into())),
                    ("name", Value::Text("web".into())),
                    ("kind", Value::Text("linux".into())),
                    ("access", Value::Text(access.into())),
                    ("address", Value::Text("192.0.2.20".into())),
                    ("state", Value::Text("enrolled".into())),
                ]),
            ),
        ]))
        .await
        .unwrap();
    let audit = Audit::new(db.writer());
    let (lib, _) = Library::new(db.clone(), audit.clone());
    lib.save(Kind::Runbook, "restart-web", RUNBOOK, "admin", 1).await.unwrap();
    let bus = Bus::new();
    let actions = Actions::new(db.clone(), audit, bus.clone(), runner);
    (db, actions, bus)
}

fn job(by: &str) -> StartJob {
    StartJob {
        kind: JobKind::Runbook,
        name: "restart-web".into(),
        rev: None,
        machine_id: "m1".into(),
        params: BTreeMap::from([("unit".to_string(), "nginx.service".to_string())]),
        requested_by: by.into(),
        incident_id: None,
        approval_id: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn second_job_waits_60s_then_machine_busy() {
    let runner = Arc::new(Fake { block: true, ..Fake::default() });
    let (db, actions, bus) = setup("busy", "managed", runner.clone()).await;
    let mut events = bus.subscribe("test");
    let actions = actions.with_lock_wait(Duration::from_millis(600));
    let first = tokio::spawn({
        let a = actions.clone();
        async move { a.run(job("admin")).await }
    });
    while runner.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A second job waits (queued) for the lock, then fails with machine_busy; its row and JobFinished record it.
    let started = std::time::Instant::now();
    let busy = actions.run(job("alice")).await.unwrap();
    assert_eq!((busy.outcome, busy.reason.as_deref()), (JobOutcome::Failed, Some("machine_busy")));
    assert!(started.elapsed() >= Duration::from_millis(600), "it waited");
    let (state, outcome): (String, String) = db
        .readers()
        .with(|c| {
            c.query_row("SELECT state, outcome FROM jobs WHERE id = ?1", [&busy.job_id], |r| Ok((r.get(0)?, r.get(1)?)))
        })
        .unwrap();
    assert_eq!((state.as_str(), outcome.as_str()), ("failed", "machine_busy"));
    match tokio::time::timeout(Duration::from_secs(1), events.recv()).await.unwrap() {
        Some(Delivery::Event(BusEvent::JobFinished { outcome, .. })) => assert_eq!(outcome, JobOutcome::Failed),
        other => panic!("{other:?}"),
    }
    // One that arrives while the first is finishing gets the machine once it's free.
    let third = tokio::spawn({
        let a = actions.clone();
        async move { a.run(job("bob")).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    runner.release.notify_one();
    assert_eq!(first.await.unwrap().unwrap().outcome, JobOutcome::Succeeded);
    tokio::time::sleep(Duration::from_millis(50)).await;
    runner.release.notify_one();
    assert_eq!(third.await.unwrap().unwrap().outcome, JobOutcome::Succeeded);
    assert_eq!(super::DEFAULT_LOCK_WAIT, Duration::from_secs(60));
}

#[tokio::test(flavor = "multi_thread")]
async fn step_recorded_before_it_runs() {
    let runner = Arc::new(Fake { panic: true, ..Fake::default() });
    let (db, actions, _) = setup("recorded", "managed", runner).await;
    let crashed = tokio::spawn(async move { actions.run(job("admin")).await }).await;
    assert!(crashed.is_err(), "the step crashed");
    let rows: Vec<(String, String, Option<String>)> = db
        .readers()
        .with(|c| {
            let mut s = c.prepare("SELECT step_id, state, command FROM job_steps")?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect()
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_str()), ("restart", "running"), "recorded before the crash");
    assert_eq!(rows[0].2.as_deref(), Some("sudo /usr/local/lib/rackhand/run /usr/bin/systemctl restart nginx.service"));
}

#[tokio::test(flavor = "multi_thread")]
async fn monitor_machine_ssh_step_fails_monitor_only_before_sending() {
    let runner = Arc::new(Fake::default());
    let (db, actions, _) = setup("monitor", "monitor", runner.clone()).await;
    let result = actions.run(job("admin")).await.unwrap();
    assert_eq!(result.outcome, JobOutcome::Failed);
    assert_eq!(result.reason.as_deref(), Some("monitor_only"));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0, "no connection attempted");
    let state: String = db.readers().with(|c| c.query_row("SELECT state FROM jobs", [], |r| r.get(0))).unwrap();
    assert_eq!(state, "failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn jobs_and_approvals_are_audited() {
    let runner = Arc::new(Fake::default());
    let (db, actions, bus) = setup("audited", "managed", runner).await;
    let mut events = bus.subscribe("test");
    // An approval for exactly this call.
    let approvals = Approvals::new(db.clone());
    let mut j = job("job:01JASSIST");
    let request = ApprovalRequest {
        requester: j.requested_by.clone(),
        tool: "run_runbook".into(),
        target: Some("m1".into()),
        args: serde_json::json!({ "name": "restart-web", "params": { "unit": "nginx.service" } }),
        runbook_rev: Some(1),
        risk: Risk::Low,
        step_up: false,
        reason: "nginx down".into(),
    };
    let now = rackhand_store::ids::now_ms();
    let id = approvals.create(&request, now, 3_600_000).await.unwrap();
    approvals
        .decide(&id, &Decider { user: "admin".into(), role: Role::Admin, step_up_fresh: true }, true, now)
        .await
        .unwrap();
    j.approval_id = Some(id.clone());
    j.rev = Some(1);
    let result = actions.run(j.clone()).await.unwrap();
    assert_eq!(result.outcome, JobOutcome::Succeeded);
    // Used once: the same approval doesn't start a second job.
    assert!(matches!(actions.run(j).await, Err(ActionsError::Approval(_))));
    let actions_logged: Vec<String> = db
        .readers()
        .with(|c| {
            let mut s = c.prepare(
                "SELECT action FROM audit_log WHERE action LIKE 'job.%' OR action LIKE 'approval.%' ORDER BY seq",
            )?;
            let rows = s.query_map([], |r| r.get(0))?;
            rows.collect()
        })
        .unwrap();
    assert_eq!(actions_logged, ["approval.used", "job.started", "job.finished"]);
    match tokio::time::timeout(Duration::from_secs(1), events.recv()).await.unwrap() {
        Some(Delivery::Event(BusEvent::JobFinished { outcome, .. })) => assert_eq!(outcome, JobOutcome::Succeeded),
        other => panic!("{other:?}"),
    }
}

/// A step runner whose `exec` echoes the command after a short wait.
struct Echo;

impl StepRunner for Echo {
    fn run<'a>(&'a self, _ctx: &'a StepCtx, _step: &'a Step, _argv: Option<&'a [String]>) -> BoxFuture<'a, StepResult> {
        Box::pin(async { StepResult::failed("unused") })
    }
    fn exec<'a>(&'a self, _ctx: &'a StepCtx, command: &'a str) -> BoxFuture<'a, StepResult> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            StepResult {
                outcome: StepOutcome::Succeeded,
                command: Some(command.into()),
                exit_code: Some(0),
                stdout: command.as_bytes().to_vec(),
                stderr: Vec::new(),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_execs_of_one_job_keep_their_own_rows() {
    let dir = std::env::temp_dir().join(format!("rackhand-actions-execs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    let site = |id: &str, name: &str| {
        RowWrite::insert(
            "machines",
            Row::from([
                ("id", Value::Text(id.into())),
                ("site_id", Value::Text("s".into())),
                ("name", Value::Text(name.into())),
                ("kind", Value::Text("linux".into())),
            ]),
        )
    };
    db.writer()
        .send(WriteCmd::Batch(vec![
            RowWrite::insert(
                "sites",
                Row::from([
                    ("id", Value::Text("s".into())),
                    ("name", Value::Text("home".into())),
                    ("timezone", Value::Text("UTC".into())),
                ]),
            ),
            site("m1", "web"),
            site("m2", "db"),
        ]))
        .await
        .unwrap();
    let actions = Actions::new(db.clone(), Audit::new(db.writer()), Bus::new(), Arc::new(Echo));
    let job = actions.open_assistant_job("service-down", "user:admin", None).await.unwrap();
    let (a, b) = tokio::join!(
        actions.exec(&job, "m1", "uptime", Duration::from_secs(5)),
        actions.exec(&job, "m2", "df -h", Duration::from_secs(5)),
    );
    assert!(a.is_ok() && b.is_ok());
    let mut commands: Vec<String> = db
        .readers()
        .with(|c| {
            let mut s = c.prepare("SELECT command FROM job_steps WHERE job_id = ?1")?;
            let rows = s.query_map([&job], |r| r.get(0))?;
            rows.collect()
        })
        .unwrap();
    commands.sort();
    assert_eq!(commands, ["df -h", "uptime"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_machine_doesnt_spend_the_approval() {
    let runner = Arc::new(Fake { block: true, ..Fake::default() });
    let (db, actions, _) = setup("busy-approval", "managed", runner.clone()).await;
    let actions = actions.with_lock_wait(Duration::from_millis(300));
    let holder = tokio::spawn({
        let a = actions.clone();
        async move { a.run(job("admin")).await }
    });
    while runner.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let approvals = Approvals::new(db.clone());
    let mut j = job("key:01JKEY");
    let request = ApprovalRequest {
        requester: j.requested_by.clone(),
        tool: "run_runbook".into(),
        target: Some("m1".into()),
        args: serde_json::json!({ "name": "restart-web", "params": { "unit": "nginx.service" } }),
        runbook_rev: Some(1),
        risk: Risk::Low,
        step_up: false,
        reason: "r".into(),
    };
    let now = rackhand_store::ids::now_ms();
    let id = approvals.create(&request, now, 3_600_000).await.unwrap();
    approvals
        .decide(&id, &Decider { user: "admin".into(), role: Role::Admin, step_up_fresh: true }, true, now)
        .await
        .unwrap();
    j.approval_id = Some(id.clone());
    // Busy: the job fails machine_busy, and the approval is still there for a later try.
    assert_eq!(actions.run(j.clone()).await.unwrap().reason.as_deref(), Some("machine_busy"));
    let state: String =
        db.readers().with(|c| c.query_row("SELECT state FROM approvals WHERE id = ?1", [&id], |r| r.get(0))).unwrap();
    assert_eq!(state, "approved");
    runner.release.notify_one();
    holder.await.unwrap().unwrap();
    runner.release.notify_one();
    assert_eq!(actions.run(j).await.unwrap().outcome, JobOutcome::Succeeded);
}

/// Says whether new jobs may start, as Ingest does from the hub's free disk (E32).
#[derive(Debug)]
struct Gate(std::sync::atomic::AtomicBool);

impl super::JobGate for Gate {
    fn accepting_jobs(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_job_refused_while_disk_low() {
    let runner = Arc::new(Fake::default());
    let (db, actions, _bus) = setup("disk-low", "managed", runner.clone()).await;
    let gate = Arc::new(Gate(std::sync::atomic::AtomicBool::new(false)));
    let actions = actions.with_gate(gate.clone());
    let refused = actions.run(job("admin")).await.unwrap();
    assert_eq!((refused.outcome, refused.reason.as_deref()), (JobOutcome::Failed, Some("disk_low")));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0, "nothing ran");
    let outcome: String = db
        .readers()
        .with(|c| c.query_row("SELECT outcome FROM jobs WHERE id = ?1", [&refused.job_id], |r| r.get(0)))
        .unwrap();
    assert_eq!(outcome, "disk_low", "the job's row says why");
    gate.0.store(true, Ordering::SeqCst);
    let ran = actions.run(job("admin")).await.unwrap();
    assert_eq!(ran.outcome, JobOutcome::Succeeded, "jobs start again once there is space");
}

/// Steps that wait for the test: `went` says which began, `go` lets it end as told.
struct Stepwise {
    went: tokio::sync::mpsc::UnboundedSender<String>,
    go: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<bool>>,
}

impl StepRunner for Stepwise {
    fn run<'a>(&'a self, _ctx: &'a StepCtx, step: &'a Step, _argv: Option<&'a [String]>) -> BoxFuture<'a, StepResult> {
        Box::pin(async move {
            let _ = self.went.send(step.id.clone());
            match self.go.lock().await.recv().await {
                Some(true) => StepResult {
                    outcome: StepOutcome::Succeeded,
                    command: None,
                    exit_code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                },
                _ => StepResult::failed("no_report"),
            }
        })
    }
}

/// 7.6.3: silence is suppressed during a job that includes a reboot, until its wait step ends.
#[tokio::test(flavor = "multi_thread")]
async fn awaiting_reboot_until_the_wait_step_ends() {
    let (db, _, bus) = setup("awaiting", "managed", Arc::new(Fake::default())).await;
    let audit = Audit::new(db.writer());
    let (lib, _) = Library::new(db.clone(), audit.clone());
    let step = |id: &str, kind: &str| format!("[[step]]\nid = \"{id}\"\nkind = \"{kind}\"\ntimeout = \"1m\"\n");
    let head = |name: &str| {
        format!("name = \"{name}\"\ndescription = \"d\"\nidentity = \"automation\"\nrisk = \"low\"\nautonomy = 2\n")
    };
    let verify = "[[step]]\nid = \"check\"\nkind = \"verify\"\nchecks = [\"as_recorded\"]\ntimeout = \"1m\"\n";
    let sources = [
        (
            "reboots",
            [
                step("snap", "snapshot"),
                step("boot", "reboot_if_required"),
                step("wait", "wait_report"),
                verify.to_string(),
            ]
            .concat(),
        ),
        ("plain", [step("snap", "snapshot"), step("wait", "wait_report")].concat()),
        ("restores", step("back", "rollback")),
    ];
    for (name, steps) in &sources {
        lib.save(Kind::Runbook, name, &format!("{}{steps}", head(name)), "admin", 1).await.unwrap();
    }
    let (went, mut began) = tokio::sync::mpsc::unbounded_channel();
    let (go, goes) = tokio::sync::mpsc::unbounded_channel();
    let runner = Stepwise { went, go: tokio::sync::Mutex::new(goes) };
    let actions = Actions::new(db, audit, bus, Arc::new(runner));
    let start = |name: &str| {
        let (a, j) = (actions.clone(), StartJob::runbook(name, "m1", "test"));
        tokio::spawn(async move { a.run(j).await.unwrap() })
    };

    assert!(!actions.awaiting_reboot("m1"));
    let job = start("reboots");
    for (id, waiting) in [("snap", true), ("boot", true), ("wait", true), ("check", false)] {
        assert_eq!(began.recv().await.as_deref(), Some(id));
        assert_eq!(actions.awaiting_reboot("m1"), waiting, "during {id}");
        assert!(!actions.awaiting_reboot("m2"), "that machine only");
        go.send(true).unwrap();
    }
    assert_eq!(job.await.unwrap().outcome, JobOutcome::Succeeded);
    assert!(!actions.awaiting_reboot("m1"));

    // a wait step that fails has ended too, and so has a job that stopped before it
    for fails_at in [2, 0] {
        let job = start("reboots");
        for i in 0..=fails_at {
            began.recv().await.unwrap();
            assert!(actions.awaiting_reboot("m1"));
            go.send(i != fails_at).unwrap();
        }
        assert_eq!(job.await.unwrap().outcome, JobOutcome::Failed);
        assert!(!actions.awaiting_reboot("m1"), "failed at step {fails_at}");
    }

    let job = start("plain");
    for _ in 0..2 {
        began.recv().await.unwrap();
        assert!(!actions.awaiting_reboot("m1"), "nothing in it reboots");
        go.send(true).unwrap();
    }
    job.await.unwrap();

    // a rollback restarts the guest, and has no wait step: until the job ends
    let job = start("restores");
    began.recv().await.unwrap();
    assert!(actions.awaiting_reboot("m1"));
    go.send(true).unwrap();
    job.await.unwrap();
    assert!(!actions.awaiting_reboot("m1"));
}

/// A runner whose reboot step is scheduled; `back` is what waiting for the machine gives, or never.
struct Scheduled {
    ran: std::sync::Mutex<Vec<String>>,
    back: Option<StepOutcome>,
    asked_since: std::sync::Mutex<Vec<i64>>,
}

impl Scheduled {
    fn new(back: Option<StepOutcome>) -> Arc<Scheduled> {
        Arc::new(Scheduled { ran: Default::default(), back, asked_since: Default::default() })
    }
}

impl StepRunner for Scheduled {
    fn run<'a>(&'a self, _ctx: &'a StepCtx, step: &'a Step, _argv: Option<&'a [String]>) -> BoxFuture<'a, StepResult> {
        Box::pin(async move {
            self.ran.lock().unwrap().push(step.id.clone());
            let stdout = if step.id == "boot" { b"{\"reboot\":\"scheduled\"}\n".to_vec() } else { b"{}".to_vec() };
            StepResult {
                outcome: StepOutcome::Succeeded,
                command: None,
                exit_code: Some(0),
                stdout,
                stderr: Vec::new(),
            }
        })
    }
    fn rebooted<'a>(&'a self, _ctx: &'a StepCtx, since_ms: i64) -> BoxFuture<'a, StepResult> {
        self.asked_since.lock().unwrap().push(since_ms);
        Box::pin(async move {
            let Some(outcome) = self.back.clone() else { return std::future::pending().await };
            StepResult { outcome, ..StepResult::failed("") }
        })
    }
}

const REBOOTS_HOST: &str = "name = \"host\"\ndescription = \"d\"\nidentity = \"automation\"\nrisk = \"low\"\nautonomy = 2\n\
    [[step]]\nid = \"pre\"\nkind = \"verify\"\nchecks = [\"record_state\"]\n\
    [[step]]\nid = \"boot\"\nkind = \"reboot_if_required\"\ntimeout = \"1m\"\n\
    [[step]]\nid = \"report\"\nkind = \"wait_report\"\n\
    [[step]]\nid = \"check\"\nkind = \"verify\"\nchecks = [\"as_recorded\"]\n";

fn job_row(db: &Db, id: Option<&str>) -> (String, String, Option<String>, Option<String>) {
    db.readers()
        .with(|c| {
            c.query_row(
                "SELECT id, state, resumable_step, outcome FROM jobs WHERE ?1 IS NULL OR id = ?1 ORDER BY id DESC LIMIT 1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
        })
        .unwrap()
}

async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

async fn host_runbook(name: &str) -> Arc<Db> {
    let (db, _, _) = setup(name, "managed", Arc::new(Fake::default())).await;
    let (lib, _) = Library::new(db.clone(), Audit::new(db.writer()));
    lib.save(Kind::Runbook, "host", REBOOTS_HOST, "admin", 1).await.unwrap();
    db
}

fn with_runner(db: &Arc<Db>, runner: Arc<Scheduled>) -> Actions {
    Actions::new(db.clone(), Audit::new(db.writer()), Bus::new(), runner)
}

/// 7.5.3 step 8 (E14): a scheduled reboot marks the job to go on at its verify step; the hub that comes back waits for the
/// machine's restart and finishes the job there.
#[tokio::test(flavor = "multi_thread")]
async fn scheduled_reboot_resumes_at_verify_after_the_hub_restarts() {
    let db = host_runbook("resume").await;
    let before = Scheduled::new(None);
    let actions = with_runner(&db, before.clone());
    let run = tokio::spawn({
        let a = actions.clone();
        async move { a.run(StartJob::runbook("host", "m1", "test")).await }
    });
    until("the job is marked", || before.asked_since.lock().unwrap().len() == 1).await;
    let (id, state, resumable, _) = job_row(&db, None);
    assert_eq!((state.as_str(), resumable.as_deref()), ("running", Some("check")));
    assert_eq!(*before.ran.lock().unwrap(), ["pre", "boot"], "nothing more until the machine is back");
    run.abort();

    // while it waits for the machine, its silence is expected and it isn't taken up a second time
    let waiting = with_runner(&db, Scheduled::new(None));
    assert_eq!((waiting.resume().await.unwrap(), waiting.resume().await.unwrap()), (1, 0));
    assert!(waiting.awaiting_reboot("m1"));

    let after = Scheduled::new(Some(StepOutcome::Succeeded));
    let actions = with_runner(&db, after.clone());
    assert_eq!(actions.resume().await.unwrap(), 1);
    until("the job ends", || job_row(&db, Some(&id)).1 != "running").await;
    assert_eq!(job_row(&db, Some(&id)).1, "succeeded");
    assert_eq!(*after.ran.lock().unwrap(), ["check"], "from the verify step on");
    assert_eq!(*after.asked_since.lock().unwrap(), *before.asked_since.lock().unwrap(), "since the same reboot");
    let steps: Vec<(String, String)> = db
        .readers()
        .with(|c| {
            let mut s = c.prepare("SELECT step_id, state FROM job_steps WHERE job_id = ?1 ORDER BY step_id")?;
            s.query_map([&id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
        .unwrap();
    let ok = |s: &str| (s.to_string(), "succeeded".to_string());
    assert_eq!(steps, [ok("boot"), ok("check"), ok("pre")]);
    assert!(!actions.awaiting_reboot("m1"));
    assert_eq!(actions.resume().await.unwrap(), 0, "once");
}

/// A machine that isn't back when the hub is ends the job as it would have; a running job with nothing to resume (T65,
/// E44) ends interrupted.
#[tokio::test(flavor = "multi_thread")]
async fn resumed_job_fails_when_the_machine_is_not_back() {
    let db = host_runbook("resume-lost").await;
    let before = Scheduled::new(None);
    let actions = with_runner(&db, before.clone());
    let run = tokio::spawn(async move { actions.run(StartJob::runbook("host", "m1", "test")).await });
    until("the job is marked", || before.asked_since.lock().unwrap().len() == 1).await;
    run.abort();
    let row = Row::from([
        ("id", Value::Text("other".into())),
        ("kind", Value::Text("runbook".into())),
        ("name", Value::Text("host".into())),
        ("target", Value::Text("m1".into())),
        ("requested_by", Value::Text("test".into())),
        ("state", Value::Text("running".into())),
    ]);
    db.writer().send(WriteCmd::Batch(vec![RowWrite::insert("jobs", row)])).await.unwrap();
    let after = Scheduled::new(Some(StepOutcome::Failed("no_report_after_reboot".into())));
    let actions = with_runner(&db, after.clone());
    assert_eq!(actions.resume().await.unwrap(), 1);
    let failed = || {
        db.readers()
            .with(|c| {
                c.query_row(
                    "SELECT count(*) FROM jobs WHERE state = 'failed' AND outcome = 'no_report_after_reboot'",
                    [],
                    |r| r.get::<_, i64>(0),
                )
            })
            .unwrap()
    };
    until("the job fails", || failed() == 1).await;
    assert!(after.ran.lock().unwrap().is_empty());
    assert_eq!(job_row(&db, Some("other")).1, "interrupted");
}

/// The same reboot of a machine the hub turns out not to be on: the hub is still there and the job simply goes on.
#[tokio::test(flavor = "multi_thread")]
async fn scheduled_reboot_goes_on_when_the_hub_stays() {
    let db = host_runbook("stays").await;
    let runner = Scheduled::new(Some(StepOutcome::Succeeded));
    let r = with_runner(&db, runner.clone()).run(StartJob::runbook("host", "m1", "test")).await.unwrap();
    assert_eq!(r.outcome, JobOutcome::Succeeded);
    assert_eq!(*runner.ran.lock().unwrap(), ["pre", "boot", "report", "check"]);
    let lost = Scheduled::new(Some(StepOutcome::Failed("did_not_reboot".into())));
    let r = with_runner(&db, lost.clone()).run(StartJob::runbook("host", "m1", "test")).await.unwrap();
    assert_eq!((r.outcome, r.reason.as_deref()), (JobOutcome::Failed, Some("did_not_reboot")));
    assert_eq!(*lost.ran.lock().unwrap(), ["pre", "boot"]);
}

/// 7.3.12: a hub step that needs an account fails `monitor_only` before anything is sent; revoking doesn't need one.
#[tokio::test(flavor = "multi_thread")]
async fn monitor_machine_hub_step_needs_an_account_only_to_send() {
    let runner = Arc::new(Fake::default());
    let (db, actions, _) = setup("monitor-hub", "monitor", runner.clone()).await;
    let (lib, _) = Library::new(db.clone(), Audit::new(db.writer()));
    let hub = |name: &str, call: &str| {
        format!(
            "name = \"{name}\"\ndescription = \"d\"\nidentity = \"automation\"\nrisk = \"high\"\nautonomy = 1\n\
             [[step]]\nid = \"s\"\nkind = \"hub\"\ncall = \"{call}\"\ntimeout = \"1m\"\n"
        )
    };
    lib.save(Kind::Runbook, "sending", &hub("sending", "send_commands"), "admin", 1).await.unwrap();
    lib.save(Kind::Runbook, "revoking", &hub("revoking", "revoke"), "admin", 1).await.unwrap();
    let sent = actions.run(StartJob::runbook("sending", "m1", "test")).await.unwrap();
    assert_eq!((sent.outcome, sent.reason.as_deref()), (JobOutcome::Failed, Some("monitor_only")));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0, "nothing was run");
    let revoked = actions.run(StartJob::runbook("revoking", "m1", "test")).await.unwrap();
    assert_eq!(revoked.outcome, JobOutcome::Succeeded, "{revoked:?}");
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
}

/// 7.3.5: an assistant job whose operator never reports ends `timed_out` a while after its deadline, and one still inside its
/// deadline or its grace is left alone.
#[tokio::test(flavor = "multi_thread")]
async fn assistant_job_without_report_ends_after_deadline() {
    let (db, actions, _bus) = setup("sweep", "managed", Arc::new(Fake::default())).await;
    let operator = Row::from([
        ("id", Value::Text("op1".into())),
        ("name", Value::Text("lab".into())),
        ("endpoint_id", Value::Text("ab".repeat(32))),
        ("order", Value::Integer(0)),
    ]);
    db.writer().send(WriteCmd::Batch(vec![RowWrite::insert("operators", operator)])).await.unwrap();
    let now = rackhand_store::ids::now_ms();
    let mut jobs = Vec::new();
    for deadline in [now - 20 * 60_000, now - 2 * 60_000, now + 20 * 60_000] {
        let job = actions.open_assistant_job("service-down", "incidents", None).await.unwrap();
        crate::mcp::keys::issue_job_token(&db, &job, "op1", &[], &[], deadline).await.unwrap();
        jobs.push(job);
    }
    let state = |id: &str| -> (String, Option<String>) {
        db.readers()
            .with(|c| {
                c.query_row("SELECT state, outcome FROM jobs WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            })
            .unwrap()
    };
    assert_eq!(actions.sweep_assistant_jobs(now, 5 * 60_000).await.unwrap(), 1);
    assert_eq!(
        state(&jobs[0]),
        ("timed_out".to_string(), Some("timed_out".to_string())),
        "20 minutes past its deadline"
    );
    assert_eq!(state(&jobs[1]).0, "running", "inside the grace");
    assert_eq!(state(&jobs[2]).0, "running", "inside its deadline");
    assert_eq!(actions.sweep_assistant_jobs(now, 5 * 60_000).await.unwrap(), 0, "once");
    assert_eq!(
        actions.sweep_assistant_jobs(now + 10 * 60_000, 5 * 60_000).await.unwrap(),
        1,
        "the one in its grace, later"
    );
}

/// D235: no such machine, and nothing recorded, also for a job that waited for it while it was removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_machine_runs_nothing() {
    let runner = Arc::new(Fake::default());
    let (db, actions, _) = setup("removed", "managed", runner.clone()).await;
    let assistant = actions.open_assistant_job("service-down", "user:admin", None).await.unwrap();
    let held = actions.inner.locks.acquire("m1", Duration::from_secs(1)).await.unwrap();
    let spawn = |a: Actions, assistant: Option<String>| {
        tokio::spawn(async move {
            match assistant {
                Some(j) => a.exec(&j, "m1", "uptime", Duration::from_secs(5)).await.map(|_| ()),
                None => a.run(job("admin")).await.map(|_| ()),
            }
        })
    };
    let waiting = [spawn(actions.clone(), None), spawn(actions.clone(), Some(assistant.clone()))];
    tokio::time::sleep(Duration::from_millis(200)).await;
    let cmd = rackhand_store::RemoveMachine { id: "m1".into(), now_ms: 1, stepped_up: true, secrets: vec![] };
    db.writer().send(WriteCmd::RemoveMachine(cmd)).await.unwrap();
    drop(held);
    for w in waiting {
        assert!(matches!(w.await.unwrap(), Err(ActionsError::UnknownMachine)));
    }
    assert!(matches!(actions.run(job("admin")).await, Err(ActionsError::UnknownMachine)));
    let run = actions.exec(&assistant, "m1", "uptime", Duration::from_secs(5)).await;
    assert!(matches!(run, Err(ActionsError::UnknownMachine)));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    let count = |sql: &str| -> i64 { db.readers().with(|c| c.query_row(sql, [], |r| r.get(0))).unwrap() };
    assert_eq!(count("SELECT count(*) FROM jobs WHERE target = 'm1'"), 0);
    assert_eq!(count("SELECT count(*) FROM job_steps"), 0);
}
