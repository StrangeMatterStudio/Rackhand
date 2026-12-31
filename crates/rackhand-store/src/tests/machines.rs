use rusqlite::types::Value;

use super::db::temp;
use crate::db::Db;
use crate::writer::{ConsumeToken, RegistryChange, Row, RowUpdate, StoreError, TokenRefusal, WriteCmd};
use crate::{MachineRefusal, RejoinMachine, RemoveMachine};

const NOW: i64 = 1_000_000_000_000;
const DAY: i64 = 24 * 60 * 60 * 1000;

/// A site with `web` (joined as endpoint `e1`), `new` (never joined) and `pve`, the Proxmox host of guest `vm`.
fn db(name: &str) -> Db {
    let db = Db::open(&temp(name)).unwrap();
    db.connection()
        .execute_batch(
            r#"INSERT INTO sites (id, name, timezone, is_local) VALUES ('s', 'home', 'UTC', 1);
            INSERT INTO machines (id, site_id, name, kind, state, probe_endpoint_id, enrolled_at)
              VALUES ('web', 's', 'web', 'linux', 'enrolled', 'e1', 5), ('vm', 's', 'vm', 'linux', 'enrolled', 'e2', 5);
            INSERT INTO machines (id, site_id, name, kind) VALUES ('new', 's', 'new', 'linux');
            INSERT INTO machines (id, site_id, name, kind, state, driver, enrolled_at)
              VALUES ('pve', 's', 'pve', 'hypervisor', 'enrolled', 'proxmox', 5);
            UPDATE machines SET proxmox_ref = '{"cluster":"pve","node":"n","vmid":1,"type":"qemu"}',
              proxmox_ref_state = 'confirmed', proxmox_ref_confirmed_by = 'u' WHERE id = 'vm';"#,
        )
        .unwrap();
    db
}

fn run(db: &Db, sql: &str) {
    db.connection().execute_batch(sql).unwrap();
}

fn one(db: &Db, sql: &str) -> String {
    db.connection()
        .query_row(sql, [], |r| r.get::<_, Value>(0))
        .map(|v| match v {
            Value::Null => "null".into(),
            Value::Integer(i) => i.to_string(),
            Value::Text(t) => t,
            other => format!("{other:?}"),
        })
        .unwrap()
}

fn token(id: &str, machine: &str) -> Row {
    Row::from([
        ("id", Value::Text(id.into())),
        ("kind", Value::Text("machine".into())),
        ("hash", Value::Blob(id.as_bytes().to_vec())),
        ("created_by", Value::Text("u".into())),
        ("expires_at", Value::Integer(NOW + 60)),
        ("bound", Value::Text(format!("{{\"machine_id\":\"{machine}\"}}"))),
    ])
}

fn put_token(db: &Db, id: &str, machine: &str) {
    run(
        db,
        &format!(
            "INSERT INTO join_tokens (id, kind, hash, created_by, expires_at, bound)
             VALUES ('{id}', 'machine', CAST('{id}' AS BLOB), 'u', {}, '{{\"machine_id\":\"{machine}\"}}')",
            NOW + 60
        ),
    );
}

async fn remove(db: &Db, id: &str, stepped_up: bool) -> Result<(), StoreError> {
    let cmd = RemoveMachine { id: id.into(), now_ms: NOW, stepped_up, secrets: vec![format!("driver.{id}")] };
    db.writer().send(WriteCmd::RemoveMachine(cmd)).await.map(|_| ())
}

async fn rejoin(db: &Db, id: &str, stepped_up: bool, t: &str) -> Result<(), StoreError> {
    let cmd = RejoinMachine { id: id.into(), stepped_up, token: token(t, id) };
    db.writer().send(WriteCmd::RejoinMachine(cmd)).await.map(|_| ())
}

fn refusal(r: Result<(), StoreError>) -> MachineRefusal {
    match r {
        Err(StoreError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A join that uses `t` and enrolls `machine`, which arrived at `now_ms`.
async fn join(db: &Db, t: &str, machine: &str, now_ms: i64) -> Result<(), StoreError> {
    let change = RegistryChange {
        consume: Some(ConsumeToken { hash: t.as_bytes().to_vec(), kind: "machine".into(), now_ms }),
        writes: vec![],
        updates: vec![RowUpdate {
            table: "machines",
            key: ("id", Value::Text(machine.into())),
            set: Row::from([("state", Value::Text("enrolled".into()))]),
        }],
    };
    db.writer().send(WriteCmd::RegistryChange(change)).await.map(|_| ())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_machine_keeps_its_row_and_frees_its_name() {
    let db = db("remove");
    put_token(&db, "t1", "web");
    put_token(&db, "other", "new");
    run(
        &db,
        "INSERT INTO approvals (id, tool, target, args_hash, risk, requested_by, state, expires_at) VALUES
           ('p', 'exec', 'web', x'00', 'low', 'u', 'pending', 1), ('a', 'exec', 'web', x'00', 'low', 'u', 'approved', 1),
           ('u', 'exec', 'web', x'00', 'low', 'u', 'used', 1), ('o', 'exec', 'vm', x'00', 'low', 'u', 'pending', 1);
         INSERT INTO secrets (name, nonce, ciphertext, created_at) VALUES ('driver.web', x'00', x'00', 1), ('keep', x'00', x'00', 1);",
    );
    remove(&db, "web", true).await.unwrap();
    let row = "SELECT name || '|' || state || '|' || removed_at || '|' || probe_endpoint_id || '|' || retired_endpoints
               FROM machines WHERE id = 'web'";
    assert_eq!(one(&db, row), format!("web (removed)|revoked|{NOW}|e1|[\"e1\"]"));
    assert_eq!(one(&db, "SELECT expires_at FROM join_tokens WHERE id = 't1'"), "0");
    assert_eq!(one(&db, "SELECT expires_at FROM join_tokens WHERE id = 'other'"), (NOW + 60).to_string());
    assert_eq!(
        one(&db, "SELECT group_concat(id || ':' || state, ' ') FROM (SELECT * FROM approvals ORDER BY id)"),
        "a:expired o:pending p:expired u:used"
    );
    assert_eq!(one(&db, "SELECT group_concat(name) FROM secrets"), "keep");

    // the name can be used again, and a second machine of that name removed too
    run(&db, "INSERT INTO machines (id, site_id, name, kind) VALUES ('web2', 's', 'web', 'linux')");
    remove(&db, "web2", false).await.unwrap();
    assert_eq!(one(&db, "SELECT name FROM machines WHERE id = 'web2'"), "web (removed 2)");

    assert_eq!(refusal(remove(&db, "web", true).await), MachineRefusal::Removed, "twice does nothing");
    assert!(matches!(remove(&db, "nobody", true).await, Err(StoreError::NoSuchRow("machines"))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_joined_needs_a_fresh_code_and_one_that_never_did_does_not() {
    let db = db("stepup");
    assert_eq!(refusal(remove(&db, "web", false).await), MachineRefusal::StepUp);
    assert_eq!(refusal(rejoin(&db, "web", false, "t").await), MachineRefusal::StepUp);
    assert_eq!(one(&db, "SELECT state || removed_at IS NULL FROM machines WHERE id = 'web'"), "1", "nothing changed");
    rejoin(&db, "new", false, "t").await.unwrap();
    remove(&db, "new", false).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_waits_for_a_job_and_for_a_step_that_outlived_its_job() {
    let db = db("busy");
    run(
        &db,
        "INSERT INTO jobs (id, kind, name, target, requested_by, state) VALUES ('j', 'runbook', 'patch', 'web', 'u', 'running')",
    );
    assert_eq!(refusal(remove(&db, "web", true).await), MachineRefusal::Job("patch".into()));
    run(
        &db,
        &format!(
            "UPDATE jobs SET state = 'timed_out', ended_at = {}; INSERT INTO job_steps (job_id, step_id, state) VALUES ('j', 'up', 'running')",
            NOW - 60_000
        ),
    );
    assert_eq!(refusal(remove(&db, "web", true).await), MachineRefusal::Step("patch".into()));
    // a hub that restarted never records the step's result; it doesn't hold the machine for good
    run(&db, &format!("UPDATE jobs SET ended_at = {}", NOW - DAY - 1));
    remove(&db, "web", true).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_waits_for_a_quarantine_that_isolated_the_machine() {
    let db = db("quarantine");
    for state in ["applying", "active", "releasing"] {
        run(&db, &format!("UPDATE machines SET quarantine = '{state}' WHERE id = 'web'"));
        assert_eq!(refusal(remove(&db, "web", true).await), MachineRefusal::Quarantined, "{state}");
    }
    // it failed after it isolated the machine
    run(
        &db,
        "UPDATE machines SET quarantine = 'failed' WHERE id = 'web';
         INSERT INTO jobs (id, kind, name, target, requested_by, state, started_at) VALUES ('q', 'runbook', 'quarantine', 'web', 'u', 'failed', 1);
         INSERT INTO job_steps (job_id, step_id, state, stdout) VALUES ('q', 'isolate', 'succeeded', '{}')",
    );
    assert_eq!(refusal(remove(&db, "web", true).await), MachineRefusal::Quarantined);
    // released since
    run(
        &db,
        "INSERT INTO jobs (id, kind, name, target, requested_by, state, started_at) VALUES ('r', 'runbook', 'quarantine-release', 'web', 'u', 'succeeded', 2)",
    );
    remove(&db, "web", true).await.unwrap();
    // one that only waits for an approval, or failed before it isolated anything, isolated nothing
    run(&db, "UPDATE machines SET quarantine = 'pending' WHERE id = 'new'");
    remove(&db, "new", false).await.unwrap();
    run(&db, "UPDATE machines SET quarantine = 'failed' WHERE id = 'vm'");
    remove(&db, "vm", true).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_proxmox_host_waits_for_its_guests_and_unbinds_them() {
    let db = db("host");
    run(&db, "UPDATE machines SET quarantine = 'active' WHERE id = 'vm'");
    assert_eq!(refusal(remove(&db, "pve", true).await), MachineRefusal::Guest("vm".into()));
    run(
        &db,
        "UPDATE machines SET quarantine = 'none' WHERE id = 'vm';
         INSERT INTO jobs (id, kind, name, target, requested_by, state) VALUES ('j', 'runbook', 'patch', 'vm', 'u', 'running')",
    );
    assert_eq!(refusal(remove(&db, "pve", true).await), MachineRefusal::Guest("vm".into()));
    run(&db, "UPDATE jobs SET state = 'succeeded'");
    remove(&db, "pve", true).await.unwrap();
    assert_eq!(
        one(
            &db,
            "SELECT proxmox_ref IS NULL AND proxmox_ref_confirmed_by IS NULL AND proxmox_ref_state = 'none' AND state = 'enrolled' FROM machines WHERE id = 'vm'"
        ),
        "1"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_join_command_ends_every_earlier_one_and_cuts_off_only_a_machine_that_joined() {
    let db = db("rejoin");
    put_token(&db, "t1", "web");
    put_token(&db, "t2", "web");
    rejoin(&db, "web", true, "t3").await.unwrap();
    assert_eq!(one(&db, "SELECT group_concat(expires_at) FROM join_tokens WHERE id IN ('t1', 't2')"), "0,0");
    assert_eq!(one(&db, "SELECT expires_at FROM join_tokens WHERE id = 't3'"), (NOW + 60).to_string());
    let row = "SELECT name || '|' || state || '|' || probe_endpoint_id || '|' || retired_endpoints FROM machines WHERE id = 'web'";
    assert_eq!(one(&db, row), "web|revoked|e1|[\"e1\"]");
    rejoin(&db, "web", true, "t4").await.unwrap();
    assert_eq!(one(&db, row), "web|revoked|e1|[\"e1\"]", "retired once");

    // a join that arrived before the new command, and waited, can't use the old one
    let late = join(&db, "t1", "web", 1).await;
    assert!(matches!(late, Err(StoreError::TokenRefused(TokenRefusal::Expired))), "{late:?}");
    join(&db, "t4", "web", NOW).await.unwrap();

    rejoin(&db, "new", false, "t5").await.unwrap();
    assert_eq!(one(&db, "SELECT state || retired_endpoints FROM machines WHERE id = 'new'"), "pending[]");
    assert_eq!(refusal(rejoin(&db, "pve", true, "t6").await), MachineRefusal::NoProbe);
    remove(&db, "new", false).await.unwrap();
    assert_eq!(refusal(rejoin(&db, "new", true, "t7").await), MachineRefusal::Removed);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_machine_takes_no_job_join_or_token() {
    let db = db("after");
    let for_level = |id: &str, t: &str| WriteCmd::MachineToken { machine_id: id.into(), token: token(t, id) };
    let job = |id: &str, target: &str| {
        WriteCmd::CreateJob(Row::from([
            ("id", Value::Text(id.into())),
            ("kind", Value::Text("runbook".into())),
            ("name", Value::Text("patch".into())),
            ("target", Value::Text(target.into())),
            ("requested_by", Value::Text("u".into())),
            ("state", Value::Text("running".into())),
        ]))
    };
    db.writer().send(for_level("web", "l1")).await.unwrap();
    assert_eq!(refusal(db.writer().send(for_level("new", "l2")).await.map(|_| ())), MachineRefusal::NotEnrolled);
    remove(&db, "web", true).await.unwrap();
    assert_eq!(refusal(db.writer().send(for_level("web", "l3")).await.map(|_| ())), MachineRefusal::Removed);
    assert_eq!(refusal(db.writer().send(job("j1", "web")).await.map(|_| ())), MachineRefusal::Removed);
    db.writer().send(job("j2", "vm")).await.unwrap();
    // even a token that is somehow still good doesn't bring it back
    put_token(&db, "good", "web");
    assert_eq!(refusal(join(&db, "good", "web", NOW).await), MachineRefusal::Removed);
    assert_eq!(one(&db, "SELECT used_at IS NULL FROM join_tokens WHERE id = 'good'"), "1");
}
