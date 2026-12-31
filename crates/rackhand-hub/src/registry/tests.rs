use std::sync::Arc;

use rackhand_store::ids::now_ms;
use rackhand_store::{Db, RowWrite, WriteCmd};
use rusqlite::types::Value;

use super::Registry;
use super::tokens::hash;

#[tokio::test(flavor = "multi_thread")]
async fn tokens_stored_hashed_never_plain() {
    let dir = std::env::temp_dir().join(format!("rackhand-registry-tokens-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    db.writer()
        .send(WriteCmd::Batch(vec![RowWrite::insert(
            "users",
            [
                ("id", Value::Text("u1".into())),
                ("name", Value::Text("admin".into())),
                ("role", Value::Text("admin".into())),
                ("created_at", Value::Integer(0)),
            ]
            .into_iter()
            .collect(),
        )]))
        .await
        .unwrap();
    let registry = Registry::load(db.clone()).unwrap();
    let tokens = [
        registry.invite_device("u1", "admin", now_ms()).await.unwrap(),
        registry.invite_operator("admin", now_ms()).await.unwrap(),
        registry.invite_peer("admin", now_ms()).await.unwrap(),
    ];
    let stored: Vec<Vec<u8>> = db
        .readers()
        .with(|c| {
            let mut stmt = c.prepare("SELECT hash FROM join_tokens")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect()
        })
        .unwrap();
    assert_eq!(stored.len(), 3);
    // Every byte the database holds, including the write-ahead log that hasn't been checkpointed.
    let mut bytes = Vec::new();
    for file in ["hub.db", "hub.db-wal"] {
        if let Ok(b) = std::fs::read(dir.join(file)) {
            bytes.extend(b);
        }
    }
    assert!(bytes.len() > 4096, "nothing to scan");
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    for t in &tokens {
        assert!(t.as_str().len() >= 26, "128 bits of token: {}", t.as_str().len());
        assert!(!contains(t.as_str().as_bytes()), "token text in the database");
        assert!(!contains(t.as_str().to_ascii_lowercase().as_bytes()), "token text in the database");
        let h = hash(t);
        assert!(stored.contains(&h.to_vec()), "the hash is what's stored");
        assert!(contains(&h), "the hash is in the file");
    }
}

/// 7.3.12: revoking a machine marks it and stops admitting its probe, at once and after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_machine_closes_its_endpoint_and_marks_it() {
    use rackhand_net::registry::{Admission, Registry as _};
    let dir = std::env::temp_dir().join(format!("rackhand-registry-revoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    let endpoint = iroh::SecretKey::from_bytes(&[5u8; 32]).public();
    let t = |s: &str| Value::Text(s.into());
    let machine = |id: &str, endpoint: Option<String>| {
        let mut row = rackhand_store::Row::from([
            ("id", t(id)),
            ("site_id", t("s")),
            ("name", t(id)),
            ("kind", t("linux")),
            ("state", t("enrolled")),
        ]);
        if let Some(e) = endpoint {
            row.insert("probe_endpoint_id", Value::Text(e));
        }
        RowWrite::insert("machines", row)
    };
    let site = rackhand_store::Row::from([("id", t("s")), ("name", t("home")), ("timezone", t("UTC"))]);
    db.writer()
        .send(WriteCmd::Batch(vec![
            RowWrite::insert("sites", site),
            machine("a", Some(endpoint.to_string())),
            machine("never", None),
        ]))
        .await
        .unwrap();
    let registry = Registry::load(db.clone()).unwrap();
    let probe = rackhand_proto::alpn::PROBE;
    assert_eq!(registry.admission(probe, &endpoint), Admission::Allowed);
    let mut cut_off = registry.revocations().subscribe();
    assert!(registry.revoke_machine("a").await.unwrap());
    assert_eq!(registry.admission(probe, &endpoint), Admission::Revoked, "at once");
    assert_eq!(cut_off.try_recv().unwrap(), endpoint, "an open connection hears of it");
    let state = |id: &str| -> String {
        db.readers().with(|c| c.query_row("SELECT state FROM machines WHERE id = ?1", [id], |r| r.get(0))).unwrap()
    };
    assert_eq!(state("a"), "revoked");
    assert!(registry.revoke_machine("a").await.unwrap(), "again is fine");
    assert!(registry.revoke_machine("never").await.unwrap(), "a machine that never enrolled has no endpoint to close");
    assert_eq!(state("never"), "revoked");
    assert!(!registry.revoke_machine("nobody").await.unwrap(), "no such machine");
    let reloaded = Registry::load(db.clone()).unwrap();
    assert_eq!(reloaded.admission(probe, &endpoint), Admission::Revoked, "after a restart");
}

/// D235: a join and a removal at the same time leave nothing admitted, whichever goes first.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_and_a_removal_at_once_admit_nothing() {
    use rackhand_net::registry::{Admission, Registry as _};
    use rackhand_proto::common::{Access, ProbeConfig, ProbeMode};
    use rackhand_proto::join::{JoinRequest, MachineJoin, ManagedSetup, join_request, join_response};

    use super::join_server::{HubInfo, JoinServer, ManagedSetupSource};

    struct NoSetup;
    impl ManagedSetupSource for NoSetup {
        fn managed_setup(&self, _: ulid::Ulid, _: bool) -> ManagedSetup {
            ManagedSetup::default()
        }
    }
    let dir = std::env::temp_dir().join(format!("rackhand-registry-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    let t = |s: &str| Value::Text(s.into());
    let site = [("id", t("s")), ("name", t("home")), ("timezone", t("UTC")), ("is_local", Value::Integer(1))];
    db.writer().send(WriteCmd::Batch(vec![RowWrite::insert("sites", site.into_iter().collect())])).await.unwrap();
    let registry = Registry::load(db.clone()).unwrap();
    let info = HubInfo {
        site: "home".into(),
        version: "0.1.0".into(),
        relays: vec![],
        hub_addrs: vec![],
        probe_config: ProbeConfig::default(),
    };
    let (server, _joined) = JoinServer::new(registry.clone(), Arc::new(NoSetup), info);
    for (n, removal_first) in [(1u8, true), (2, false)] {
        let add = super::machines::AddMachine {
            site_id: "s".into(),
            name: "web".into(),
            kind: "linux".into(),
            access: Access::Monitor,
            mode: ProbeMode::Local,
            roles: vec![],
        };
        let (id, token) = registry.add_machine(&add, "admin", now_ms()).await.unwrap();
        let caller = iroh::SecretKey::from_bytes(&[n; 32]).public();
        let removal = {
            let registry = registry.clone();
            async move { registry.remove_machine(&id.to_string(), true, now_ms()).await.unwrap() }
        };
        let join = {
            let server = server.clone();
            let machine = MachineJoin {
                token: token.as_str().into(),
                mode: ProbeMode::Local as i32,
                access: Access::Monitor as i32,
                ..Default::default()
            };
            let req = JoinRequest { kind: Some(join_request::Kind::Machine(machine)) };
            async move { server.handle(req, caller, "ip:192.0.2.1", now_ms()).await.kind }
        };
        // both wait at the lock, which lets them through in the order they came
        let held = registry.cutting.lock().await;
        let pause = || tokio::time::sleep(std::time::Duration::from_millis(100));
        let (removal, join) = if removal_first {
            let removal = tokio::spawn(removal);
            pause().await;
            (removal, tokio::spawn(join))
        } else {
            let join = tokio::spawn(join);
            pause().await;
            (tokio::spawn(removal), join)
        };
        pause().await;
        drop(held);
        removal.await.unwrap();
        let joined = matches!(join.await.unwrap(), Some(join_response::Kind::Machine(_)));
        assert_eq!(joined, !removal_first);
        assert_ne!(registry.admission(rackhand_proto::alpn::PROBE, &caller), Admission::Allowed, "{removal_first}");
        let state: String = db
            .readers()
            .with(|c| c.query_row("SELECT state FROM machines WHERE id = ?1", [id.to_string()], |r| r.get(0)))
            .unwrap();
        assert_eq!(state, "revoked");
    }
}
