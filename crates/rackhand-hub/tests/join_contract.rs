//! The `rackhand/join/1` contract (7.3.1, 7.3.12) between real endpoints, with the hub's Registry and join server.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use iroh::Endpoint;
use iroh::endpoint::Connection;
use prost::Message;
use rackhand_hub::registry::Registry;
use rackhand_hub::registry::join_server::{HubInfo, JoinServer, Joined, ManagedSetupSource};
use rackhand_hub::registry::machines::AddMachine;
use rackhand_hub::registry::tokens::{Token, TokenKind};
use rackhand_net::registry::{Admission, Registry as _};
use rackhand_net::router::{Router, handler};
use rackhand_net::testing::{endpoint, local_relay};
use rackhand_proto::common::{Access, HostFacts, ProbeConfig, ProbeMode, RelayUrl, RunnerInfo, SemVer, SshHostKey};
use rackhand_proto::frame;
use rackhand_proto::join::join_request::Kind as Req;
use rackhand_proto::join::join_response::Kind as Resp;
use rackhand_proto::join::{
    DeviceJoin, JoinError, JoinRequest, JoinResponse, MachineJoin, MachineJoined, ManagedSetup, OperatorJoin, PeerJoin,
};
use rackhand_proto::{alpn, signed};
use rackhand_store::ids::now_ms;
use rackhand_store::{Db, RegistryChange, RowUpdate, RowWrite, WriteCmd};
use rusqlite::types::Value;
use tokio::sync::mpsc::UnboundedReceiver;

const SITE_ID: &str = "01JSITE0000000000000000000";
const USER_ID: &str = "01JUSER0000000000000000000";
const MIN: i64 = 60_000;

/// The keys, sudoers and command list come from the SSH system and the command lists (T51, T53); here, fixed values
/// with a command list really signed by the hub key.
struct FixedSetup {
    key: SigningKey,
}

impl ManagedSetupSource for FixedSetup {
    fn managed_setup(&self, _machine_id: ulid::Ulid, with_assistant: bool) -> ManagedSetup {
        ManagedSetup {
            automation_pubkey: "ssh-ed25519 AAAAautomation rackhand".into(),
            assistant_pubkey: with_assistant.then(|| "ssh-ed25519 AAAAassistant rackhand-ai".into()),
            sudoers: "rackhand ALL=(root) NOPASSWD: /usr/local/libexec/rackhand-run\n".into(),
            commands: Some(signed::sign(&self.key, "commands", 1, now_ms(), now_ms() + 60 * MIN, b"{\"commands\":[]}")),
        }
    }
}

struct Hub {
    db: Arc<Db>,
    registry: Arc<Registry>,
    server: Arc<JoinServer>,
    joined: UnboundedReceiver<Joined>,
    endpoint: Endpoint,
    relay_url: iroh::RelayUrl,
    key: SigningKey,
    _relay: iroh_relay::server::Server,
}

fn row(cols: &[(&'static str, Value)]) -> rackhand_store::Row {
    cols.iter().cloned().collect()
}

async fn hub(name: &str) -> Hub {
    let dir = std::env::temp_dir().join(format!("rackhand-join-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    db.writer()
        .send(WriteCmd::Batch(vec![
            RowWrite::insert(
                "sites",
                row(&[
                    ("id", Value::Text(SITE_ID.into())),
                    ("name", Value::Text("home".into())),
                    ("timezone", Value::Text("Europe/Berlin".into())),
                    ("is_local", Value::Integer(1)),
                ]),
            ),
            RowWrite::insert(
                "users",
                row(&[
                    ("id", Value::Text(USER_ID.into())),
                    ("name", Value::Text("admin".into())),
                    ("role", Value::Text("admin".into())),
                    ("created_at", Value::Integer(0)),
                ]),
            ),
        ]))
        .await
        .unwrap();
    let registry = Registry::load(db.clone()).unwrap();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let info = HubInfo {
        site: "home".into(),
        version: "0.1.0".into(),
        relays: vec!["https://relay.example.net".into()],
        hub_addrs: vec!["192.0.2.10:7843".into()],
        probe_config: ProbeConfig { interval_s: 15, buffer_max_mb: 64, ..ProbeConfig::default() },
    };
    let (server, joined) = JoinServer::new(registry.clone(), Arc::new(FixedSetup { key: key.clone() }), info);
    let (relay, relay_url) = local_relay().await;
    let ep = endpoint(&relay_url, &[alpn::JOIN, alpn::PROBE, alpn::TUNNEL]).await;
    let s = server.clone();
    let router = Router::new(ep.clone(), registry.clone())
        .route(alpn::JOIN, handler(move |conn| s.clone().serve(conn)))
        .route(alpn::PROBE, handler(echo))
        .route(alpn::TUNNEL, handler(echo));
    tokio::spawn(router.serve());
    Hub { db, registry, server, joined, endpoint: ep, relay_url, key, _relay: relay }
}

async fn echo(conn: Connection) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        if let Ok(data) = recv.read_to_end(1 << 16).await {
            let _ = send.write_all(&data).await;
            let _ = send.finish();
        }
    }
}

impl Hub {
    fn addr(&self) -> iroh::EndpointAddr {
        let mut addr = self.endpoint.addr();
        addr.addrs.insert(iroh::TransportAddr::Relay(self.relay_url.clone()));
        addr
    }

    async fn client(&self) -> Endpoint {
        endpoint(&self.relay_url, &[]).await
    }

    /// One join over QUIC from `client`.
    async fn join(&self, client: &Endpoint, req: Req) -> Resp {
        let conn = client.connect(self.addr(), alpn::JOIN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&frame::encode(&JoinRequest { kind: Some(req) }).unwrap()).await.unwrap();
        send.finish().unwrap();
        let data = tokio::time::timeout(Duration::from_secs(20), recv.read_to_end(1 << 20)).await.unwrap().unwrap();
        conn.close(0u32.into(), b"done");
        let body = frame::read_frame(&mut data.as_slice()).unwrap();
        JoinResponse::decode(body.as_slice()).unwrap().kind.unwrap()
    }

    async fn add_machine(&self, name: &str, access: Access, roles: &[&str]) -> (ulid::Ulid, Token) {
        let add = AddMachine {
            site_id: SITE_ID.into(),
            name: name.into(),
            kind: "linux".into(),
            access,
            mode: ProbeMode::Local,
            roles: roles.iter().map(|r| r.to_string()).collect(),
        };
        self.registry.add_machine(&add, "admin", now_ms()).await.unwrap()
    }

    fn query(&self, sql: &str) -> Vec<String> {
        self.db
            .readers()
            .with(|c| {
                let mut stmt = c.prepare(sql)?;
                let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
                rows.map(|r| r.map(|v| v.unwrap_or_default())).collect()
            })
            .unwrap()
    }
}

fn facts(role: &str) -> HostFacts {
    HostFacts {
        hostname: "web1".into(),
        os_name: "debian".into(),
        os_version: "12".into(),
        kernel: "6.1.0".into(),
        arch: "x86_64".into(),
        machine_role: role.into(),
        interfaces: vec![],
    }
}

fn host_keys() -> Vec<SshHostKey> {
    vec![SshHostKey { algorithm: "ssh-ed25519".into(), public_key: "AAAAhostkey".into() }]
}

fn machine_req(token: &Token, access: Access) -> Req {
    Req::Machine(MachineJoin {
        token: token.as_str().into(),
        facts: Some(facts("")),
        ssh_host_keys: host_keys(),
        mode: ProbeMode::Local as i32,
        access: access as i32,
    })
}

fn joined(resp: Resp) -> MachineJoined {
    match resp {
        Resp::Machine(m) => m,
        other => panic!("expected a machine join, got {other:?}"),
    }
}

fn error(resp: Resp) -> JoinError {
    match resp {
        Resp::Error(e) => JoinError::try_from(e.code).unwrap(),
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_managed_join_returns_managed_setup() {
    let mut hub = hub("managed").await;
    let (id, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    let client = hub.client().await;
    let m = joined(hub.join(&client, machine_req(&token, Access::Managed)).await);
    assert_eq!(m.machine_id, id.to_bytes().to_vec());
    assert_eq!(m.access, Access::Managed as i32);
    assert_eq!(m.config.unwrap().interval_s, 15);
    assert_eq!(m.hub_addrs, ["192.0.2.10:7843"]);
    let setup = m.managed.expect("managed setup");
    assert!(setup.automation_pubkey.starts_with("ssh-ed25519 "));
    assert!(setup.assistant_pubkey.is_some());
    assert!(setup.sudoers.contains("rackhand"));
    let commands = setup.commands.unwrap();
    signed::verify(&commands, &hub.key.verifying_key(), "commands", 0, now_ms()).expect("hub-signed command list");
    let event = hub.joined.recv().await.unwrap();
    assert_eq!((event.kind, event.endpoint_id), (TokenKind::Machine, client.id()));
    assert_eq!(event.ssh_host_keys, host_keys(), "host keys go to the SSH system");
    assert_eq!(
        hub.query(&format!("SELECT state || ' ' || probe_endpoint_id FROM machines WHERE id = '{id}'")),
        [format!("pending {}", client.id())],
        "a managed machine is pending until the hub's SSH test passes (D84)"
    );
    assert_eq!(hub.registry.admission(alpn::PROBE, &client.id()), Admission::Allowed);
    let reloaded = Registry::load(hub.db.clone()).unwrap();
    assert_eq!(reloaded.admission(alpn::PROBE, &client.id()), Admission::Allowed, "after a restart");
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_monitor_join_has_no_managed_setup_or_host_keys() {
    let mut hub = hub("monitor").await;
    let (id, token) = hub.add_machine("cam", Access::Monitor, &[]).await;
    let m = joined(hub.join(&hub.client().await, machine_req(&token, Access::Monitor)).await);
    assert_eq!(m.access, Access::Monitor as i32);
    assert!(m.managed.is_none(), "monitor gets no accounts");
    assert!(hub.joined.recv().await.unwrap().ssh_host_keys.is_empty(), "the hub keeps no host keys for monitor");
    assert_eq!(
        hub.query(&format!("SELECT state FROM machines WHERE id = '{id}'")),
        ["enrolled"],
        "no SSH test for monitor, so the join enrolls it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn role_hub_gets_no_assistant_key() {
    let hub = hub("role-hub").await;
    let (_, token) = hub.add_machine("hub", Access::Managed, &["hub"]).await;
    let m = joined(hub.join(&hub.client().await, machine_req(&token, Access::Managed)).await);
    assert!(m.managed.unwrap().assistant_pubkey.is_none());
    // The role comes from the token, not from what the machine says about itself.
    let (_, token) = hub.add_machine("other", Access::Managed, &[]).await;
    let mut req = machine_req(&token, Access::Managed);
    if let Req::Machine(m) = &mut req {
        m.facts = Some(facts("hub"));
    }
    assert!(joined(hub.join(&hub.client().await, req).await).managed.unwrap().assistant_pubkey.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn access_mismatch_fails_invalid() {
    let hub = hub("mismatch").await;
    let (_, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    let client = hub.client().await;
    assert_eq!(error(hub.join(&client, machine_req(&token, Access::Monitor)).await), JoinError::Invalid);
    assert_eq!(hub.registry.admission(alpn::PROBE, &client.id()), Admission::Unknown);
    // The token wasn't used up.
    joined(hub.join(&client, machine_req(&token, Access::Managed)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn used_expired_and_wrong_kind_tokens_refused() {
    let hub = hub("refused").await;
    let client = hub.client().await;
    let (_, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    joined(hub.join(&client, machine_req(&token, Access::Managed)).await);
    assert_eq!(error(hub.join(&client, machine_req(&token, Access::Managed)).await), JoinError::Used);

    let add = AddMachine {
        site_id: SITE_ID.into(),
        name: "old".into(),
        kind: "linux".into(),
        access: Access::Managed,
        mode: ProbeMode::Local,
        roles: vec![],
    };
    let (_, old) = hub.registry.add_machine(&add, "admin", now_ms() - 61 * MIN).await.unwrap();
    assert_eq!(error(hub.join(&client, machine_req(&old, Access::Managed)).await), JoinError::Expired);

    let invite = hub.registry.invite_device(USER_ID, "admin", now_ms()).await.unwrap();
    assert_eq!(error(hub.join(&client, machine_req(&invite, Access::Managed)).await), JoinError::WrongKind);
    let unknown = Token::parse("0000000000000000000000000");
    assert_eq!(error(hub.join(&client, machine_req(&unknown, Access::Managed)).await), JoinError::Invalid);

    // Two joins racing with one token: exactly one succeeds.
    let (_, token) = hub.add_machine("race", Access::Managed, &[]).await;
    let (a, b) = (hub.client().await, hub.client().await);
    let (ra, rb) = tokio::join!(
        hub.server.handle(
            JoinRequest { kind: Some(machine_req(&token, Access::Managed)) },
            a.id(),
            "ip:203.0.113.1",
            now_ms()
        ),
        hub.server.handle(
            JoinRequest { kind: Some(machine_req(&token, Access::Managed)) },
            b.id(),
            "ip:203.0.113.2",
            now_ms()
        ),
    );
    let mut kinds: Vec<String> = [ra, rb]
        .into_iter()
        .map(|r| match r.kind.unwrap() {
            Resp::Machine(_) => "joined".to_string(),
            Resp::Error(e) => format!("{:?}", JoinError::try_from(e.code).unwrap()),
            other => format!("{other:?}"),
        })
        .collect();
    kinds.sort();
    assert_eq!(kinds, ["Used", "joined"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_operator_and_peer_invites_join() {
    let hub = hub("invites").await;
    let device = hub.client().await;
    let invite = hub.registry.invite_device(USER_ID, "admin", now_ms()).await.unwrap();
    let resp = hub
        .join(&device, Req::Device(DeviceJoin { invite_secret: invite.as_str().into(), device_name: "laptop".into() }))
        .await;
    let Resp::Device(d) = resp else { panic!("{resp:?}") };
    assert_eq!((d.user.as_str(), d.hub_site.as_str()), ("admin", "home"));
    for a in [alpn::TUNNEL, alpn::XFER] {
        assert_eq!(hub.registry.admission(a, &device.id()), Admission::Allowed);
    }
    assert_eq!(hub.registry.admission(alpn::PROBE, &device.id()), Admission::Unknown);
    // Registered for real: the router serves the device on its ALPN.
    let conn = device.connect(hub.addr(), alpn::TUNNEL).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"hello");

    let operator = hub.client().await;
    let invite = hub.registry.invite_operator("admin", now_ms()).await.unwrap();
    let resp = hub
        .join(
            &operator,
            Req::Operator(OperatorJoin {
                invite_secret: invite.as_str().into(),
                operator_name: "op1".into(),
                runners: vec![RunnerInfo { name: "claude".into(), version: "2.0".into() }],
            }),
        )
        .await;
    let Resp::Operator(o) = resp else { panic!("{resp:?}") };
    assert_eq!(o.hub_site, "home");
    for a in [alpn::OPERATOR, alpn::MCP] {
        assert_eq!(hub.registry.admission(a, &operator.id()), Admission::Allowed);
    }

    let peer = hub.client().await;
    let invite = hub.registry.invite_peer("admin", now_ms()).await.unwrap();
    let resp = hub.join(&peer, peer_req(&invite, "lab-b")).await;
    let Resp::Peer(p) = resp else { panic!("{resp:?}") };
    assert_eq!((p.site.as_str(), p.hub_version.unwrap().version.as_str()), ("home", "0.1.0"));
    assert_eq!(p.relays, [RelayUrl { url: "https://relay.example.net".into() }]);
    for a in [alpn::PEER, alpn::XFER] {
        assert_eq!(hub.registry.admission(a, &peer.id()), Admission::Allowed);
    }
    assert_eq!(hub.query("SELECT site FROM peers"), ["lab-b"]);

    // A restarted hub loads the same admission from its tables.
    let reloaded = Registry::load(hub.db.clone()).unwrap();
    for (id, alpns) in [
        (device.id(), [alpn::TUNNEL, alpn::XFER]),
        (operator.id(), [alpn::OPERATOR, alpn::MCP]),
        (peer.id(), [alpn::PEER, alpn::XFER]),
    ] {
        for a in alpns {
            assert_eq!(reloaded.admission(a, &id), Admission::Allowed, "{} after reload", String::from_utf8_lossy(a));
        }
    }
}

fn peer_req(invite: &Token, site: &str) -> Req {
    Req::Peer(PeerJoin {
        invite_secret: invite.as_str().into(),
        site: site.into(),
        hub_version: Some(SemVer { version: "0.1.0".into() }),
        relays: vec![],
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_with_known_site_name_fails() {
    let hub = hub("peer-name").await;
    let invite = hub.registry.invite_peer("admin", now_ms()).await.unwrap();
    assert_eq!(
        error(hub.join(&hub.client().await, peer_req(&invite, "home")).await),
        JoinError::SiteNameTaken,
        "the local site"
    );
    let Resp::Peer(_) = hub.join(&hub.client().await, peer_req(&invite, "lab-b")).await else { panic!() };
    let again = hub.registry.invite_peer("admin", now_ms()).await.unwrap();
    assert_eq!(
        error(hub.join(&hub.client().await, peer_req(&again, "lab-b")).await),
        JoinError::SiteNameTaken,
        "a known peer"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn eleven_failures_per_minute_rate_limited() {
    let hub = hub("rate").await;
    let caller = hub.client().await.id();
    let bad = || JoinRequest { kind: Some(machine_req(&Token::parse("1111111111111111111111111"), Access::Managed)) };
    let code = |r: JoinResponse| match r.kind.unwrap() {
        Resp::Error(e) => JoinError::try_from(e.code).unwrap(),
        other => panic!("{other:?}"),
    };
    let t0 = now_ms();
    for i in 0..10 {
        assert_eq!(
            code(hub.server.handle(bad(), caller, "ip:203.0.113.9", t0 + i).await),
            JoinError::Invalid,
            "failure {i}"
        );
    }
    assert_eq!(code(hub.server.handle(bad(), caller, "ip:203.0.113.9", t0 + 10).await), JoinError::RateLimited);
    // Even a good token waits while the address is limited.
    let (_, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    let good = JoinRequest { kind: Some(machine_req(&token, Access::Managed)) };
    assert_eq!(code(hub.server.handle(good.clone(), caller, "ip:203.0.113.9", t0 + 20).await), JoinError::RateLimited);
    assert_eq!(
        code(hub.server.handle(bad(), caller, "ip:198.51.100.7", t0 + 20).await),
        JoinError::Invalid,
        "another address"
    );
    // A minute after the first failure, one slot is free again.
    let later = hub.server.handle(good, caller, "ip:203.0.113.9", t0 + MIN).await;
    assert!(matches!(later.kind, Some(Resp::Machine(_))), "{later:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn level_change_token_keeps_machine_id() {
    let hub = hub("level").await;
    let (id, token) = hub.add_machine("nas", Access::Monitor, &[]).await;
    let client = hub.client().await;
    joined(hub.join(&client, machine_req(&token, Access::Monitor)).await);
    // History and settings that must survive: a maintenance window and tags.
    hub.db
        .writer()
        .send(WriteCmd::Batch(vec![RowWrite::insert(
            "windows",
            row(&[
                ("id", Value::Text("w1".into())),
                ("machine_id", Value::Text(id.to_string())),
                ("rrule", Value::Text("daily 02:00 60m".into())),
                ("timezone", Value::Text("UTC".into())),
            ]),
        )]))
        .await
        .unwrap();
    let tags = RowUpdate {
        table: "machines",
        key: ("id", Value::Text(id.to_string())),
        set: row(&[("tags", Value::Text("[\"db\"]".into()))]),
    };
    hub.db
        .writer()
        .send(WriteCmd::RegistryChange(RegistryChange { updates: vec![tags], ..Default::default() }))
        .await
        .unwrap();

    let change = hub.registry.level_change_token(id, Access::Managed, "admin", now_ms()).await.unwrap();
    assert_eq!(
        error(hub.join(&client, machine_req(&change, Access::Monitor)).await),
        JoinError::Invalid,
        "bound to the new level"
    );
    let m = joined(hub.join(&client, machine_req(&change, Access::Managed)).await);
    assert_eq!(m.machine_id, id.to_bytes().to_vec(), "same machine id");
    assert!(m.managed.is_some());
    assert_eq!(
        hub.query(&format!("SELECT access || ' ' || tags || ' ' || state FROM machines WHERE id = '{id}'")),
        ["managed [\"db\"] enrolled"]
    );
    assert_eq!(hub.query("SELECT id FROM windows"), ["w1"]);
    assert_eq!(hub.query("SELECT CAST(count(*) AS TEXT) FROM machines"), ["1"]);
}

/// The machine's address at join (T49): the IP a direct caller came from, so the hub can reach it over SSH. A relayed
/// join records none, and a machine whose address names its API (a driver is attached) keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn machine_join_records_direct_address() {
    let hub = hub("address").await;
    let join = |token: &Token, remote: &'static str, caller: u8| {
        let req = JoinRequest { kind: Some(machine_req(token, Access::Managed)) };
        let (server, caller) = (hub.server.clone(), iroh::SecretKey::from_bytes(&[caller; 32]).public());
        async move { server.handle(req, caller, remote, now_ms()).await.kind.unwrap() }
    };
    let address = |id: ulid::Ulid| hub.query(&format!("SELECT address FROM machines WHERE id = '{id}'"));

    let (direct, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    joined(join(&token, "ip:198.51.100.7", 1).await);
    assert_eq!(address(direct), ["198.51.100.7"]);

    let (relayed, token) = hub.add_machine("web2", Access::Managed, &[]).await;
    joined(join(&token, "relay:https://relay.example.net/", 2).await);
    assert_eq!(address(relayed), [""], "no address for a relayed join");

    let (pve, token) = hub.add_machine("pve1", Access::Managed, &[]).await;
    let api = RowUpdate {
        table: "machines",
        key: ("id", Value::Text(pve.to_string())),
        set: row(&[
            ("driver", Value::Text("proxmox".into())),
            ("address", Value::Text("https://192.0.2.30:8006".into())),
        ]),
    };
    hub.db
        .writer()
        .send(WriteCmd::RegistryChange(RegistryChange { updates: vec![api], ..Default::default() }))
        .await
        .unwrap();
    joined(join(&token, "ip:198.51.100.9", 3).await);
    assert_eq!(address(pve), ["https://192.0.2.30:8006"], "the API's address is kept");
}

/// D236: after a new join command the old key never joins again, the token it tried stays good for another key, and the
/// machine keeps its id and history while a managed one passes its SSH test again.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_was_cut_off_joins_again_as_new_with_another_key_only() {
    let hub = hub("again").await;
    let (id, token) = hub.add_machine("web1", Access::Managed, &[]).await;
    let (old, new) = (hub.client().await, hub.client().await);
    joined(hub.join(&old, machine_req(&token, Access::Managed)).await);
    let own = |name: &str| {
        RowWrite::insert(
            "secrets",
            row(&[
                ("name", Value::Text(name.into())),
                ("nonce", Value::Blob(vec![0])),
                ("ciphertext", Value::Blob(vec![0])),
                ("created_at", Value::Integer(1)),
            ]),
        )
    };
    let rotated = format!("ssh.automation.machine.{id}");
    hub.db.writer().send(WriteCmd::Batch(vec![own(&rotated), own("ssh.automation")])).await.unwrap();
    hub.db
        .writer()
        .send(WriteCmd::RegistryChange(RegistryChange {
            updates: vec![RowUpdate {
                table: "machines",
                key: ("id", Value::Text(id.to_string())),
                set: row(&[("state", Value::Text("enrolled".into())), ("enrolled_at", Value::Integer(5))]),
            }],
            ..Default::default()
        }))
        .await
        .unwrap();

    let command = hub.registry.new_join_command(&id.to_string(), true, "admin", now_ms()).await.unwrap();
    assert_eq!(hub.registry.admission(alpn::PROBE, &old.id()), Admission::Revoked);
    assert_eq!(hub.query("SELECT name FROM secrets ORDER BY name").len(), 2, "a running job may still use its key");
    assert_eq!(error(hub.join(&old, machine_req(&command, Access::Managed)).await), JoinError::KeyRetired);
    assert_eq!(hub.registry.admission(alpn::PROBE, &old.id()), Admission::Revoked);
    let m = joined(hub.join(&new, machine_req(&command, Access::Managed)).await);
    assert_eq!(m.machine_id, id.to_bytes().to_vec(), "the same machine");
    assert_eq!(
        hub.query("SELECT state || ' ' || probe_endpoint_id || ' ' || (enrolled_at > 5) FROM machines"),
        [format!("pending {} 1", new.id())]
    );
    assert_eq!(hub.query("SELECT name FROM secrets"), ["ssh.automation"], "the join installed the hub's shared keys");
    assert_eq!(hub.registry.admission(alpn::PROBE, &new.id()), Admission::Allowed);

    // the first key stays dead after later commands and for another machine, also for a hub that restarted
    let next = hub.registry.new_join_command(&id.to_string(), true, "admin", now_ms()).await.unwrap();
    assert_eq!(error(hub.join(&old, machine_req(&next, Access::Managed)).await), JoinError::KeyRetired);
    let (_, other) = hub.add_machine("web2", Access::Managed, &[]).await;
    assert_eq!(error(hub.join(&old, machine_req(&other, Access::Managed)).await), JoinError::KeyRetired);
    let restarted = Registry::load(hub.db.clone()).unwrap();
    assert_eq!(restarted.admission(alpn::PROBE, &new.id()), Admission::Revoked);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_machines_token_and_key_join_nothing() {
    let hub = hub("removed").await;
    let (id, token) = hub.add_machine("web1", Access::Monitor, &[]).await;
    let client = hub.client().await;
    joined(hub.join(&client, machine_req(&token, Access::Monitor)).await);
    let change = hub.registry.level_change_token(id, Access::Managed, "admin", now_ms()).await.unwrap();
    hub.registry.remove_machine(&id.to_string(), true, now_ms()).await.unwrap();
    assert_eq!(error(hub.join(&client, machine_req(&change, Access::Managed)).await), JoinError::Expired);
    assert!(hub.registry.level_change_token(id, Access::Managed, "admin", now_ms()).await.is_err());
    assert_eq!(hub.registry.admission(alpn::PROBE, &client.id()), Admission::Revoked);
    // added again under its name, the machine is another one and needs another key
    let (again, token) = hub.add_machine("web1", Access::Monitor, &[]).await;
    assert_ne!(again, id);
    assert_eq!(error(hub.join(&client, machine_req(&token, Access::Monitor)).await), JoinError::KeyRetired);
    joined(hub.join(&hub.client().await, machine_req(&token, Access::Monitor)).await);
}

/// D236: of all the commands a machine was ever given only the newest works, once, also for a hub that restarted.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_command_ends_every_earlier_one() {
    let hub = hub("newest").await;
    let (id, first) = hub.add_machine("web1", Access::Monitor, &["db"]).await;
    let id = id.to_string();
    // never joined: no code is asked for, and nothing is cut off
    let second = hub.registry.new_join_command(&id, false, "admin", now_ms()).await.unwrap();
    assert_eq!(hub.query("SELECT state FROM machines"), ["pending"]);
    let client = hub.client().await;
    assert_eq!(error(hub.join(&client, machine_req(&first, Access::Monitor)).await), JoinError::Expired);
    joined(hub.join(&client, machine_req(&second, Access::Monitor)).await);
    assert_eq!(hub.query("SELECT roles FROM machines"), ["[\"db\"]"]);

    let change =
        hub.registry.level_change_token(id.parse().unwrap(), Access::Managed, "admin", now_ms()).await.unwrap();
    let refused = hub.registry.new_join_command(&id, false, "admin", now_ms()).await.unwrap_err();
    assert!(refused.to_string().contains("fresh code"), "{refused}");
    assert_eq!(hub.registry.admission(alpn::PROBE, &client.id()), Admission::Allowed, "a refusal cuts nothing off");
    let third = hub.registry.new_join_command(&id, true, "admin", now_ms()).await.unwrap();
    let fourth = hub.registry.new_join_command(&id, true, "admin", now_ms()).await.unwrap();
    let new = hub.client().await;
    for (old, access) in [(&first, Access::Monitor), (&change, Access::Managed), (&third, Access::Monitor)] {
        assert_eq!(error(hub.join(&new, machine_req(old, access)).await), JoinError::Expired);
    }
    assert_eq!(error(hub.join(&new, machine_req(&second, Access::Monitor)).await), JoinError::Used);
    let restarted = Registry::load(hub.db.clone()).unwrap();
    assert_eq!(restarted.admission(alpn::PROBE, &client.id()), Admission::Revoked);
    joined(hub.join(&new, machine_req(&fourth, Access::Monitor)).await);
    assert_eq!(hub.query("SELECT id || ' ' || state FROM machines"), [format!("{id} enrolled")]);
    assert_eq!(error(hub.join(&hub.client().await, machine_req(&fourth, Access::Monitor)).await), JoinError::Used);
}

/// 7.3.12: `unenroll` leaves the machine listed; its key and the commands it still had are dead, and a new one brings it
/// back.
#[tokio::test(flavor = "multi_thread")]
async fn an_unenrolled_machine_comes_back_with_a_new_command_only() {
    let hub = hub("unenrolled").await;
    let (id, token) = hub.add_machine("web1", Access::Monitor, &[]).await;
    let (old, new) = (hub.client().await, hub.client().await);
    joined(hub.join(&old, machine_req(&token, Access::Monitor)).await);
    let change = hub.registry.level_change_token(id, Access::Managed, "admin", now_ms()).await.unwrap();
    assert!(hub.registry.revoke_machine(&id.to_string()).await.unwrap());
    assert_eq!(error(hub.join(&new, machine_req(&change, Access::Managed)).await), JoinError::Expired);
    assert_eq!(hub.query("SELECT retired_endpoints FROM machines"), [format!("[\"{}\"]", old.id())]);
    let command = hub.registry.new_join_command(&id.to_string(), true, "admin", now_ms()).await.unwrap();
    assert_eq!(error(hub.join(&old, machine_req(&command, Access::Monitor)).await), JoinError::KeyRetired);
    joined(hub.join(&new, machine_req(&command, Access::Monitor)).await);
    assert_eq!(hub.query("SELECT state FROM machines"), ["enrolled"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_appliance_and_a_removed_machine_take_no_new_command() {
    let hub = hub("nocommand").await;
    let add = rackhand_hub::registry::agentless::AddAppliance {
        site_id: SITE_ID.into(),
        name: "nas1".into(),
        driver: "truenas".into(),
        address: "https://192.0.2.30".into(),
        fingerprint: None,
        attach: None,
    };
    let (nas, _) = hub.registry.add_appliance(&add, "admin", now_ms()).await.unwrap();
    let e = hub.registry.new_join_command(&nas, true, "admin", now_ms()).await.unwrap_err();
    assert!(e.to_string().contains("no probe"), "{e}");
    let (id, _) = hub.add_machine("web1", Access::Monitor, &[]).await;
    hub.registry.remove_machine(&id.to_string(), false, now_ms()).await.unwrap();
    let e = hub.registry.new_join_command(&id.to_string(), true, "admin", now_ms()).await.unwrap_err();
    assert!(e.to_string().contains("removed"), "{e}");
    let again = hub.registry.remove_machine(&id.to_string(), true, now_ms()).await.unwrap_err();
    assert!(again.to_string().contains("removed"), "{again}");
}

/// `rackhand-probe enroll` against a hub that answers from a script.
mod enroll {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use rackhand_probe::enroll::{Paths, Request, Ticket, enroll};
    use rackhand_proto::join::JoinFailed;

    use super::*;

    struct Scripted {
        ticket: Ticket,
        /// The endpoint ids that asked, in order.
        callers: Arc<Mutex<Vec<iroh::EndpointId>>>,
        _endpoint: Endpoint,
    }

    async fn scripted(answers: &[Option<JoinError>]) -> Scripted {
        let config = rackhand_net::endpoint::EndpointConfig {
            relays: Default::default(),
            alpns: vec![alpn::JOIN.to_vec()],
            bind: Some("127.0.0.1:0".parse().unwrap()),
        };
        let ep = rackhand_net::endpoint::bind(iroh::SecretKey::from_bytes(&[42; 32]), &config).await.unwrap();
        let addrs = ep.bound_sockets().into_iter().filter(|a| a.is_ipv4()).collect();
        let ticket = Ticket { hub_id: *ep.id().as_bytes(), addrs, relays: vec![] };
        let callers = Arc::new(Mutex::new(Vec::new()));
        let (seen, server, answers) = (callers.clone(), ep.clone(), answers.to_vec());
        tokio::spawn(async move {
            for answer in answers {
                let conn = server.accept().await.unwrap().await.unwrap();
                seen.lock().unwrap().push(conn.remote_id());
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                recv.read_to_end(1 << 20).await.unwrap();
                let kind = match answer {
                    Some(code) => Resp::Error(JoinFailed { code: code as i32, message: "scripted".into() }),
                    None => Resp::Machine(MachineJoined {
                        machine_id: vec![1; 16],
                        access: Access::Monitor as i32,
                        ..Default::default()
                    }),
                };
                send.write_all(&frame::encode(&JoinResponse { kind: Some(kind) }).unwrap()).await.unwrap();
                send.finish().unwrap();
                conn.closed().await;
            }
        });
        Scripted { ticket, callers, _endpoint: ep }
    }

    fn paths(name: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("rackhand-enroll-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Paths {
            probe_toml: dir.join("probe.toml"),
            data_dir: dir.join("data"),
            commands: dir.join("commands"),
            managed_dir: dir.join("managed"),
            ssh_dir: dir.join("ssh"),
        }
    }

    async fn run(hub: &Scripted, paths: &Paths) -> Result<(), String> {
        let req = Request {
            ticket: hub.ticket.clone(),
            token: "t".into(),
            access: Access::Monitor,
            mode: ProbeMode::Local,
            role: String::new(),
        };
        enroll(&req, paths).await.map(|_| ())
    }

    /// The endpoint id of the key in a file, which must be private.
    fn id(path: &Path) -> iroh::EndpointId {
        rackhand_net::key::load_or_create(path).unwrap().public()
    }

    fn keys(paths: &Paths) -> (PathBuf, PathBuf) {
        (paths.data_dir.join("node.key"), paths.data_dir.join("node.key.new"))
    }

    const RETIRED: Option<JoinError> = Some(JoinError::KeyRetired);

    #[tokio::test(flavor = "multi_thread")]
    async fn a_key_that_was_cut_off_is_replaced_once_the_hub_took_the_new_one() {
        let paths = paths("replaced");
        let (key, new) = keys(&paths);
        let first = id(&key);
        let hub = scripted(&[RETIRED, None]).await;
        run(&hub, &paths).await.unwrap();
        let callers = hub.callers.lock().unwrap().clone();
        assert_eq!((callers[0], callers.len()), (first, 2));
        assert_ne!(callers[1], first);
        assert_eq!(id(&key), callers[1], "the key that joined is the machine's, and only its owner reads it");
        assert!(!new.exists());
        assert!(paths.probe_toml.exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_that_fails_keeps_the_key_and_the_next_run_goes_on_with_the_new_one() {
        let paths = paths("kept");
        let (key, new) = keys(&paths);
        let first = id(&key);
        // a refusal for any other reason makes no key
        let e = run(&scripted(&[Some(JoinError::Used)]).await, &paths).await.unwrap_err();
        assert!(e.contains("JOIN_ERROR_USED"), "{e}");
        assert!(!new.exists());
        run(&scripted(&[RETIRED, Some(JoinError::Expired)]).await, &paths).await.unwrap_err();
        assert_eq!(id(&key), first, "a failed join changes nothing");
        assert!(!paths.probe_toml.exists());
        let waiting = id(&new);
        let hub = scripted(&[RETIRED, None]).await;
        run(&hub, &paths).await.unwrap();
        assert_eq!(*hub.callers.lock().unwrap(), [first, waiting]);
        assert_eq!(id(&key), waiting);
    }

    /// The join that a stop cut short had reached the hub, and the next command then cut that key off too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_waiting_key_that_is_damaged_or_was_cut_off_too_is_made_anew_and_only_once() {
        let paths = paths("waiting");
        let (key, new) = keys(&paths);
        let (first, waiting) = (id(&key), id(&new));
        let hub = scripted(&[RETIRED, RETIRED, RETIRED, None]).await;
        let e = run(&hub, &paths).await.unwrap_err();
        assert!(e.contains("cut this machine's key off"), "{e}");
        let callers = hub.callers.lock().unwrap().clone();
        assert_eq!((callers[0], callers[1], callers.len()), (first, waiting, 3), "no more tries than that");
        std::fs::write(&new, b"half").unwrap();
        let hub = scripted(&[RETIRED, None]).await;
        run(&hub, &paths).await.unwrap();
        assert_eq!(id(&key), hub.callers.lock().unwrap()[1]);
    }
}
