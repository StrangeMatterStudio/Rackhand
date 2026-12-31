//! The controls on a machine's page (7.3.12, D235, D236). Which role may ask, and the CSRF token, are tested for every
//! route through the route table.

use std::sync::atomic::{AtomicI64, Ordering as Atomic};

use super::shell::{block, plain, see, submit};
use super::*;

const TICKET: &str = "rackhand1:0000000000000000000000000000000000000000000000000000000000000001@192.0.2.10:7443";
const ID: &str = "01JD0000000000000000000009";

/// The app, an admin's session, and by how much its clock is ahead.
async fn ready(name: &str) -> (App, String, Arc<AtomicI64>) {
    let ahead = Arc::new(AtomicI64::new(0));
    let clock = ahead.clone();
    let app = app_with(name, move |web| {
        let registry = crate::registry::Registry::load(web.db().clone()).unwrap();
        web.with_registry(registry)
            .with_ticket(Arc::new(|| Some(TICKET.to_string())))
            .with_clock(Arc::new(move || now_ms() + clock.load(Atomic::SeqCst)))
    })
    .await;
    complete_first_run(&app, SETUP_CODE).await;
    let admin = session_for(&app.db, Role::Admin).await;
    (app, admin, ahead)
}

/// A machine `web1`; `with` replaces or adds columns.
async fn machine(app: &App, id: &str, with: &[(&'static str, Value)]) {
    let site: String = app.db.readers().with(|c| c.query_row("SELECT id FROM sites", [], |r| r.get(0))).unwrap();
    let mut row = Row::from([
        ("id", Value::Text(id.into())),
        ("site_id", Value::Text(site)),
        ("name", word("web1")),
        ("kind", word("linux")),
        ("access", word("managed")),
        ("state", word("pending")),
    ]);
    row.extend(with.iter().cloned());
    app.db.writer().send(WriteCmd::Batch(vec![RowWrite::insert("machines", row)])).await.unwrap();
}

fn word(text: &str) -> Value {
    Value::Text(text.into())
}

fn joined() -> Vec<(&'static str, Value)> {
    vec![
        ("state", word("enrolled")),
        ("enrolled_at", Value::Integer(1)),
        ("probe_endpoint_id", Value::Text("ab".repeat(32))),
    ]
}

async fn step_up(app: &App, cookie: &str, at: i64) {
    let hash: [u8; 32] = Sha256::digest(cookie.split_once('=').unwrap().1.as_bytes()).into();
    session::set_step_up(&app.db, &hash, at).await.unwrap();
}

fn one<T: rusqlite::types::FromSql>(app: &App, sql: &str) -> T {
    app.db.readers().with(|c| c.query_row(sql, [], |r| r.get(0))).unwrap()
}

fn state(app: &App) -> String {
    one(app, &format!("SELECT state FROM machines WHERE id = '{ID}'"))
}

/// The machine's page with a question open: the dialog.
async fn dialog(app: &App, cookie: &str, asked: &str) -> String {
    let html = see(app, &format!("/machines/{ID}?confirm={asked}"), cookie).await;
    block(&html, "<dialog", "</dialog>").to_string()
}

fn page() -> String {
    format!("/machines/{ID}")
}

fn rejoin() -> String {
    format!("/machines/{ID}/rejoin")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_never_joined_gets_a_new_command_without_a_code() {
    let (app, admin, _) = ready("controls-new").await;
    let (code, _) = submit(
        &app,
        &admin,
        "/add/machine",
        &[("name", "web1"), ("os", "alpine"), ("access", "monitor"), ("mode", "remote")],
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let id: String = one(&app, "SELECT id FROM machines WHERE name = 'web1'");
    let at = format!("/machines/{id}");
    let html = see(&app, &at, &admin).await;
    assert!(html.contains(&format!("href=\"{at}?confirm=rejoin\"")), "the page offers it: {html}");
    assert!(!html.contains(&format!("action=\"{at}/rejoin\"")), "and asks first");
    let html = see(&app, &format!("{at}?confirm=rejoin"), &admin).await;
    let asked = plain(block(&html, "<dialog", "</dialog>"));
    assert!(asked.contains("Every earlier command for it stops working") && !asked.contains("cut off"), "{asked}");
    let (code, html) = submit(&app, &admin, &format!("{at}/rejoin"), &[]).await;
    assert_eq!(code, StatusCode::OK, "no step-up: {html}");
    let text = plain(&html).replace("&#x2F;", "/");
    // as it was added
    for part in ["wget -qO-", "--monitor", "--remote", "for 60 minutes", "Back to web1"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let live = "SELECT count(*) FROM join_tokens WHERE used_at IS NULL AND expires_at > 0";
    assert_eq!(one::<i64>(&app, live), 1, "the first command has ended");
    assert_eq!(one::<String>(&app, "SELECT state FROM machines"), "pending");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_has_joined_is_cut_off_after_a_fresh_code() {
    let (app, admin, ahead) = ready("controls-joined").await;
    machine(&app, ID, &joined()).await;
    let asked = dialog(&app, &admin, "rejoin").await;
    let text = plain(&asked);
    for part in ["Its probe is cut off now", "reports nothing until", "A job running on it isn't stopped"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(asked.contains(&format!("href=\"{}\"", page())) && asked.contains("autofocus"), "the safe choice: {asked}");

    // a code first, one that is still fresh, and then back to the question
    for old in [None, Some(now_ms() - 3_600_000)] {
        if let Some(at) = old {
            step_up(&app, &admin, at).await;
        }
        let csrf = csrf_of(&app, &admin).await;
        let resp = send(&app.router, post(&rejoin(), &admin, &[("csrf", csrf.as_str())])).await;
        assert_eq!((resp.status(), location(&resp).as_deref()), (StatusCode::SEE_OTHER, Some("/step-up")));
        let next = resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(next.contains(&format!("{}?confirm=rejoin;", page())), "{next}");
        assert_eq!(state(&app), "enrolled");
        assert_eq!(one::<i64>(&app, "SELECT count(*) FROM join_tokens"), 0);
    }

    step_up(&app, &admin, now_ms()).await;
    let (code, html) = submit(&app, &admin, &rejoin(), &[]).await;
    assert_eq!(code, StatusCode::OK, "{html}");
    let text = plain(&html);
    let at = text.find("--token ").expect("the command") + 8;
    let token: String = text[at..].chars().take_while(char::is_ascii_alphanumeric).collect();
    assert!(token.len() >= 26 && !text.contains("--monitor") && !text.contains("--remote"), "{text}");
    assert_eq!(state(&app), "revoked");
    let logged: String =
        one(&app, "SELECT action || ' ' || target || ' ' || data FROM audit_log WHERE action LIKE 'machine.%'");
    assert!(logged.starts_with(&format!("machine.join_command_made {ID} ")) && !logged.contains(&token), "{logged}");

    // it waits for the command while that works, and is revoked after that
    let shown = |html: &str| (plain(html).contains("State: Pending"), plain(html).contains("State: Revoked"));
    assert_eq!(shown(&see(&app, &page(), &admin).await), (true, false));
    let list = see(&app, "/sites/home", &admin).await;
    assert!(list.contains("data-health=\"pending\""), "{list}");
    ahead.store(61 * 60_000, Atomic::SeqCst);
    assert_eq!(shown(&see(&app, &page(), &admin).await), (false, true));
    assert!(see(&app, "/sites/home", &admin).await.contains("data-health=\"revoked\""));
    // and can be asked for another
    assert!(see(&app, &page(), &admin).await.contains("?confirm=rejoin"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_machines_running_job_is_said_to_fail() {
    let (app, admin, _) = ready("controls-remote").await;
    let mut with = joined();
    with.push(("mode", word("remote")));
    machine(&app, ID, &with).await;
    let text = plain(&dialog(&app, &admin, "rejoin").await);
    assert!(text.contains("A job running on it fails") && !text.contains("isn't stopped"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_admin_is_offered_the_controls_and_a_command_only_for_a_probe() {
    let (app, admin, _) = ready("controls-offered").await;
    machine(&app, ID, &joined()).await;
    for role in [Role::Viewer, Role::Responder] {
        let cookie = session_for(&app.db, role).await;
        for asked in ["rejoin", "remove"] {
            let html = see(&app, &format!("{}?confirm={asked}", page()), &cookie).await;
            assert!(!html.contains("<dialog open") && !html.contains("confirm="), "{html}");
        }
    }
    let nas = "01JD0000000000000000000010";
    machine(&app, nas, &[("name", word("nas")), ("kind", word("appliance")), ("state", word("enrolled"))]).await;
    let html = see(&app, &format!("/machines/{nas}?confirm=rejoin"), &admin).await;
    assert!(!html.contains("<dialog open") && !html.contains("confirm=rejoin"), "{html}");
    step_up(&app, &admin, now_ms()).await;
    let (code, html) = submit(&app, &admin, &format!("/machines/{nas}/rejoin"), &[]).await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert!(plain(&html).contains("This machine has no probe"), "{html}");
    let (code, _) = submit(&app, &admin, "/machines/01JD0000000000000000000099/rejoin", &[]).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}

/// No command can be shown, so nothing is cut off for one.
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_without_its_address_cuts_nothing_off() {
    let app = app_with("controls-no-ticket", |web| {
        let registry = crate::registry::Registry::load(web.db().clone()).unwrap();
        web.with_registry(registry)
    })
    .await;
    complete_first_run(&app, SETUP_CODE).await;
    let admin = session_for(&app.db, Role::Admin).await;
    machine(&app, ID, &joined()).await;
    step_up(&app, &admin, now_ms()).await;
    let (code, html) = submit(&app, &admin, &rejoin(), &[]).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(plain(&html).contains("isn't ready"), "{html}");
    assert_eq!(state(&app), "enrolled");
}

/// The Add page's list says how this join went, not the one before it.
#[tokio::test(flavor = "multi_thread")]
async fn an_ssh_test_from_before_the_join_isnt_shown_as_this_ones() {
    let (app, admin, _) = ready("controls-recent").await;
    let joined_at = now_ms() - 60_000;
    machine(&app, ID, &[("enrolled_at", Value::Integer(joined_at)), ("probe_endpoint_id", word("e1"))]).await;
    let event = |id: &str, at: i64| {
        Row::from([
            ("id", word(id)),
            ("machine_id", word(ID)),
            ("kind", word("machine.ssh_test_failed")),
            ("severity", word("warning")),
            ("at_ms", Value::Integer(at)),
            ("data", word(r#"{"account":"rackhand","reason":"the old reason"}"#)),
        ])
    };
    let writer = app.db.writer().clone();
    let add = |row: Row| writer.send(WriteCmd::Batch(vec![RowWrite::insert("events", row)]));
    add(event("e1", joined_at - 1)).await.unwrap();
    let text = plain(&see(&app, "/add", &admin).await);
    assert!(text.contains("waiting for the hub's SSH test") && !text.contains("the old reason"), "{text}");
    add(event("e2", joined_at + 1)).await.unwrap();
    assert!(plain(&see(&app, "/add", &admin).await).contains("the old reason"));
}

fn remove() -> String {
    format!("/machines/{ID}/remove")
}

fn row(columns: &[(&'static str, Value)]) -> Row {
    columns.iter().cloned().collect()
}

async fn insert(app: &App, table: &'static str, columns: &[(&'static str, Value)]) {
    app.db.writer().send(WriteCmd::Batch(vec![RowWrite::insert(table, row(columns))])).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_is_removed_after_a_fresh_code_and_its_name_is_free() {
    let app = app_with("controls-remove", |web| {
        let db = web.db().clone();
        let bus = crate::bus::Bus::new();
        let ingest = crate::ingest::Ingest::new(db.clone(), bus.clone(), Arc::new(pages::Roomy));
        let registry = crate::registry::Registry::load(db.clone()).unwrap();
        web.with_incidents(crate::incidents::Incidents::new(db, ingest, bus))
            .with_registry(registry)
            .with_ticket(Arc::new(|| Some(TICKET.to_string())))
    })
    .await;
    complete_first_run(&app, SETUP_CODE).await;
    let admin = session_for(&app.db, Role::Admin).await;
    machine(&app, ID, &joined()).await;
    insert(
        &app,
        "incidents",
        &[
            ("id", word("01JD00000000000000000000I1")),
            ("machine_id", word(ID)),
            ("dedupe_key", word("web1:cpu")),
            ("kind", word("cpu.busy")),
            ("severity", word("warning")),
            ("state", word("open")),
            ("title", word("CPU busy")),
            ("opened_at", Value::Integer(1)),
        ],
    )
    .await;
    let html = see(&app, &page(), &admin).await;
    assert!(html.contains(&format!("href=\"{}?confirm=remove\"", page())) && !html.contains("/remove\""), "{html}");
    let asked = dialog(&app, &admin, "remove").await;
    let text = plain(&asked);
    for part in ["Remove web1?", "this uninstalls nothing on the machine", "run the unenroll runbook on it first"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains("Proxmox"), "{text}");
    assert!(asked.find("Keep it").unwrap() < asked.find("danger").unwrap(), "the safe choice first: {asked}");

    let csrf = csrf_of(&app, &admin).await;
    let resp = send(&app.router, post(&remove(), &admin, &[("csrf", csrf.as_str())])).await;
    assert_eq!((resp.status(), location(&resp).as_deref()), (StatusCode::SEE_OTHER, Some("/step-up")));
    let next = resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(next.contains(&format!("{}?confirm=remove;", page())), "{next}");
    assert_eq!(state(&app), "enrolled");

    step_up(&app, &admin, now_ms()).await;
    let (code, html) = submit(&app, &admin, &remove(), &[]).await;
    assert_eq!(code, StatusCode::OK, "{html}");
    let text = plain(&html).replace("&#x2F;", "/");
    for part in ["web1 was removed", "/usr/local/lib/rackhand/rackhand-probe uninstall", "Back to home"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(html.contains("href=\"/sites/home\""), "{html}");
    let resolved: String = one(&app, "SELECT state || ' by ' || resolved_by FROM incidents");
    assert_eq!(resolved, "resolved by machine removed");
    let logged: String = one(
        &app,
        "SELECT target || ' ' || json_extract(data, '$.name') FROM audit_log WHERE action = 'machine.removed'",
    );
    assert_eq!(logged, format!("{ID} web1"), "with the name it had");

    // its page is its history, and offers nothing
    let html = see(&app, &format!("{}?confirm=remove", page()), &admin).await;
    let text = plain(&html);
    assert!(text.contains("web1 (removed)") && text.contains("State: Removed") && text.contains("Removed "), "{text}");
    let main = block(&html, "id=\"main\"", "</main>");
    assert!(!main.contains("<form") && !main.contains("confirm=") && !main.contains("<dialog"), "{main}");
    assert!(!plain(main).contains("Healthy"), "{main}");
    let (code, html) = submit(&app, &admin, &remove(), &[]).await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert!(plain(&html).contains("This machine was removed"), "{html}");
    assert_eq!(one::<i64>(&app, "SELECT count(*) FROM audit_log WHERE action = 'machine.removed'"), 1);
    // and the next web1 is a new machine
    let (code, _) = submit(
        &app,
        &admin,
        "/add/machine",
        &[("name", "web1"), ("os", "linux"), ("access", "managed"), ("mode", "local")],
    )
    .await;
    assert_eq!(code, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_machine_takes_no_change() {
    let (app, admin, _) = ready("controls-removed").await;
    machine(&app, ID, &joined()).await;
    let cmd = rackhand_store::RemoveMachine { id: ID.into(), now_ms: 1, stepped_up: true, secrets: vec![] };
    app.db.writer().send(WriteCmd::RemoveMachine(cmd)).await.unwrap();
    // without a code too: there is nothing to give one for
    for (path, field) in [
        ("rejoin", ("x", "x")),
        ("remove", ("x", "x")),
        ("level", ("access", "monitor")),
        ("host-key/accept", ("fingerprint", "SHA256:x")),
        ("binding/confirm", ("guest", "{}")),
    ] {
        let (code, html) = submit(&app, &admin, &format!("{}/{path}", page()), &[field]).await;
        assert_eq!(code, StatusCode::CONFLICT, "{path}: {html}");
        assert!(plain(&html).contains("This machine was removed"), "{path}: {html}");
    }
    assert_eq!(one::<i64>(&app, "SELECT count(*) FROM join_tokens"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_to_remove_is_said_on_the_page() {
    let (app, admin, _) = ready("controls-refused").await;
    let mut with = joined();
    with.push(("kind", word("hypervisor")));
    machine(&app, ID, &with).await;
    let guest = "01JD0000000000000000000011";
    let on_it = format!(r#"{{"cluster":"{ID}","node":"pve","type":"lxc","vmid":1}}"#);
    machine(&app, guest, &[("name", word("ct1")), ("state", word("enrolled")), ("proxmox_ref", Value::Text(on_it))])
        .await;
    let text = plain(&dialog(&app, &admin, "remove").await);
    assert!(text.contains("One machine is bound to it as its Proxmox host, and that binding ends"), "{text}");
    step_up(&app, &admin, now_ms()).await;
    let set = |table: &'static str, id: &str, columns: &[(&'static str, Value)]| {
        let change = rackhand_store::RowUpdate { table, key: ("id", Value::Text(id.into())), set: row(columns) };
        let change = rackhand_store::RegistryChange { consume: None, writes: vec![], updates: vec![change] };
        let writer = app.db.writer().clone();
        async move { writer.send(WriteCmd::RegistryChange(change)).await.unwrap() }
    };
    let refused = async |why: &str| {
        let (code, html) = submit(&app, &admin, &remove(), &[]).await;
        assert_eq!(code, StatusCode::CONFLICT, "{why}");
        assert!(plain(&html).contains(why), "{why}: {}", plain(&html));
        assert_eq!(state(&app), "enrolled", "{why}");
    };
    let job = [
        ("id", word("j1")),
        ("kind", word("runbook")),
        ("name", word("patch")),
        ("target", word(ID)),
        ("requested_by", word("admin")),
        ("state", word("running")),
    ];
    insert(&app, "jobs", &job).await;
    refused("A job is running on it (patch). Wait for it to end.").await;
    let step = [("job_id", word("j1")), ("step_id", word("upgrade")), ("state", word("running"))];
    insert(&app, "job_steps", &step).await;
    set("jobs", "j1", &[("state", word("timed_out")), ("ended_at", Value::Integer(now_ms()))]).await;
    refused("A step of the job patch is still running on it, though the job timed out").await;
    set("jobs", "j1", &[("state", word("failed"))]).await;
    set("machines", ID, &[("quarantine", word("active"))]).await;
    refused("It is quarantined. Release it first").await;
    set("machines", ID, &[("quarantine", word("none"))]).await;
    set("machines", guest, &[("quarantine", word("active"))]).await;
    refused("Its guest ct1 is quarantined or has a running job").await;
    set("machines", guest, &[("quarantine", word("none"))]).await;
    let (code, _) = submit(&app, &admin, &remove(), &[]).await;
    assert_eq!(code, StatusCode::OK);
    let bound: Option<String> = one(&app, &format!("SELECT proxmox_ref FROM machines WHERE id = '{guest}'"));
    assert_eq!(bound, None);
}

/// What the question and the page after it say to do on the machine itself, by what is installed there.
#[tokio::test(flavor = "multi_thread")]
async fn uninstalling_is_explained_for_each_kind() {
    let (app, admin, _) = ready("controls-kinds").await;
    step_up(&app, &admin, now_ms()).await;
    let with = |more: &[(&'static str, Value)]| [joined(), more.to_vec()].concat();
    let monitor = ("access", word("monitor"));
    let command = "rackhand-probe uninstall";
    for (n, columns, asked, after, uninstall) in [
        (
            1,
            with(&[monitor]),
            "The next page has the command that does",
            "stays installed until you uninstall it",
            true,
        ),
        (2, with(&[("kind", word("windows"))]), "no uninstall command for Windows", "its services stay there", false),
        (3, vec![], "It never joined, and its join command stops working", "its name can be used again", false),
        (4, vec![("kind", word("appliance"))], "Nothing is installed on it", "its name can be used again", false),
    ] {
        let id = format!("01JD000000000000000000002{n}");
        let name = format!("k{n}");
        let key = ("probe_endpoint_id", Value::Text(format!("{n}").repeat(64)));
        let mut columns = columns;
        if columns.iter().any(|c| c.0 == "probe_endpoint_id") {
            columns.push(key);
        }
        columns.push(("name", word(&name)));
        machine(&app, &id, &columns).await;
        let html = see(&app, &format!("/machines/{id}?confirm=remove"), &admin).await;
        let text = plain(block(&html, "<dialog", "</dialog>"));
        assert!(text.contains(asked), "{name}: {text}");
        let (code, html) = submit(&app, &admin, &format!("/machines/{id}/remove"), &[]).await;
        assert_eq!(code, StatusCode::OK, "{name}");
        let text = plain(&html);
        assert!(text.contains(after) && text.contains(command) == uninstall, "{name}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_is_added_from_its_site_and_leads_back_there() {
    let (app, admin, _) = ready("controls-site").await;
    let other =
        [("id", word("s2")), ("name", word("office")), ("is_local", Value::Integer(0)), ("timezone", word("UTC"))];
    insert(&app, "sites", &other).await;
    let link = "href=\"/add?add=machine&#38;from=/sites/home\"";
    assert!(see(&app, "/sites/home", &admin).await.contains(link), "the button");
    assert!(!see(&app, "/sites/office", &admin).await.contains("?add=machine"), "another hub's site adds there");
    for role in [Role::Viewer, Role::Responder] {
        let cookie = session_for(&app.db, role).await;
        assert!(!see(&app, "/sites/home", &cookie).await.contains("?add=machine"), "admins only");
    }

    let back = |html: &str| {
        let dialog = block(html, "<dialog", "</dialog>");
        let cancel = &dialog[..dialog.find("data-close").unwrap()];
        let href = &cancel[cancel.rfind("href=\"").unwrap() + 6..];
        let data = block(dialog, "data-back=\"", "\" ");
        assert_eq!(&data[11..], &href[..href.find('"').unwrap()], "Escape and Cancel lead to the same page");
        data[11..].to_string()
    };
    assert_eq!(back(&see(&app, "/add?add=machine&from=/sites/home", &admin).await), "/sites/home");
    for other in
        ["", "&from=", "&from=/sites/office", "&from=/users", "&from=https://example.com", "&from=//example.com"]
    {
        assert_eq!(back(&see(&app, &format!("/add?add=machine{other}"), &admin).await), "/add", "{other}");
    }

    // a refused form keeps the way back, and the page with the command has it
    let fields =
        |name| [("name", name), ("os", "linux"), ("access", "managed"), ("mode", "local"), ("from", "/sites/home")];
    let (code, html) = submit(&app, &admin, "/add/machine", &fields("not a name")).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(back(&html), "/sites/home");
    assert_eq!(field(&html, "from"), "/sites/home");
    let (code, html) = submit(&app, &admin, "/add/machine", &fields("web2")).await;
    assert_eq!(code, StatusCode::OK);
    assert!(html.contains("href=\"/sites/home\">Back to home</a>"), "{html}");
    let mut elsewhere = fields("web3");
    elsewhere[4].1 = "https://example.com";
    let (code, html) = submit(&app, &admin, "/add/machine", &elsewhere).await;
    assert_eq!(code, StatusCode::OK);
    assert!(html.contains("href=\"/add\">Back to Add</a>") && !html.contains("example.com"), "{html}");
}
