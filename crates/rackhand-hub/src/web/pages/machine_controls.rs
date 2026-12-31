//! What an admin does about a machine as a whole, on its page (7.3.12): a new join command (D236), and removing it
//! (D235). Both cut off a machine that has joined, so they ask first, and for a fresh code; one that never joined has
//! nothing to cut off.

use axum::body::Body;
use axum::http::{Response, StatusCode};
use rackhand_store::{MachineRefusal, StoreError};
use rusqlite::OptionalExtension;

use super::monitoring::show_machine;
use super::{redirect, status};
use crate::registry::RegistryError;
use crate::web::auth::flow::to_step_up;
use crate::web::auth::step_up;
use crate::web::ui::{self, Confirm, Shell};
use crate::web::{Ctx, Web};

/// The machine, as far as its controls ask.
pub(super) struct Target {
    id: String,
    name: String,
    site: String,
    kind: String,
    access: String,
    mode: String,
    /// It has joined, now or before.
    joined: bool,
    /// Appliances, and a host the hub reaches through its API alone, have none.
    probe: bool,
    /// Machines bound to it as their Proxmox host.
    guests: i64,
    pub removed_at: Option<i64>,
}

pub(super) fn find(web: &Web, id: &str) -> rusqlite::Result<Option<Target>> {
    web.0.db.readers().with(|c| {
        c.query_row(
            "SELECT m.id, m.name, s.name, m.kind, m.access, m.mode,
                    m.probe_endpoint_id IS NOT NULL OR m.enrolled_at IS NOT NULL,
                    m.kind != 'appliance' AND (m.driver IS NULL OR m.probe_endpoint_id IS NOT NULL),
                    (SELECT count(*) FROM machines g
                     WHERE json_extract(g.proxmox_ref, '$.cluster') = m.id AND g.removed_at IS NULL),
                    m.removed_at
             FROM machines m JOIN sites s ON s.id = m.site_id WHERE m.id = ?1",
            [id],
            |r| {
                Ok(Target {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    site: r.get(2)?,
                    kind: r.get(3)?,
                    access: r.get(4)?,
                    mode: r.get(5)?,
                    joined: r.get(6)?,
                    probe: r.get(7)?,
                    guests: r.get(8)?,
                    removed_at: r.get(9)?,
                })
            },
        )
        .optional()
    })
}

impl Target {
    pub fn takes_a_command(&self) -> bool {
        self.probe && self.removed_at.is_none()
    }

    fn page(&self) -> String {
        format!("/machines/{}", self.id)
    }

    /// The question the page's address asks for, if it is one of these.
    pub fn dialog(&self, ctx: &Ctx) -> Option<String> {
        let ask = match ui::asked(ctx, "confirm")? {
            "rejoin" if self.takes_a_command() => self.ask_rejoin(),
            "remove" if self.removed_at.is_none() => self.ask_remove(),
            _ => return None,
        };
        Some(ask.html(&ctx.csrf))
    }

    fn ask_rejoin(&self) -> Confirm {
        let body = if !self.joined {
            "Every earlier command for it stops working.".to_string()
        } else {
            let job = if self.mode == "remote" {
                "A job running on it fails, because the hub reaches this machine through its probe."
            } else {
                "A job running on it isn't stopped."
            };
            format!(
                "Its probe is cut off now, and every earlier command for it stops working. The machine reports nothing \
                 until you run the new command on it. {job} Its history stays."
            )
        };
        Confirm {
            title: format!("Make a new join command for {}?", self.name),
            body,
            action: format!("{}/rejoin", self.page()),
            keep: "Keep it as it is",
            does: if self.joined { "Cut it off and make the command".into() } else { "Make the command".into() },
            back: self.page(),
        }
    }

    fn ask_remove(&self) -> Confirm {
        let mut body = "It leaves every list, and its open incidents are resolved. Its history stays. ".to_string();
        if !self.probe {
            body.push_str("Nothing is installed on it, so there is nothing to uninstall.");
        } else if !self.joined {
            body.push_str("It never joined, and its join command stops working.");
        } else {
            body.push_str("Its probe is cut off now, but this uninstalls nothing on the machine. ");
            body.push_str(match (self.kind.as_str(), self.access.as_str()) {
                ("windows", _) => "Rackhand has no uninstall command for Windows yet.",
                (_, "managed") => "To uninstall it there too, run the unenroll runbook on it first.",
                _ => "The next page has the command that does.",
            });
        }
        match self.guests {
            0 => {}
            1 => body.push_str(" One machine is bound to it as its Proxmox host, and that binding ends."),
            n => {
                body.push_str(&format!(" {n} machines are bound to it as their Proxmox host, and those bindings end."))
            }
        }
        Confirm {
            title: format!("Remove {}?", self.name),
            body,
            action: format!("{}/remove", self.page()),
            keep: "Keep it",
            does: format!("Remove {}", self.name),
            back: self.page(),
        }
    }
}

/// The systems the install commands know; a hypervisor is a Linux machine to them.
pub(super) fn system(kind: &str) -> &str {
    if kind == "alpine" || kind == "windows" { kind } else { "linux" }
}

fn refusal(why: &MachineRefusal) -> String {
    match why {
        MachineRefusal::Removed => "This machine was removed.".into(),
        MachineRefusal::NoProbe => "This machine has no probe, so it has no join command.".into(),
        MachineRefusal::Job(name) => format!("A job is running on it ({name}). Wait for it to end."),
        MachineRefusal::Step(name) => {
            format!("A step of the job {name} is still running on it, though the job timed out. Wait for it to end.")
        }
        MachineRefusal::Quarantined => {
            "It is quarantined. Release it first; its saved firewall settings would be lost.".into()
        }
        MachineRefusal::Guest(name) => {
            format!("Its guest {name} is quarantined or has a running job, and the hub reaches that guest through it.")
        }
        other => format!("Not done: {other}."),
    }
}

/// The answer to a change the Registry didn't make: the step-up it needs, or why not, on the machine's page.
fn refused(web: &Web, ctx: &Ctx, machine: &Target, asked: &str, e: RegistryError) -> Response<Body> {
    match e {
        RegistryError::Store(StoreError::Refused(MachineRefusal::StepUp)) => {
            to_step_up(&format!("{}?confirm={asked}", machine.page()))
        }
        RegistryError::Store(StoreError::Refused(why)) => {
            show_machine(web, ctx, &machine.id, StatusCode::CONFLICT, Some(&refusal(&why)))
        }
        e => {
            tracing::error!(error = %e, asked, "machine");
            let text = "That couldn't be done; try again.";
            show_machine(web, ctx, &machine.id, StatusCode::INTERNAL_SERVER_ERROR, Some(text))
        }
    }
}

/// The machine a request under its page is about.
fn target(web: &Web, ctx: &Ctx) -> Result<Target, Box<Response<Body>>> {
    let unknown = || Box::new(status(StatusCode::NOT_FOUND, "No such machine"));
    let id = super::machines::machine_id(&ctx.path).ok_or_else(unknown)?;
    match find(web, id) {
        Ok(found) => found.ok_or_else(unknown),
        Err(_) => Err(Box::new(status(StatusCode::INTERNAL_SERVER_ERROR, "The database couldn't be read"))),
    }
}

/// For a change to a machine that was removed: it is refused, on the machine's page.
pub(super) fn removed(web: &Web, ctx: &Ctx) -> Option<Response<Body>> {
    let machine = target(web, ctx).ok()?;
    machine.removed_at?;
    Some(show_machine(web, ctx, &machine.id, StatusCode::CONFLICT, Some(&refusal(&MachineRefusal::Removed))))
}

async fn audit(web: &Web, actor: &str, action: &str, id: &str, data: serde_json::Value) {
    if let Err(e) = web.0.audit.append(actor, action, Some(id), &data.to_string()).await {
        tracing::error!(error = %e, "audit");
    }
}

const NOT_READY: &str = "The hub isn't ready for this; try again in a minute.";

/// A new join command (D236): the page the Add form gives, for the machine as it is.
pub(super) async fn rejoin(web: &Web, ctx: &Ctx) -> Response<Body> {
    let Some(user) = &ctx.user else { return redirect("/sign-in") };
    let machine = match target(web, ctx) {
        Ok(m) => m,
        Err(resp) => return *resp,
    };
    // the ticket first: a machine isn't cut off for a command that can't be shown
    let (Some(registry), Some(ticket)) = (web.0.registry.as_ref(), web.ticket()) else {
        return show_machine(web, ctx, &machine.id, StatusCode::SERVICE_UNAVAILABLE, Some(NOT_READY));
    };
    let fresh = step_up::fresh(&web.0.db, user.step_up_at, ctx.now_ms);
    let token = match registry.new_join_command(&machine.id, fresh, &user.name, ctx.now_ms).await {
        Ok(token) => token,
        Err(e) => return refused(web, ctx, &machine, "rejoin", e),
    };
    let data = serde_json::json!({ "name": machine.name, "had_joined": machine.joined });
    audit(web, &user.name, "machine.join_command_made", &machine.id, data).await;
    let (monitor, remote) = (machine.access == "monitor", machine.mode == "remote");
    let lines = super::add::install_commands(web, ctx, system(&machine.kind), &ticket, token.as_str(), monitor, remote);
    let page = super::add::AddDone {
        shell: Shell::at(web, ctx, &format!("Install the probe on {}", machine.name), &machine.page()),
        lines,
        note:
            "The command works once, for 60 minutes, and every earlier one has stopped working. Run it on the machine. \
               It keeps its history here."
                .into(),
        back: (machine.page(), format!("Back to {}", machine.name)),
    };
    super::html(StatusCode::OK, askama::Template::render(&page))
}

/// Removes the machine (D235), and says what is left to do on it.
pub(super) async fn remove(web: &Web, ctx: &Ctx) -> Response<Body> {
    let Some(user) = &ctx.user else { return redirect("/sign-in") };
    let machine = match target(web, ctx) {
        Ok(m) => m,
        Err(resp) => return *resp,
    };
    let Some(registry) = web.0.registry.as_ref() else {
        return show_machine(web, ctx, &machine.id, StatusCode::SERVICE_UNAVAILABLE, Some(NOT_READY));
    };
    let fresh = step_up::fresh(&web.0.db, user.step_up_at, ctx.now_ms);
    if let Err(e) = registry.remove_machine(&machine.id, fresh, ctx.now_ms).await {
        return refused(web, ctx, &machine, "remove", e);
    }
    let data = serde_json::json!({ "name": machine.name, "site": machine.site });
    audit(web, &user.name, "machine.removed", &machine.id, data).await;
    if let Some(incidents) = &web.0.incidents {
        // the next evaluation does it again, so a failure here only delays it
        if let Err(e) = incidents.resolve_removed(ctx.now_ms).await {
            tracing::error!(error = %e, "incidents of a removed machine");
        }
    }
    let installed = machine.probe && machine.joined;
    let windows = machine.kind == "windows";
    let mut lines = Vec::new();
    if installed && !windows {
        let command = "/usr/local/lib/rackhand/rackhand-probe uninstall";
        lines.push(("To uninstall Rackhand there, as root on the machine".to_string(), command.to_string()));
    }
    let left = match (installed, windows) {
        (false, _) => "",
        (true, false) => " Its probe stops once the hub refuses it, and stays installed until you uninstall it there.",
        (true, true) => {
            " Its probe stops once the hub refuses it. Rackhand has no uninstall command for Windows yet, so its services stay there."
        }
    };
    let page = super::add::AddDone {
        shell: Shell::at(web, ctx, &format!("{} was removed", machine.name), &format!("/sites/{}", machine.site)),
        lines,
        note: format!("Its jobs, incidents and audit entries stay, and its name can be used again.{left}"),
        back: (format!("/sites/{}", machine.site), format!("Back to {}", machine.site)),
    };
    super::html(StatusCode::OK, askama::Template::render(&page))
}
