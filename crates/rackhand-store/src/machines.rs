//! Removing a machine and giving it a new join command (7.3.12, D235, D236). Each is one command of the writer, which
//! checks its own conditions, so that nothing written in between can slip past them.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::writer::{Row, RowWrite, StoreError, write_row};

/// Why a machine wasn't removed, didn't get a new join command, or didn't take a job or a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MachineRefusal {
    #[error("the machine was removed")]
    Removed,
    #[error("the machine isn't enrolled")]
    NotEnrolled,
    /// It has joined, and the person hasn't given a fresh code.
    #[error("a fresh code is needed")]
    StepUp,
    #[error("the job {0} is running on it")]
    Job(String),
    /// The job has ended `timed_out`, but its detached step still runs on the machine.
    #[error("a step of the job {0} is still running on it")]
    Step(String),
    #[error("it is quarantined")]
    Quarantined,
    /// The Proxmox host of this guest, which is quarantined or has a running job.
    #[error("its guest {0} is quarantined or has a running job")]
    Guest(String),
    /// An appliance, which the hub reaches without a probe.
    #[error("it has no probe")]
    NoProbe,
}

/// A machine to remove. `secrets` are the Vault names of what only this machine used.
#[derive(Debug, Clone)]
pub struct RemoveMachine {
    pub id: String,
    pub now_ms: i64,
    pub stepped_up: bool,
    pub secrets: Vec<String>,
}

/// A machine to cut off and give `token` (a `join_tokens` row) as its only join token.
#[derive(Debug, Clone)]
pub struct RejoinMachine {
    pub id: String,
    pub stepped_up: bool,
    pub token: Row,
}

/// How long a detached step without a result counts as running after its job ended. A hub that restarted in the
/// meantime never records the result; no step's own time limit comes near this.
const STEP_OUTSTANDING_MS: i64 = 24 * 60 * 60 * 1000;

struct Found {
    name: String,
    site_id: String,
    kind: String,
    driver: bool,
    endpoint: Option<String>,
    joined: bool,
}

/// The machine, if it hasn't been removed.
fn find(tx: &Transaction<'_>, id: &str) -> Result<Found, StoreError> {
    let found = tx
        .query_row(
            "SELECT name, site_id, kind, driver IS NOT NULL, probe_endpoint_id,
                    probe_endpoint_id IS NOT NULL OR enrolled_at IS NOT NULL, removed_at IS NOT NULL
             FROM machines WHERE id = ?1",
            [id],
            |r| {
                let found = Found {
                    name: r.get(0)?,
                    site_id: r.get(1)?,
                    kind: r.get(2)?,
                    driver: r.get(3)?,
                    endpoint: r.get(4)?,
                    joined: r.get(5)?,
                };
                Ok((found, r.get::<_, bool>(6)?))
            },
        )
        .optional()?;
    match found {
        None => Err(StoreError::NoSuchRow("machines")),
        Some((_, true)) => Err(MachineRefusal::Removed.into()),
        Some((found, false)) => Ok(found),
    }
}

/// Whether the machine has been removed; `false` for one that doesn't exist.
pub(crate) fn removed(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    let at =
        conn.query_row("SELECT removed_at IS NOT NULL FROM machines WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    Ok(at.unwrap_or(false))
}

fn running_job(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row("SELECT name FROM jobs WHERE target = ?1 AND state = 'running' LIMIT 1", [id], |r| r.get(0)).optional()
}

/// Whether a quarantine still holds the machine, or one that failed had isolated it and wasn't released since.
fn isolated(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT quarantine IN ('applying', 'active', 'releasing') OR (quarantine = 'failed' AND EXISTS (
             SELECT 1 FROM jobs q JOIN job_steps s ON s.job_id = q.id
             WHERE q.target = m.id AND q.name = 'quarantine' AND s.step_id = 'isolate' AND s.state = 'succeeded'
               AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.target = m.id AND r.name = 'quarantine-release'
                               AND r.state = 'succeeded' AND (r.started_at, r.id) > (q.started_at, q.id))))
         FROM machines m WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
}

fn expire_tokens(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<usize> {
    // 0, not the time now: a join that was already waiting carries an earlier time, and a clock can be set back
    tx.execute(
        "UPDATE join_tokens SET expires_at = 0 WHERE used_at IS NULL AND json_extract(bound, '$.machine_id') = ?1",
        [id],
    )
}

/// Revokes the machine and keeps its endpoint id among the retired ones.
fn cut_off(tx: &Transaction<'_>, id: &str, endpoint: Option<&str>) -> rusqlite::Result<()> {
    tx.execute("UPDATE machines SET state = 'revoked' WHERE id = ?1", [id])?;
    if let Some(endpoint) = endpoint {
        tx.execute(
            "UPDATE machines SET retired_endpoints = json_insert(retired_endpoints, '$[#]', ?2) WHERE id = ?1
               AND NOT EXISTS (SELECT 1 FROM json_each(retired_endpoints) WHERE value = ?2)",
            [id, endpoint],
        )?;
    }
    Ok(())
}

pub(crate) fn remove(conn: &mut Connection, cmd: &RemoveMachine) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let id = cmd.id.as_str();
    let machine = find(&tx, id)?;
    if machine.joined && !cmd.stepped_up {
        return Err(MachineRefusal::StepUp.into());
    }
    if let Some(job) = running_job(&tx, id)? {
        return Err(MachineRefusal::Job(job).into());
    }
    let step: Option<String> = tx
        .query_row(
            "SELECT j.name FROM jobs j JOIN job_steps s ON s.job_id = j.id
             WHERE j.target = ?1 AND j.state = 'timed_out' AND s.state = 'running' AND j.ended_at > ?2 LIMIT 1",
            params![id, cmd.now_ms - STEP_OUTSTANDING_MS],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(job) = step {
        return Err(MachineRefusal::Step(job).into());
    }
    if isolated(&tx, id)? {
        return Err(MachineRefusal::Quarantined.into());
    }
    let guests: Vec<(String, String)> = {
        let mut s = tx.prepare(
            "SELECT id, name FROM machines WHERE json_extract(proxmox_ref, '$.cluster') = ?1 AND removed_at IS NULL
             ORDER BY name",
        )?;
        s.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
    };
    for (guest, name) in &guests {
        if running_job(&tx, guest)?.is_some() || isolated(&tx, guest)? {
            return Err(MachineRefusal::Guest(name.clone()).into());
        }
    }

    let taken = |name: &str| -> rusqlite::Result<bool> {
        tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM machines WHERE site_id = ?1 AND name = ?2)",
            [machine.site_id.as_str(), name],
            |r| r.get(0),
        )
    };
    let mut name = format!("{} (removed)", machine.name);
    let mut n = 2;
    while taken(&name)? {
        name = format!("{} (removed {n})", machine.name);
        n += 1;
    }
    cut_off(&tx, id, machine.endpoint.as_deref())?;
    tx.execute("UPDATE machines SET removed_at = ?2, name = ?3 WHERE id = ?1", params![id, cmd.now_ms, name])?;
    expire_tokens(&tx, id)?;
    tx.execute("UPDATE approvals SET state = 'expired' WHERE target = ?1 AND state IN ('pending', 'approved')", [id])?;
    for secret in &cmd.secrets {
        tx.execute("DELETE FROM secrets WHERE name = ?1", [secret])?;
    }
    for (guest, _) in &guests {
        tx.execute(
            "UPDATE machines SET proxmox_ref = NULL, proxmox_ref_state = 'none', proxmox_ref_confirmed_by = NULL
             WHERE id = ?1",
            [guest],
        )?;
    }
    tx.commit()?;
    Ok(1)
}

pub(crate) fn revoke(conn: &mut Connection, id: &str) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let machine = find(&tx, id)?;
    cut_off(&tx, id, machine.endpoint.as_deref())?;
    expire_tokens(&tx, id)?;
    tx.commit()?;
    Ok(1)
}

pub(crate) fn rejoin(conn: &mut Connection, cmd: RejoinMachine) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let machine = find(&tx, &cmd.id)?;
    if machine.kind == "appliance" || (machine.driver && machine.endpoint.is_none()) {
        return Err(MachineRefusal::NoProbe.into());
    }
    if machine.joined && !cmd.stepped_up {
        return Err(MachineRefusal::StepUp.into());
    }
    expire_tokens(&tx, &cmd.id)?;
    if machine.joined {
        cut_off(&tx, &cmd.id, machine.endpoint.as_deref())?;
    }
    write_row(&tx, &RowWrite::insert("join_tokens", cmd.token))?;
    tx.commit()?;
    Ok(1)
}

/// Stores a token for a machine that is enrolled now: a change of its access level, or a form that attaches to it.
pub(crate) fn token_for_enrolled(conn: &mut Connection, id: &str, token: Row) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    find(&tx, id)?;
    let enrolled: bool = tx.query_row("SELECT state = 'enrolled' FROM machines WHERE id = ?1", [id], |r| r.get(0))?;
    if !enrolled {
        return Err(MachineRefusal::NotEnrolled.into());
    }
    let n = write_row(&tx, &RowWrite::insert("join_tokens", token))?;
    tx.commit()?;
    Ok(n)
}
