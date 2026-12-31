//! The single writer (7.3.8, 11): every write is a [`WriteCmd`] sent to one task, which runs each command in its own
//! transaction in the order commands were sent.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension};
use tokio::sync::{mpsc, oneshot};

/// Column name to value. Column and table names come from code, never from input.
pub type Row = BTreeMap<&'static str, Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Insert,
    Replace,
    /// Insert only if the table has no rows yet; otherwise the whole command fails with `Conflict` (the first admin).
    InsertIfTableEmpty,
    /// Insert, or update the row with the same value in this key column (never deletes, so no cascade fires).
    Upsert(&'static str),
    /// Delete the rows with these columns' values; none is fine.
    Delete,
}

/// One row written to one table.
#[derive(Debug, Clone)]
pub struct RowWrite {
    pub table: &'static str,
    pub row: Row,
    pub mode: WriteMode,
}

impl RowWrite {
    pub fn insert(table: &'static str, row: Row) -> RowWrite {
        RowWrite { table, row, mode: WriteMode::Insert }
    }

    pub fn replace(table: &'static str, row: Row) -> RowWrite {
        RowWrite { table, row, mode: WriteMode::Replace }
    }

    /// Deletes the rows that have all of `row`'s values.
    pub fn delete(table: &'static str, row: Row) -> RowWrite {
        RowWrite { table, row, mode: WriteMode::Delete }
    }

    pub fn upsert(table: &'static str, key: &'static str, row: Row) -> RowWrite {
        RowWrite { table, row, mode: WriteMode::Upsert(key) }
    }
}

/// An update of chosen columns of the one row whose `key` column has the given value; it fails if no row matches.
#[derive(Debug, Clone)]
pub struct RowUpdate {
    pub table: &'static str,
    pub key: (&'static str, Value),
    pub set: Row,
}

/// A join token to use up (7.3.1): it must exist, be unused, unexpired at `now_ms` and of `kind`.
#[derive(Debug, Clone)]
pub struct ConsumeToken {
    pub hash: Vec<u8>,
    pub kind: String,
    pub now_ms: i64,
}

/// Why a join token wasn't used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefusal {
    Unknown,
    Used,
    Expired,
    WrongKind,
}

/// The Registry's writes: optionally uses up a join token, then inserts and updates rows, all in one transaction, so
/// a token can't join twice and a refused join changes nothing.
#[derive(Debug, Clone, Default)]
pub struct RegistryChange {
    pub consume: Option<ConsumeToken>,
    pub writes: Vec<RowWrite>,
    pub updates: Vec<RowUpdate>,
}

/// The write operations of design 7.3.8. Each system sends commands only for the tables it owns (7.2). A variant's
/// handler returns [`StoreError::Unimplemented`] until the step that builds its owning system.
#[derive(Debug, Clone)]
pub enum WriteCmd {
    // Ingest
    StageReport(Row),
    /// One machine's staged reports into chunk rows (7.3.2); Ingest decodes the frames and places the points.
    CompactStaged(crate::series::compact::Compaction),
    PutProbeLabels(Vec<Row>),
    PutEvents(Vec<Row>),
    PutConnRecords(Vec<Row>),
    UpdateBaselines(Vec<Row>),
    PutConnBaseline(Vec<Row>),
    MarkRollupDirty(Row),
    // Checks
    PutCheck(Row),
    PutCheckResults(Vec<Row>),
    // SSH
    PutHostKey(Row),
    // Incidents
    UpsertIncident(Row),
    AppendIncidentEvent(Row),
    PutSilence(Row),
    // Actions
    CreateJob(Row),
    UpdateJobStep(Row),
    /// The step a restarted hub goes on with (7.5.3 step 8).
    ResumeJobAt(Row),
    FinishJob(Row),
    AppendTranscript(Row),
    /// Trims the oldest job output and transcript text until the two together fit in `budget_bytes` (7.4.1).
    TrimOutput {
        budget_bytes: u64,
    },
    // Policy
    PutPolicy(Row),
    CreateApproval(Row),
    DecideApproval(Row),
    UseApproval(String),
    PutQuarantineRule(Row),
    PutWindow(Row),
    // Registry, Peers, Assist, MCP, Web
    RegistryChange(RegistryChange),
    RemoveMachine(crate::machines::RemoveMachine),
    RejoinMachine(crate::machines::RejoinMachine),
    /// Cuts a machine off and ends its unused tokens; it stays listed, and a new join command brings it back.
    RevokeMachine(String),
    /// A join token for a machine that must be enrolled when it is stored.
    MachineToken {
        machine_id: String,
        token: Row,
    },
    /// Enrolls a machine that is still `pending` with this probe endpoint; anything else is left as it is (D84).
    EnrollPending {
        machine_id: String,
        endpoint: Option<String>,
    },
    PutPeerSummary(Row),
    PutJobToken(Row),
    PutMcpKey(Row),
    PutUser(Row),
    PutCredential(Row),
    PutSession(Row),
    PutKnownDevice(Row),
    // Library, Vault, Notify, Audit, Scheduler
    CreateLibraryItem(Row),
    PutLibraryRevision(Row),
    PutDraft(Row),
    PutSecret(Row),
    PutNotification(Row),
    AppendAudit(Row),
    AppendAuditCheckpoint(Row),
    PutScheduleState(Row),
    // Store maintenance
    RetentionBatch(crate::retention::Batch),
    /// Rolls a tier up from chunk rows over `[from_ms, to_ms)`, then recomputes the dirty ranges.
    Rollup {
        tier: u8,
        from_ms: i64,
        to_ms: i64,
    },
    /// Minute rollups made from Ingest's recent window.
    PutRollups {
        tier: u8,
        series: Vec<crate::rollup::RollupSeries>,
    },
    /// Rows for several tables in one transaction (the building block owning systems use).
    Batch(Vec<RowWrite>),
}

impl WriteCmd {
    pub fn name(&self) -> &'static str {
        macro_rules! names {
            ($($v:ident),*) => { match self { $(WriteCmd::$v { .. } => stringify!($v),)* } };
        }
        names!(
            StageReport,
            CompactStaged,
            PutProbeLabels,
            PutEvents,
            PutConnRecords,
            UpdateBaselines,
            PutConnBaseline,
            MarkRollupDirty,
            PutCheck,
            PutCheckResults,
            PutHostKey,
            UpsertIncident,
            AppendIncidentEvent,
            PutSilence,
            CreateJob,
            UpdateJobStep,
            ResumeJobAt,
            FinishJob,
            AppendTranscript,
            TrimOutput,
            PutPolicy,
            CreateApproval,
            DecideApproval,
            UseApproval,
            PutQuarantineRule,
            PutWindow,
            RegistryChange,
            RemoveMachine,
            RejoinMachine,
            RevokeMachine,
            MachineToken,
            EnrollPending,
            PutPeerSummary,
            PutJobToken,
            PutMcpKey,
            PutUser,
            PutCredential,
            PutSession,
            PutKnownDevice,
            CreateLibraryItem,
            PutLibraryRevision,
            PutDraft,
            PutSecret,
            PutNotification,
            AppendAudit,
            AppendAuditCheckpoint,
            PutScheduleState,
            RetentionBatch,
            Rollup,
            PutRollups,
            Batch
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteAck {
    /// The commit sequence number: commands commit in send order.
    pub seq: u64,
    pub rows: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("write command {0} isn't implemented yet")]
    Unimplemented(&'static str),
    #[error("invalid identifier `{0}`")]
    InvalidIdentifier(String),
    #[error("command is missing column `{0}`")]
    MissingColumn(&'static str),
    #[error("the store writer has stopped")]
    WriterStopped,
    #[error("join token refused: {0:?}")]
    TokenRefused(TokenRefusal),
    #[error("no `{0}` row to update")]
    NoSuchRow(&'static str),
    /// A conditional update found the row no longer in the state it needed (decided, used).
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("refused: {0}")]
    Refused(#[from] crate::machines::MachineRefusal),
    #[error(transparent)]
    Series(#[from] crate::series::SeriesError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

type Reply = oneshot::Sender<Result<WriteAck, StoreError>>;

#[derive(Debug, Clone)]
pub struct StoreWriter {
    tx: mpsc::Sender<(WriteCmd, Reply)>,
}

impl StoreWriter {
    pub(crate) fn spawn(path: &Path) -> rusqlite::Result<StoreWriter> {
        let conn = Connection::open(path)?;
        crate::db::configure(&conn)?;
        let (tx, mut rx) = mpsc::channel::<(WriteCmd, Reply)>(4096);
        std::thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || {
                let mut conn = conn;
                let mut seq = 0u64;
                while let Some((cmd, reply)) = rx.blocking_recv() {
                    let result = apply(&mut conn, cmd).map(|rows| {
                        seq += 1;
                        WriteAck { seq, rows }
                    });
                    let _ = reply.send(result);
                }
            })
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        Ok(StoreWriter { tx })
    }

    /// Queues a command and returns the receiver for its result; commands commit in the order they were queued.
    pub async fn enqueue(&self, cmd: WriteCmd) -> Result<oneshot::Receiver<Result<WriteAck, StoreError>>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx.send((cmd, reply)).await.map_err(|_| StoreError::WriterStopped)?;
        Ok(rx)
    }

    /// Sends a command and waits until it has committed (or failed).
    pub async fn send(&self, cmd: WriteCmd) -> Result<WriteAck, StoreError> {
        self.enqueue(cmd).await?.await.map_err(|_| StoreError::WriterStopped)?
    }
}

fn check_ident(s: &str) -> Result<(), StoreError> {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        Ok(())
    } else {
        Err(StoreError::InvalidIdentifier(s.to_string()))
    }
}

pub(crate) fn write_row(tx: &rusqlite::Transaction<'_>, w: &RowWrite) -> Result<usize, StoreError> {
    check_ident(w.table)?;
    let cols: Vec<&str> = w.row.keys().copied().collect();
    for c in &cols {
        check_ident(c)?;
    }
    if let WriteMode::Upsert(key) = w.mode {
        check_ident(key)?;
        let quoted: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
        let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
        let updates: Vec<String> =
            cols.iter().filter(|c| **c != key).map(|c| format!("\"{c}\" = excluded.\"{c}\"")).collect();
        let action =
            if updates.is_empty() { "NOTHING".to_string() } else { format!("UPDATE SET {}", updates.join(", ")) };
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT(\"{key}\") DO {action}",
            w.table,
            quoted.join(", "),
            placeholders.join(", ")
        );
        let values: Vec<&Value> = w.row.values().collect();
        return Ok(tx.execute(&sql, rusqlite::params_from_iter(values))?);
    }
    if w.mode == WriteMode::Delete {
        let Some(first) = cols.first() else { return Err(StoreError::MissingColumn("any")) };
        let mut sql = format!("DELETE FROM {} WHERE \"{first}\" = ?1", w.table);
        for (i, c) in cols.iter().enumerate().skip(1) {
            sql.push_str(&format!(" AND \"{c}\" = ?{}", i + 1));
        }
        return Ok(tx.execute(&sql, rusqlite::params_from_iter(w.row.values()))?);
    }
    let verb = match w.mode {
        WriteMode::Delete | WriteMode::Upsert(_) => unreachable!("handled above"),
        WriteMode::Insert => "INSERT",
        WriteMode::Replace => "INSERT OR REPLACE",
        WriteMode::InsertIfTableEmpty => {
            let empty: bool =
                tx.query_row(&format!("SELECT NOT EXISTS (SELECT 1 FROM {})", w.table), [], |r| r.get(0))?;
            if !empty {
                return Err(StoreError::Conflict("the table already has rows"));
            }
            "INSERT"
        }
    };
    let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let quoted: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
    let sql = format!("{verb} INTO {} ({}) VALUES ({})", w.table, quoted.join(", "), placeholders.join(", "));
    let values: Vec<&Value> = w.row.values().collect();
    Ok(tx.execute(&sql, rusqlite::params_from_iter(values))?)
}

fn consume_token(tx: &rusqlite::Transaction<'_>, t: &ConsumeToken) -> Result<usize, StoreError> {
    let found: Option<(String, i64, Option<i64>)> = tx
        .query_row("SELECT kind, expires_at, used_at FROM join_tokens WHERE hash = ?1", [&t.hash], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let refusal = match found {
        None => Some(TokenRefusal::Unknown),
        Some((kind, _, _)) if kind != t.kind => Some(TokenRefusal::WrongKind),
        Some((_, _, Some(_))) => Some(TokenRefusal::Used),
        Some((_, expires_at, None)) if expires_at <= t.now_ms => Some(TokenRefusal::Expired),
        Some(_) => None,
    };
    if let Some(r) = refusal {
        return Err(StoreError::TokenRefused(r));
    }
    Ok(tx.execute(
        "UPDATE join_tokens SET used_at = ?1 WHERE hash = ?2 AND used_at IS NULL",
        rusqlite::params![t.now_ms, t.hash],
    )?)
}

fn update_row(tx: &rusqlite::Transaction<'_>, u: &RowUpdate) -> Result<usize, StoreError> {
    check_ident(u.table)?;
    check_ident(u.key.0)?;
    let cols: Vec<&str> = u.set.keys().copied().collect();
    for c in &cols {
        check_ident(c)?;
    }
    let sets: Vec<String> = cols.iter().enumerate().map(|(i, c)| format!("\"{c}\" = ?{}", i + 1)).collect();
    let sql = format!("UPDATE {} SET {} WHERE \"{}\" = ?{}", u.table, sets.join(", "), u.key.0, cols.len() + 1);
    let values: Vec<&Value> = u.set.values().chain(std::iter::once(&u.key.1)).collect();
    match tx.execute(&sql, rusqlite::params_from_iter(values))? {
        0 => Err(StoreError::NoSuchRow(u.table)),
        n => Ok(n),
    }
}

/// Inserts the row, or updates the given columns of the existing one (never a delete and re-insert, which would break
/// rows that reference it).
/// Inserts or replaces whole rows, in one transaction (only for tables nothing references).
fn replace_rows(conn: &mut Connection, table: &'static str, rows: Vec<Row>) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let mut n = 0;
    for row in rows {
        n += write_row(&tx, &RowWrite::replace(table, row))?;
    }
    tx.commit()?;
    Ok(n)
}

/// Inserts rows, skipping any whose key is already present, in one transaction.
fn insert_or_ignore(conn: &mut Connection, table: &'static str, rows: &[Row]) -> Result<usize, StoreError> {
    check_ident(table)?;
    let tx = conn.transaction()?;
    let mut n = 0;
    for row in rows {
        let cols: Vec<&str> = row.keys().copied().collect();
        for c in &cols {
            check_ident(c)?;
        }
        let quoted: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
        let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
        let sql = format!("INSERT OR IGNORE INTO {table} ({}) VALUES ({})", quoted.join(", "), placeholders.join(", "));
        n += tx.execute(&sql, rusqlite::params_from_iter(row.values()))?;
    }
    tx.commit()?;
    Ok(n)
}

fn upsert_one(conn: &mut Connection, table: &'static str, key: &'static str, row: Row) -> Result<usize, StoreError> {
    check_ident(table)?;
    check_ident(key)?;
    let cols: Vec<&str> = row.keys().copied().collect();
    for c in &cols {
        check_ident(c)?;
    }
    let quoted: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
    let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
    let updates: Vec<String> =
        cols.iter().filter(|c| **c != key).map(|c| format!("\"{c}\" = excluded.\"{c}\"")).collect();
    let sql = format!(
        "INSERT INTO {table} ({}) VALUES ({}) ON CONFLICT(\"{key}\") DO {}",
        quoted.join(", "),
        placeholders.join(", "),
        if updates.is_empty() { "NOTHING".to_string() } else { format!("UPDATE SET {}", updates.join(", ")) }
    );
    let values: Vec<&Value> = row.values().collect();
    Ok(conn.execute(&sql, rusqlite::params_from_iter(values))?)
}

/// A row with `whole` (a column only a new row has) is inserted; otherwise it updates the named columns of the row
/// with that `key`, which must exist.
fn insert_or_update(
    conn: &mut Connection,
    table: &'static str,
    key: &'static str,
    whole: &'static str,
    mut row: Row,
) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let n = if row.contains_key(whole) {
        write_row(&tx, &RowWrite::insert(table, row))?
    } else {
        let k = row.remove(key).ok_or(StoreError::MissingColumn(key))?;
        update_row(&tx, &RowUpdate { table, key: (key, k), set: row })?
    };
    tx.commit()?;
    Ok(n)
}

fn replace_one(conn: &mut Connection, table: &'static str, row: Row) -> Result<usize, StoreError> {
    let tx = conn.transaction()?;
    let n = write_row(&tx, &RowWrite::replace(table, row))?;
    tx.commit()?;
    Ok(n)
}

/// Runs one command in one transaction; nothing is committed if any part fails.
/// 7.3.12, D89: a machine's access level changes only in the transaction that uses up a join token (the machine's own
/// join, run as root on it). Any other write that would change it is refused, so nothing the hub does alone can raise
/// a `monitor` machine to `managed`.
fn level_guard(conn: &Connection, cmd: &WriteCmd) -> Result<(), StoreError> {
    let (writes, updates, joined): (&[RowWrite], &[RowUpdate], bool) = match cmd {
        WriteCmd::Batch(writes) => (writes, &[], false),
        WriteCmd::RegistryChange(c) => (&c.writes, &c.updates, c.consume.is_some()),
        _ => return Ok(()),
    };
    if joined {
        return Ok(());
    }
    let changes = |key: &str, value: &Value, new: Option<&Value>| -> Result<bool, StoreError> {
        let Some(Value::Text(new)) = new else { return Ok(false) };
        let sql = format!("SELECT access FROM machines WHERE \"{key}\" = ?1");
        let current: Option<String> = conn.query_row(&sql, [value], |r| r.get(0)).optional()?;
        Ok(current.is_some_and(|c| &c != new))
    };
    let refused = Err(StoreError::Conflict("a machine's access level changes only by its own join"));
    for w in writes.iter().filter(|w| w.table == "machines") {
        let key = match w.mode {
            WriteMode::Upsert(k) => k,
            WriteMode::Replace => "id",
            _ => continue,
        };
        check_ident(key)?;
        if let Some(value) = w.row.get(key) {
            if changes(key, value, w.row.get("access"))? {
                return refused;
            }
        }
    }
    for u in updates.iter().filter(|u| u.table == "machines") {
        check_ident(u.key.0)?;
        if changes(u.key.0, &u.key.1, u.set.get("access"))? {
            return refused;
        }
    }
    Ok(())
}

/// A removed machine's row doesn't change any more, whatever asks (D235).
fn refuse_removed(tx: &rusqlite::Transaction<'_>, u: &RowUpdate) -> Result<(), StoreError> {
    if let ("machines", ("id", Value::Text(id))) = (u.table, &u.key) {
        if crate::machines::removed(tx, id)? {
            return Err(crate::machines::MachineRefusal::Removed.into());
        }
    }
    Ok(())
}

fn apply(conn: &mut Connection, cmd: WriteCmd) -> Result<usize, StoreError> {
    level_guard(conn, &cmd)?;
    match cmd {
        WriteCmd::Batch(rows) => {
            let tx = conn.transaction()?;
            let mut n = 0;
            for w in &rows {
                n += write_row(&tx, w)?;
            }
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::PutSecret(mut row) => {
            // A replaced secret keeps its created_at and records rotated_at.
            let tx = conn.transaction()?;
            let name = text(&row, "name")?.to_string();
            let created: Option<i64> =
                { tx.query_row("SELECT created_at FROM secrets WHERE name = ?1", [&name], |r| r.get(0)).optional()? };
            if let Some(created) = created {
                let now = int(&row, "created_at")?;
                row.insert("created_at", Value::Integer(created));
                row.insert("rotated_at", Value::Integer(now));
            }
            let n = write_row(&tx, &RowWrite::replace("secrets", row))?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::AppendAudit(row) => {
            let tx = conn.transaction()?;
            append_audit(&tx, &row, false)?;
            tx.commit()?;
            Ok(1)
        }
        WriteCmd::AppendAuditCheckpoint(row) => {
            let tx = conn.transaction()?;
            let through = int(&row, "removed_through_seq")?;
            let removed_hash: Vec<u8> =
                tx.query_row("SELECT hash FROM audit_log WHERE seq = ?1", [through], |r| r.get(0))?;
            let data =
                format!("{{\"removed_through_seq\":{through},\"hash\":\"{}\"}}", crate::audit::hex(&removed_hash));
            let mut cp = Row::new();
            cp.insert("at_ms", Value::Integer(int(&row, "at_ms")?));
            cp.insert("actor", Value::Text("hub".into()));
            cp.insert("action", Value::Text("audit.checkpoint".into()));
            cp.insert("data", Value::Text(data));
            append_audit(&tx, &cp, true)?;
            let removed = tx.execute("DELETE FROM audit_log WHERE seq <= ?1", [through])?;
            tx.commit()?;
            Ok(removed + 1)
        }
        WriteCmd::RegistryChange(change) => {
            let tx = conn.transaction()?;
            let mut n = 0;
            if let Some(token) = &change.consume {
                n += consume_token(&tx, token)?;
            }
            for w in &change.writes {
                n += write_row(&tx, w)?;
            }
            for u in &change.updates {
                refuse_removed(&tx, u)?;
                n += update_row(&tx, u)?;
            }
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::RemoveMachine(cmd) => crate::machines::remove(conn, &cmd),
        WriteCmd::RejoinMachine(cmd) => crate::machines::rejoin(conn, cmd),
        WriteCmd::RevokeMachine(id) => crate::machines::revoke(conn, &id),
        WriteCmd::MachineToken { machine_id, token } => crate::machines::token_for_enrolled(conn, &machine_id, token),
        WriteCmd::EnrollPending { machine_id, endpoint } => Ok(conn.execute(
            "UPDATE machines SET state = 'enrolled' WHERE id = ?1 AND state = 'pending' AND probe_endpoint_id IS ?2",
            rusqlite::params![machine_id, endpoint],
        )?),
        WriteCmd::CreateApproval(row) => {
            let tx = conn.transaction()?;
            let n = write_row(&tx, &RowWrite::insert("approvals", row))?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::DecideApproval(row) => {
            // Only a pending, unexpired approval can be decided: the first decision wins.
            let n = conn.execute(
                "UPDATE approvals SET state = ?1, decided_by = ?2, decided_at = ?3
                 WHERE id = ?4 AND state = 'pending' AND expires_at > ?3",
                rusqlite::params![
                    text(&row, "state")?,
                    text(&row, "decided_by")?,
                    int(&row, "decided_at")?,
                    text(&row, "id")?
                ],
            )?;
            if n == 0 { Err(StoreError::Conflict("approval already decided")) } else { Ok(n) }
        }
        WriteCmd::UseApproval(id) => {
            let n = conn.execute("UPDATE approvals SET state = 'used' WHERE id = ?1 AND state = 'approved'", [&id])?;
            if n == 0 { Err(StoreError::Conflict("approval already used")) } else { Ok(n) }
        }
        WriteCmd::PutSession(mut row) => {
            // A whole row starts a session; a row of just some columns updates one (touch, step-up, sign-out).
            if row.contains_key("user_id") {
                return upsert_one(conn, "sessions", "id_hash", row);
            }
            let key = row.remove("id_hash").ok_or(StoreError::MissingColumn("id_hash"))?;
            let tx = conn.transaction()?;
            let n = update_row(&tx, &RowUpdate { table: "sessions", key: ("id_hash", key), set: row })?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::PutCredential(row) => {
            // A whole row stores a credential; `id` with `last_totp_step` alone records a used TOTP step, only if it
            // is later than any used before, so a code works once even when two sign-ins race.
            if row.contains_key("data") {
                return upsert_one(conn, "credentials", "id", row);
            }
            let n = conn.execute(
                "UPDATE credentials SET last_totp_step = ?1 WHERE id = ?2 AND (last_totp_step IS NULL OR last_totp_step < ?1)",
                rusqlite::params![int(&row, "last_totp_step")?, text(&row, "id")?],
            )?;
            if n == 0 { Err(StoreError::Conflict("TOTP step already used")) } else { Ok(n) }
        }
        WriteCmd::PutKnownDevice(row) => {
            let n = conn.execute(
                "INSERT INTO known_devices (user_id, cookie_hash, first_seen_at, last_seen_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (user_id, cookie_hash) DO UPDATE SET last_seen_at = excluded.last_seen_at",
                rusqlite::params![
                    text(&row, "user_id")?,
                    row.get("cookie_hash").ok_or(StoreError::MissingColumn("cookie_hash"))?,
                    int(&row, "first_seen_at")?,
                    int(&row, "last_seen_at")?
                ],
            )?;
            Ok(n)
        }
        WriteCmd::PutLibraryRevision(row) => {
            // The next revision of an item, and the item's current revision, in one transaction.
            let tx = conn.transaction()?;
            let (kind, name) = (text(&row, "kind")?.to_string(), text(&row, "name")?.to_string());
            let current: Option<i64> = {
                tx.query_row("SELECT rev FROM library_items WHERE kind = ?1 AND name = ?2", [&kind, &name], |r| {
                    r.get(0)
                })
                .optional()?
            };
            let rev = current.unwrap_or(0) + 1;
            let origin = row.get("origin").cloned().unwrap_or(Value::Text("user".into()));
            tx.execute(
                "INSERT INTO library_items (name, kind, origin, rev) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (kind, name) DO UPDATE SET rev = excluded.rev",
                rusqlite::params![name, kind, origin, rev],
            )?;
            tx.execute(
                "INSERT INTO library_revisions (name, kind, rev, content, author, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![name, kind, rev, text(&row, "content")?, text(&row, "author")?, int(&row, "created_at")?],
            )?;
            tx.commit()?;
            Ok(rev as usize)
        }
        WriteCmd::PutDraft(mut row) => {
            // A whole row proposes a draft; `id` with `state` alone marks it applied or dismissed.
            if row.contains_key("content") {
                let tx = conn.transaction()?;
                let n = write_row(&tx, &RowWrite::insert("library_drafts", row))?;
                tx.commit()?;
                return Ok(n);
            }
            let key = row.remove("id").ok_or(StoreError::MissingColumn("id"))?;
            let tx = conn.transaction()?;
            let n = update_row(&tx, &RowUpdate { table: "library_drafts", key: ("id", key), set: row })?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::PutHostKey(row) => {
            // A machine's pinned keys, replaced as a whole: `machine_id` and `keys` (a JSON list).
            let machine = text(&row, "machine_id")?.to_string();
            let keys: Vec<serde_json::Value> =
                serde_json::from_str(text(&row, "keys")?).map_err(|_| StoreError::MissingColumn("keys"))?;
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM ssh_host_keys WHERE machine_id = ?1", [&machine])?;
            for k in &keys {
                let s = |f: &str| k[f].as_str().map(str::to_string).ok_or(StoreError::MissingColumn("keys"));
                tx.execute(
                    "INSERT INTO ssh_host_keys (machine_id, key_type, fingerprint, accepted_at, accepted_by) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![machine, s("key_type")?, s("fingerprint")?, k["accepted_at"].as_i64().unwrap_or(0), s("accepted_by")?],
                )?;
            }
            tx.commit()?;
            Ok(keys.len())
        }
        WriteCmd::CreateJob(row) => {
            let tx = conn.transaction()?;
            if let Some(target) = opt_text(&row, "target") {
                if crate::machines::removed(&tx, target)? {
                    return Err(crate::machines::MachineRefusal::Removed.into());
                }
            }
            let n = write_row(&tx, &RowWrite::insert("jobs", row))?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::UpdateJobStep(row) => {
            // Keyed on (job_id, step_id): the first write records the step before it runs, later ones fill in the
            // columns they name and leave the rest.
            let cols: Vec<&str> = row.keys().copied().collect();
            for c in &cols {
                check_ident(c)?;
            }
            let quoted: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
            let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{i}")).collect();
            let updates: Vec<String> = cols
                .iter()
                .filter(|c| !matches!(**c, "job_id" | "step_id"))
                .map(|c| format!("\"{c}\" = excluded.\"{c}\""))
                .collect();
            if updates.is_empty() {
                return Err(StoreError::MissingColumn("state"));
            }
            let sql = format!(
                "INSERT INTO job_steps ({}) VALUES ({}) ON CONFLICT(job_id, step_id) DO UPDATE SET {}",
                quoted.join(", "),
                placeholders.join(", "),
                updates.join(", ")
            );
            let values: Vec<&Value> = row.values().collect();
            Ok(conn.execute(&sql, rusqlite::params_from_iter(values))?)
        }
        WriteCmd::ResumeJobAt(row) => {
            let n = conn.execute(
                "UPDATE jobs SET resumable_step = ?2 WHERE id = ?1 AND state = 'running'",
                rusqlite::params![text(&row, "id")?, text(&row, "resumable_step")?],
            )?;
            if n == 0 { Err(StoreError::Conflict("job not running")) } else { Ok(n) }
        }
        WriteCmd::FinishJob(row) => {
            // Only a job that hasn't finished: the first finish wins.
            let n = conn.execute(
                "UPDATE jobs SET state = ?2, ended_at = ?3, outcome = ?4
                 WHERE id = ?1 AND state IN ('queued', 'waiting_approval', 'running')",
                rusqlite::params![
                    text(&row, "id")?,
                    text(&row, "state")?,
                    int(&row, "ended_at")?,
                    opt_text(&row, "outcome")
                ],
            )?;
            if n == 0 { Err(StoreError::Conflict("job already finished")) } else { Ok(n) }
        }
        WriteCmd::PutUser(mut row) => {
            // A whole row (with `created_at`) adds a user; a row of some columns changes one. Either way the hub keeps
            // at least one enabled admin, so it can't lose its last administrator (7.7.2).
            let tx = conn.transaction()?;
            let n = if row.contains_key("created_at") {
                write_row(&tx, &RowWrite::insert("users", row))?
            } else {
                let key = row.remove("id").ok_or(StoreError::MissingColumn("id"))?;
                update_row(&tx, &RowUpdate { table: "users", key: ("id", key), set: row })?
            };
            let admins: i64 =
                tx.query_row("SELECT count(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL", [], |r| {
                    r.get(0)
                })?;
            let any_users: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM users)", [], |r| r.get(0))?;
            if any_users && admins == 0 {
                return Err(StoreError::Conflict("the last enabled admin"));
            }
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::AppendIncidentEvent(row) => {
            let tx = conn.transaction()?;
            let n = write_row(&tx, &RowWrite::insert("incident_events", row))?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::PutMcpKey(row) => insert_or_update(conn, "mcp_keys", "id", "hash", row),
        // A new token has its expiry; a row without one rebinds (another operator) or revokes the job's token.
        WriteCmd::PutJobToken(row) => insert_or_update(conn, "job_tokens", "job_id", "expires_at", row),
        WriteCmd::TrimOutput { budget_bytes } => {
            let tx = conn.transaction()?;
            let n = trim_output(&tx, budget_bytes)?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::AppendTranscript(row) => {
            let tx = conn.transaction()?;
            let n = write_row(&tx, &RowWrite::insert("assistant_transcripts", row))?;
            tx.commit()?;
            Ok(n)
        }
        // A report seen again (resent before its ack arrived) is already staged.
        WriteCmd::StageReport(row) => insert_or_ignore(conn, "report_staging", &[row]),
        WriteCmd::PutProbeLabels(rows) => insert_or_ignore(conn, "probe_labels", &rows),
        WriteCmd::PutEvents(rows) => {
            let tx = conn.transaction()?;
            let mut n = 0;
            for row in rows {
                n += write_row(&tx, &RowWrite::insert("events", row))?;
            }
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::MarkRollupDirty(row) => insert_or_ignore(conn, "rollup_dirty", &[row]),
        WriteCmd::Rollup { tier, from_ms, to_ms } => {
            let tier = tier_from(tier)?;
            let tx = conn.transaction()?;
            let n = crate::rollup::rollup(&tx, tier, from_ms, to_ms)?;
            crate::rollup::recompute_dirty(&tx)?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::PutRollups { tier, series } => {
            let tier = tier_from(tier)?;
            let tx = conn.transaction()?;
            let n = crate::rollup::put_rollups(&tx, tier, &series)?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::RetentionBatch(b) if b.rule == "audit_log" => {
            // the oldest rows up to the batch size, never the chain's head: a checkpoint row keeps the hash of the
            // last one removed, then they go, in one transaction
            let tx = conn.transaction()?;
            let through: Option<i64> = tx.query_row(
                "SELECT max(seq) FROM (SELECT seq FROM audit_log
                   WHERE at_ms < ?1 AND seq < (SELECT max(seq) FROM audit_log) ORDER BY seq LIMIT ?2)",
                rusqlite::params![b.cutoff_ms, b.limit as i64],
                |r| r.get(0),
            )?;
            let Some(through) = through else { return Ok(0) };
            let removed_hash: Vec<u8> =
                tx.query_row("SELECT hash FROM audit_log WHERE seq = ?1", [through], |r| r.get(0))?;
            let data =
                format!("{{\"removed_through_seq\":{through},\"hash\":\"{}\"}}", crate::audit::hex(&removed_hash));
            let mut cp = Row::new();
            cp.insert("at_ms", Value::Integer(b.now_ms));
            cp.insert("actor", Value::Text("hub".into()));
            cp.insert("action", Value::Text("audit.checkpoint".into()));
            cp.insert("data", Value::Text(data));
            append_audit(&tx, &cp, true)?;
            let removed = tx.execute("DELETE FROM audit_log WHERE seq <= ?1", [through])?;
            tx.commit()?;
            Ok(removed)
        }
        WriteCmd::RetentionBatch(b) => {
            let sql = crate::retention::delete_sql(&b.rule).ok_or(StoreError::Conflict("no such retention rule"))?;
            let tier = crate::retention::tier_of(&b.rule);
            let limit = b.limit as i64;
            Ok(if tier >= 0 {
                conn.execute(sql, rusqlite::params![b.cutoff_ms, limit, tier])?
            } else {
                conn.execute(sql, rusqlite::params![b.cutoff_ms, limit])?
            })
        }
        WriteCmd::CompactStaged(c) => {
            let tx = conn.transaction()?;
            let n = crate::series::compact::compact(&tx, &c)?;
            tx.commit()?;
            Ok(n)
        }
        WriteCmd::UpsertIncident(row) => upsert_one(conn, "incidents", "id", row),
        WriteCmd::PutSilence(row) => upsert_one(conn, "silences", "id", row),
        // a check is updated in place, since its results refer to it; a result is written once
        WriteCmd::PutCheck(row) => upsert_one(conn, "checks", "id", row),
        WriteCmd::PutCheckResults(rows) => insert_or_ignore(conn, "check_results", &rows),
        WriteCmd::PutNotification(row) => upsert_one(conn, "notifications", "id", row),
        // a bucket row is the whole state of its bucket
        WriteCmd::UpdateBaselines(rows) => replace_rows(conn, "baseline_buckets", rows),
        WriteCmd::PutConnRecords(rows) => put_conn_records(conn, rows),
        WriteCmd::PutConnBaseline(rows) => put_conn_baseline(conn, rows),
        WriteCmd::PutPolicy(row) => upsert_one(conn, "policies", "id", row),
        WriteCmd::PutQuarantineRule(row) => upsert_one(conn, "quarantine_rules", "id", row),
        // the latest summary of each peer, one row
        WriteCmd::PutPeerSummary(row) => upsert_one(conn, "peer_summaries", "peer_id", row),
        WriteCmd::PutScheduleState(row) => replace_one(conn, "schedule_state", row),
        WriteCmd::PutWindow(row) => replace_one(conn, "windows", row),
        other => Err(StoreError::Unimplemented(other.name())),
    }
}

/// Connection rows (7.4.1): a row for a key that is there is added to, so a bucket's counts and bytes accumulate over its
/// reports; what a later row knows (the verdict, the ASN and country) fills in what an earlier one didn't.
fn put_conn_records(conn: &mut Connection, rows: Vec<Row>) -> Result<usize, StoreError> {
    const COLS: [&str; 12] = [
        "machine_id",
        "bucket_ms",
        "container",
        "exe",
        "dest_ip",
        "dest_port",
        "proto",
        "dest_asn",
        "dest_country",
        "verdict",
        "bytes_out",
        "count",
    ];
    let tx = conn.transaction()?;
    let mut n = 0;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO conn_records (machine_id, bucket_ms, container, exe, dest_ip, dest_port, proto, dest_asn, dest_country,
                                       verdict, bytes_out, count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (machine_id, bucket_ms, container, exe, dest_ip, dest_port, proto) DO UPDATE SET
               bytes_out = bytes_out + excluded.bytes_out, count = count + excluded.count,
               dest_asn = coalesce(excluded.dest_asn, dest_asn), dest_country = coalesce(excluded.dest_country, dest_country),
               verdict = coalesce(excluded.verdict, verdict)",
        )?;
        for row in &rows {
            let values: Vec<Value> = COLS.iter().map(|c| row.get(c).cloned().unwrap_or(Value::Null)).collect();
            n += stmt.execute(rusqlite::params_from_iter(values.iter()))?;
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Baseline rows: a tuple seen again keeps its first time, moves its last, and adds its count.
fn put_conn_baseline(conn: &mut Connection, rows: Vec<Row>) -> Result<usize, StoreError> {
    const COLS: [&str; 10] = [
        "machine_id",
        "container",
        "exe",
        "dest_asn",
        "dest_country",
        "dest_port",
        "proto",
        "first_seen_ms",
        "last_seen_ms",
        "count",
    ];
    let tx = conn.transaction()?;
    let mut n = 0;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO conn_baseline (machine_id, container, exe, dest_asn, dest_country, dest_port, proto, first_seen_ms,
                                         last_seen_ms, count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT (machine_id, container, exe, dest_asn, dest_country, dest_port, proto) DO UPDATE SET
               first_seen_ms = min(first_seen_ms, excluded.first_seen_ms), last_seen_ms = max(last_seen_ms, excluded.last_seen_ms),
               count = count + excluded.count",
        )?;
        for row in &rows {
            let values: Vec<Value> = COLS.iter().map(|c| row.get(c).cloned().unwrap_or(Value::Null)).collect();
            n += stmt.execute(rusqlite::params_from_iter(values.iter()))?;
        }
    }
    tx.commit()?;
    Ok(n)
}

fn tier_from(tier: u8) -> Result<crate::series::chunk::Tier, StoreError> {
    use crate::series::chunk::Tier;
    match tier {
        1 => Ok(Tier::Minute),
        2 => Ok(Tier::Hour),
        _ => Err(StoreError::Conflict("rollups are tier 1 or 2")),
    }
}

fn int(row: &Row, col: &'static str) -> Result<i64, StoreError> {
    match row.get(col) {
        Some(Value::Integer(i)) => Ok(*i),
        _ => Err(StoreError::MissingColumn(col)),
    }
}

fn opt_text<'a>(row: &'a Row, col: &str) -> Option<&'a str> {
    match row.get(col) {
        Some(Value::Text(s)) => Some(s),
        _ => None,
    }
}

fn text<'a>(row: &'a Row, col: &'static str) -> Result<&'a str, StoreError> {
    match row.get(col) {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(StoreError::MissingColumn(col)),
    }
}

/// Appends one audit row after the current head, inside the caller's transaction (the single writer keeps one chain).
/// The oldest job output and transcript text first, until what is left fits the budget; the rows stay.
fn trim_output(tx: &rusqlite::Transaction<'_>, budget: u64) -> Result<usize, StoreError> {
    let total: i64 = tx.query_row(
        "SELECT (SELECT coalesce(sum(coalesce(length(stdout), 0) + coalesce(length(stderr), 0)), 0) FROM job_steps)
              + (SELECT coalesce(sum(coalesce(length(text), 0)), 0) FROM assistant_transcripts)",
        [],
        |r| r.get(0),
    )?;
    let mut over = total - i64::try_from(budget).unwrap_or(i64::MAX);
    if over <= 0 {
        return Ok(0);
    }
    // the oldest first: a step by when it ended (or started), a transcript turn by its time
    let items: Vec<(bool, String, String, i64)> = {
        let mut s = tx.prepare(
            "SELECT 1, job_id, step_id, coalesce(length(stdout), 0) + coalesce(length(stderr), 0),
                    coalesce(ended_at, started_at, 0) AS at
               FROM job_steps WHERE stdout IS NOT NULL OR stderr IS NOT NULL
             UNION ALL
             SELECT 0, job_id, cast(seq AS TEXT), length(text), at_ms AS at
               FROM assistant_transcripts WHERE text IS NOT NULL
             ORDER BY at",
        )?;
        s.query_map([], |r| Ok((r.get::<_, i64>(0)? == 1, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut trimmed = 0;
    for (step, job, key, size) in items {
        if over <= 0 {
            break;
        }
        trimmed += if step {
            tx.execute(
                "UPDATE job_steps SET stdout = NULL, stderr = NULL WHERE job_id = ?1 AND step_id = ?2",
                [&job, &key],
            )?
        } else {
            tx.execute(
                "UPDATE assistant_transcripts SET text = NULL WHERE job_id = ?1 AND seq = cast(?2 AS INTEGER)",
                [&job, &key],
            )?
        };
        over -= size;
    }
    Ok(trimmed)
}

fn append_audit(tx: &rusqlite::Transaction<'_>, row: &Row, checkpoint: bool) -> Result<(), StoreError> {
    let head: Option<(i64, Vec<u8>)> = tx
        .query_row("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (prev_seq, prev_hash) = head.unwrap_or((0, crate::audit::GENESIS.to_vec()));
    let target = match row.get("target") {
        Some(Value::Text(s)) => Some(s.as_str()),
        _ => None,
    };
    let fields = crate::audit::AuditFields {
        seq: prev_seq + 1,
        at_ms: int(row, "at_ms")?,
        actor: text(row, "actor")?,
        action: text(row, "action")?,
        target,
        data: text(row, "data")?,
        checkpoint,
    };
    let hash = crate::audit::row_hash(&prev_hash, &fields);
    tx.execute(
        "INSERT INTO audit_log (seq, at_ms, actor, action, target, data, prev_hash, hash, checkpoint) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            fields.seq,
            fields.at_ms,
            fields.actor,
            fields.action,
            fields.target,
            fields.data,
            prev_hash,
            hash.to_vec(),
            checkpoint
        ],
    )?;
    Ok(())
}
