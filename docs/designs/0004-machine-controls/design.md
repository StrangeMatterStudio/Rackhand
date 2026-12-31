# 0004 Machine controls: remove, join again, add from a site

Status: **draft**, not built (2026-12-31). Tasks: TOOLS-1021 (remove), TOOLS-1022 (new join command), TOOLS-1023 (add
button). Written from a read of `main` at `d3bb4df`; nothing here has been compiled or tested. The plan, with a fixed
number of steps, comes next. Choices marked (owner to confirm) are proposals.

## 1. What changes

1. **Remove a machine**, from its page. It leaves every list, its probe is cut off at once, its name is free again,
   and its history stays.
2. **New join command**, from a machine's page. Every earlier command and the connected probe's identity stop working
   at once. The machine keeps its id, settings and history, and joins again with the new command.
3. **Add a machine**, from a site's page: the button the Overview has.

All three are for admins (7.7.2). None waits for the machine: each is a write on the hub, and works while the machine
is off.

## 2. What the code does today

- `Registry::revoke_machine` sets the state `revoked` and takes the endpoint id out of admission. That refuses the
  *next* connection (`0x13`); a probe that is connected stays connected. `unenroll` has the same gap.
- A revoked machine stays in the Overview, the site's list and MCP's `machines`, and keeps its name (`UNIQUE (site_id,
  name)`), so a machine of that name can't be added again.
- A machine whose first command expired stays `pending` for good: there is no way to make another command.
- `rackhand-probe enroll` reuses the `node.key` it finds. A removed machine that is added again without `uninstall`
  would join with an endpoint id its old row still holds, and be refused (`machines_probe_endpoint` is unique).
- `ProbeServer`'s sessions end on `Identities::killed`, which always closes with `0x11`. A probe told `0x13` exits with
  code 3 and its unit doesn't restart it, which is right for both controls: the installer restarts the services.
- Threshold rules run over every machine in Ingest's window, whatever its state, and the window is rebuilt from the
  database at a restart. Service checks resync only when `config/checks.toml` changes.
- The Vault and the store's writer have no way to delete a secret.

## 3. Remove a machine

**Asks:** a dialog at `/machines/{id}?confirm=remove`, with the safe choice focused. It says that this doesn't uninstall
anything on the machine, and names the `unenroll` runbook as the way that does both. A machine that has joined needs a
fresh code (step-up, as `unenroll` does), and the step-up returns to the dialog; one that never joined doesn't (owner to
confirm). `POST /machines/{id}/remove`.

**Refused** while a job runs on the machine, and while its quarantine is `applying`, `active` or `releasing` (release it
first, or its saved firewall settings are lost). A pending or failed quarantine doesn't stop it.

**Does, in one transaction:**

| What | Becomes |
| --- | --- |
| The row | Kept: state `revoked`, new column `removed_at`, and the name `web (removed)`, then `web (removed 2)`; the parentheses can't be typed in a form, so the names never meet |
| Its join tokens and appliance forms, unused | Expired now |
| Approvals waiting on it | Expired now |
| Its secrets (`driver.<id>`, its own SSH key) | Deleted; needs a delete in the store's registry change |

Then its live connection closes with `0x13`, and its open incidents are resolved by "machine removed". Vitals, events
and results stay until their usual retention; jobs, incidents and the audit log stay and show the name with "(removed)".

**Afterwards:**

- Left out of the Overview, the site, search, `/metrics`, MCP and the maintenance window picker. `/machines/{id}` still
  opens, says when it was removed and offers nothing.
- `Actions` finds no such machine, and a job that waited for the machine looks again once it has it.
- Incidents opens nothing for a removed machine (rules, late events), and each evaluation resolves any left open, so a
  hub that stopped halfway puts itself right.
- Service checks also resync when machine names change, so a check naming `web` stops, and follows a new `web`.
- The page after it gives the `rackhand-probe uninstall` command for Linux and Alpine, and says that Windows has none.

Audit: `machine.removed`.

## 4. New join command

**Asks:** a dialog at `/machines/{id}?confirm=rejoin`. For a machine that has joined it warns that its probe is cut off
now and that nothing is reported until the new command is run, and it needs a step-up (owner to confirm).
`POST /machines/{id}/rejoin` answers with the page the Add form gives, with the same access level, mode, system and role.
Not offered for an appliance (no probe) or a removed machine. Offered for one that was unenrolled.

**Does, in one transaction:** expires every unused token bound to the machine, including a level change's, and stores the
new one. If the machine has joined, its state becomes `revoked`; the old endpoint id stays on the row, so a restart
refuses it too. The live connection then closes with `0x13` at once.

**Meanwhile** the machine shows as Pending while its new command is valid, and as Revoked after that. It isn't silent,
patched or polled, since those look at `enrolled` only; a Proxmox host's API polls pause with it.

**The old key stays dead.** The hub refuses a join from an endpoint id that is on a revoked row, with a new join error
`KEY_RETIRED`, and leaves the token unused. `rackhand-probe enroll` then makes a new key, joins once more, and replaces
`node.key` only after the join succeeded. This also makes "remove, then add the same machine" work. Making a new key at
every enroll was left out: a level change that fails after its join would then stop a working probe.

**The join** treats a revoked machine as new: `enrolled_at` is now, and a managed one is `pending` until the hub's SSH
test passes (D84). The id and history stay.

Audit: `machine.join_command_made`.

## 5. Closing a live connection

`Registry::revoke` also sends the endpoint id on a broadcast channel. Each probe session listens and, on any message or
a lag, looks itself up in the directory again; if it is no longer its machine's, it closes with `0x13`. The write comes
before the message. `unenroll` and a join with a new key get this too. A lock in the Registry keeps a join, a removal and
a new command for a machine from crossing.

## 6. Add from a site

The site page's head gets the Overview's "Add a machine" button, for admins, on this hub's own site only: a peer's
machines are added on the peer's hub. It opens `/add?add=machine&from=/sites/<name>`; `from` is taken only when it is
exactly the local site's page, and Cancel and the page with the command lead back there.

## 7. Where things go

- A "Join command" card on the machine's page, for admins: the new command, and under it "Remove <name>" in the same
  zone the Users page has for disabling an account. The access level keeps its place.
- `machines.removed_at INTEGER`, schema version 3, through the existing forward-only upgrades. An older hub refuses the
  newer database; the updater's rollback already restores the copy from before the update.
- `docs/machines.md` (removing, a new command, and its "Not available yet" list), `docs/lab-checklist.md`, and
  `0001-architecture` 7.3.1, 7.3.12, 7.4.1, 7.5.1 with a change log row and the next decision numbers (D235 on).

## 8. Tests to write first

- Store: a version 2 database gains `removed_at` and keeps its rows; a registry change deletes a secret.
- Join contract: an old command is refused after a new one; a connected probe is closed with `0x13` at once; the old key
  is refused with `KEY_RETIRED` and the token still works; a machine keeps its id; a removed machine's name and hardware
  can be added again; all of it after a restart too.
- Enroll: a retired key is replaced once, and kept when the second join fails.
- Actions, Incidents, Checks, MCP: each line of "Afterwards" above.
- Web: the route table's permission and CSRF tests cover the new routes; dialogs, step-up and its return, refusals, the
  site's button for an admin and not for a viewer or a peer's site, and a `from` that is anything else.
- By eye: the machine, site and result pages at phone and desktop widths, light and dark.

## 9. Reaching an installed hub

Merging changes nothing on a hub. It needs a release with a higher version, signed and published, and then the hub's own
update from Settings. The number is the maintainer's; 0.2.0 fits (new features and a schema change).

## 10. Open

1. The step-up on both controls, and none for a machine that never joined.
2. Refusing a removal while a job runs, instead of stopping the job.
3. Whether a machine removed by `unenroll` should leave the lists too. Here it stays listed as Revoked, as today, until
   it is removed.
