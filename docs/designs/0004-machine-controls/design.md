# 0004 Machine controls: remove, join again, add from a site

Status: **approved** by the owner (2026-12-31). Tasks: TOOLS-1021 (remove), TOOLS-1022 (new join command), TOOLS-1023
(add button). Plan: [plan.md](plan.md). Written from a read of `main` at `d3bb4df`.

## 1. What changes

1. **Remove a machine**, from its page. It leaves every list, its probe is cut off at once, its name is free again,
   and its history stays.
2. **New join command**, from a machine's page. Every earlier command and the connected probe's identity stop working
   at once. The machine keeps its id, settings and history, and joins again with the new command.
3. **Add a machine**, from a site's page: the button the Overview has.

All three are for admins (7.7.2). None waits for the machine: each is a write on the hub, and works while the machine
is off.

Not in scope: uninstalling Rackhand from the machine (the `unenroll` runbook does that), removing a site, bringing a
removed machine back, a Windows uninstall, and removing machines through MCP or the CLI.

## 2. What the code does today

- `Registry::revoke_machine` sets the state `revoked` and takes the endpoint id out of admission. That refuses the
  *next* connection (`0x13`); a probe that is connected stays connected. `unenroll` has the same gap.
- A revoked machine stays in the Overview, the site's list and MCP's `machines`, and keeps its name (`UNIQUE (site_id,
  name)`), so a machine of that name can't be added again.
- A machine whose first command expired stays `pending` for good: there is no way to make another command.
- `rackhand-probe enroll` reuses the `node.key` it finds. A removed machine that is added again without `uninstall`
  would join with an endpoint id its old row still holds, and be refused (`machines_probe_endpoint` is unique).
- The join server calls a join the first one when the row has no endpoint id. A revoked machine still has one, so it
  would go straight to `enrolled` without the hub's SSH test.
- `ProbeServer`'s sessions end on `Session::killed`, which always closes with `0x11`. A probe told `0x13` exits with
  code 3. Nothing starts it again: systemd has `RestartPreventExitStatus=3`, OpenRC doesn't supervise it, and Windows
  sees an ordinary stop. The installer starts it again.
- Threshold rules run over every machine in Ingest's window, whatever its state. Service checks resync only when
  `config/checks.toml` changes.
- All writes go through the store's one writer, a command at a time, so a condition checked *inside* a
  command can't race with another write. One read before the command can.
- A remote-mode machine is reached over SSH through its probe's tunnel, and the hub keeps one local listener for each,
  with the probe's endpoint id as it was at first use. The SSH test after a join never uses the tunnel.
- On Windows the installer copies the probe's program before it stops the services that run it.

## 3. Remove a machine

**Asks:** a dialog at `/machines/{id}?confirm=remove`, with the safe choice focused. It says that this doesn't uninstall
anything on the machine, and names the `unenroll` runbook as the way that does both. A machine that has joined needs a
fresh code (step-up, as `unenroll` does), and the step-up returns to the dialog; one that never joined doesn't.
`POST /machines/{id}/remove`.

**Refused**, with the reason on the machine's page:

- while a job whose target it is has the state `running`: "A job is running on it (<name>). Wait for it to end.";
- while a detached step on it hasn't given its result, though its job ended `timed_out` in the last 24 hours: the step
  is still running there. After that it doesn't count, since a hub that restarted never records the result;
- while its quarantine is `applying`, `active` or `releasing`, or `failed` with an isolation still recorded: release it
  first, or its saved firewall settings are lost. A `pending` one, or a `failed` one that isolated nothing, doesn't stop
  it;
- for a Proxmox host, while a guest bound to it is quarantined or has a running job: the hub releases that guest through
  the host. The reason names the guest.

**Does, in one store command (`RemoveMachine`), which checks both refusals itself:**

| What | Becomes |
| --- | --- |
| The row | Kept: state `revoked`, new column `removed_at`, and the name `web (removed)`, then `web (removed 2)`; the parentheses can't be typed in a form, so the names never meet |
| Its join tokens and appliance forms, unused | Expired (`expires_at` 0, not the time now, so a join that was already waiting, or a clock set back, can't use one) |
| Approvals for it, `pending` or `approved` and not used | `expired` |
| Its secrets: `driver.<id>`, and its own SSH keys with the ones made for the next rotation | Deleted |
| Guests bound to it, for a Proxmox host | Unbound (`none`), so nothing acts on them through it, and the host added again proposes them anew; the dialog says how many |

Removing twice does nothing the second time and says it was removed. `CreateJob` refuses a job whose target is removed,
in the same writer, so a job and a removal can't cross. A command the assistant is running on it at that moment, as part
of a job for another machine, finishes; its next one finds no such machine.

Then its live connection closes with `0x13`, and its open incidents are resolved by "machine removed". Vitals, events
and results stay until their usual retention; jobs, incidents and the audit log stay and show the name with "(removed)".

**Afterwards:**

| Where | What |
| --- | --- |
| Overview, the site, Find, the maintenance window picker, `/metrics`, MCP's `machines` | Left out |
| MCP, and a linked hub's question about a machine, by id or name | "no machine", as for an unknown one |
| `/machines/{id}` | Opens, says when it was removed, offers no action; every request that would change it (host key, binding, access level, new command) is refused |
| `Actions` (runs, assistant commands) | No such machine; a job that waited for the machine looks again once it has it |
| Incidents | Opens nothing for it (rules, late events); each evaluation resolves any left open, so a hub that stopped halfway puts itself right |
| Service checks | Resync also when a machine is added, renamed by a removal or removed, so a check naming `web` stops, and follows a new `web` |
| Guest binding | Forgets the host's guests it holds in memory |
| Everything that asks for `state = 'enrolled'` (patching, silence, polls, tunnels, playbooks) | Already leaves it out |

The page after it gives the `rackhand-probe uninstall` command for Linux and Alpine, and says that Windows has none.
Audit: `machine.removed`, with the name it had.

## 4. New join command

**Asks:** a dialog at `/machines/{id}?confirm=rejoin`. For a machine that has joined it warns that its probe is cut off
now, that nothing is reported until the new command is run on it, and that a running job isn't stopped. It then needs a
step-up; a machine that never joined doesn't. `POST /machines/{id}/rejoin` answers with the page the Add form gives,
with the same access level, mode, system and role. Not offered for an appliance (no probe) or a removed machine, and
refused if asked for anyway. Both store commands are told whether the step-up is fresh and refuse a joined machine
without it, so a join between the dialog and the answer can't skip it. Offered for one that was unenrolled.

**Does, in one store command (`RejoinMachine`):** expires every unused token bound to the machine (as above), including
a level change's, and stores the new one. If the machine has joined, its state becomes `revoked`; the old endpoint id
stays on the row, so a restart refuses it too. The live connection then closes with `0x13` at once.

A running job doesn't refuse it: cutting off a probe that isn't trusted any more must not wait. In local mode the job
goes on over SSH, and a step that needs the probe fails as it does when the machine is offline. In remote mode SSH goes
through the probe, so the job fails, and the dialog says so. The hub never tries a remote-mode machine's address
directly instead.

**Meanwhile** the machine shows as Pending while its new command is valid, and as Revoked after that. It isn't silent,
patched or polled, since those look at `enrolled` only; a Proxmox host's API polls pause with it.

**The old key stays dead.** The row keeps every endpoint id that was cut off (`retired_endpoints`), also after the
machine joins with a new one. The hub checks the token, then refuses a join from a retired id, on any machine's row,
with the new join error `KEY_RETIRED` (8), and leaves the token unused. `rackhand-probe enroll` then makes a new key,
writes it to `node.key.new` (mode 0600, synced), joins once more, and renames it over `node.key` when the join
succeeded. A leftover `node.key.new` is used again, so a crash between the two can't leave the hub bound to a key nobody
has. The installer gives the file to the probe's user after `enroll`, as today; on Windows it inherits the folder's
rights. The installer puts the new probe in place before it joins, so a machine with an older probe gets this too; an
older `enroll` run by hand prints the hub's message. It also makes "remove, then add the same machine" work. Making a
new key at every enroll was left out: a level change that fails after its join would then stop a working probe.

**The join** treats a revoked machine as new: `enrolled_at` is now, and a managed one is `pending` until the hub's SSH
test passes (D84). The id and history stay. Its host keys are pinned again from the join. Its own SSH keys (from
`keys-rotate`) are deleted in the same transaction, because the join installs the hub's shared ones; not earlier, since
a running job still uses them.

**The SSH test** counts only a result from after `enrolled_at`, so an old pass doesn't stand for the new join, also when
the hub restarts in between. It enrolls the machine only if it is still `pending` with the endpoint id that was tested.
A remote-mode machine is tested through its tunnel, and the tunnel's listener looks the machine up for each connection,
so it follows the new key.

**On Windows** the installer stops both services before it copies the program, and starts them again if it then fails.

Audit: `machine.join_command_made`, never with the token.

## 5. Closing a live connection

`Registry::revoke` also sends the endpoint id on a broadcast channel, which `ProbeServer` is given (`with_revocations`).
A watch beside each session, not inside its loop, listens and, on its own id or when it missed messages, looks the
session up in the directory again; if it is no longer its machine's, it closes the connection with `0x13`. Beside it,
because a peer that opens a stream and sends nothing would otherwise hold the loop. The write comes before the message.
It listens before it looks the session up, so no revocation falls between. `unenroll` and a join with a new key get this
too.

A lock in the Registry covers a join from its read of the row to its admission, a removal, and a new command, so a join
that was answered just before a removal can't be admitted just after it. The store refuses by itself, whatever the
order: a join or an appliance form for a removed machine, and a level-change or attach token for a machine that isn't
`enrolled` when it is stored.

## 6. Add from a site

The site page's head gets the Overview's "Add a machine" button, for admins, on this hub's own site only: a peer's
machines are added on the peer's hub. An empty list there offers the same link. It opens
`/add?add=machine&from=/sites/<name>`; `from` is taken only when it is exactly the local site's page, and Cancel and
the page with the command lead back there. Anything else leads to the Add page, as today.

## 7. Where things go

- A "Join command" card on the machine's page, for admins: the new command, and under it "Remove <name>" in the same
  zone the Users page has for disabling an account. The access level keeps its place.
- `machines.removed_at INTEGER` and `machines.retired_endpoints TEXT NOT NULL DEFAULT '[]'`, schema version 3, through
  the existing forward-only upgrades. An older hub refuses the newer database; the updater's rollback restores the copy
  from before the update.
- Store: `RemoveMachine { id, now_ms, stepped_up, secrets }` and `RejoinMachine { id, now_ms, stepped_up, token }`; a
  refusal is an error that says which. Registry: `remove_machine(id, stepped_up, now_ms)` and `new_join_command(id,
  stepped_up, by, now_ms) -> Token`. The Vault names come from the SSH and agentless modules that make them.
- `docs/machines.md` (removing, a new command, and its "Not available yet" list), `docs/lab-checklist.md`, and
  `0001-architecture` 7.3.1, 7.3.12, 7.4.1, 7.5.1 with a change log row and decisions D235 (removal), D236 (new join
  command and retired keys) and D237 (closing live connections).

## 8. Done when

1. After a removal the machine is in none of the lists in section 3, its name can be used again, and its page, jobs and
   incidents still open.
2. A connected probe, also one that stalls a stream, is closed with `0x13` within a second of either control, and is
   refused after a hub restart.
3. After a new command, every earlier command for that machine is refused, and the new one works once, from the same
   machine without uninstalling first; the machine keeps its id and history. The old key is refused with a later command
   too.
4. A managed machine that joins again is Pending until the SSH test passes, also after a hub restart in between, in
   remote mode, and when its SSH key had been rotated; then a runbook runs on it.
5. A removal is refused in each case of section 3, and says why.
6. A viewer or responder is offered none of the three and refused all of them; a request without the CSRF token too.
7. The site's button leads through Add and back to the site.
8. A version 2 database opens with its machines unchanged.

## 9. Reaching an installed hub

Merging changes nothing on a hub. It needs a release with a higher version, signed and published, and then the hub's own
update from Settings. Each is the maintainer's decision. 0.2.0 fits (new features and a schema change).

## 10. Decisions

| Decision | Why | By |
| --- | --- | --- |
| Step-up on both controls for a machine that has joined, none for one that never did | They cut a machine off, as `unenroll` does; an unused entry has nothing to cut off | Owner, 2026-12-31 |
| A removal is refused while a job runs, rather than stopping the job | Stopping halfway through a patch can leave the machine broken | Owner, 2026-12-31 |
| A machine removed by `unenroll` stays listed as Revoked until it is removed here | As today; `unenroll` keeps one meaning and a new command can bring the machine back | Owner, 2026-12-31 |
| A detached step still running, a recorded isolation and a Proxmox host's quarantined or busy guests refuse a removal too | The same harm as the two refusals the owner accepted | Design, after review |
| The row is kept, not deleted | Jobs, incidents and the audit log refer to it | Design |
| A new key only when the hub says the old one is retired | A failed level change must not stop a working probe | Design |

## Change log

| Date | Change |
| --- | --- |
| 2026-12-31 | First draft |
| 2026-12-31 | Checked against the code: a revoked machine that joins again gets the SSH test; removal and new commands are single store commands, and `CreateJob` refuses a removed target; a new command isn't refused during a job; `approved` approvals expire too; acceptance list and decisions added |
| 2026-12-31 | Independent review: tokens expire at 0 and the store refuses late ones; retired endpoint ids are kept; the SSH test after a new join (restart, remote mode, rotated keys); the watch beside the session; a Proxmox host's guests; more refusals; the Windows installer's order. Approved by the owner |
| 2026-12-31 | While building: an empty site list offers adding too (section 6). What else differs is in the plan's deviations |
