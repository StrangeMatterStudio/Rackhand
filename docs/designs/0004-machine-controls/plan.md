# 0004 Machine controls: plan

Design: [design.md](design.md). Tasks: TOOLS-1021, TOOLS-1022, TOOLS-1023. Branch: `machine-controls`, one pull request.
Ten steps, fixed. In each step the tests are written first and seen failing, then the change, then the module's tests,
clippy for the crate and `cargo xtask arch-check`; it is committed and pushed when verified. The pull request is opened
in S10, so CI runs once for the whole change.

Local runs are in WSL Ubuntu, from a clone on its own file system, with the target directory CI doesn't share.

| Step | What | Tests first, and verification | Design | Status |
| --- | --- | --- | --- | --- |
| S1 | Store: schema version 3 with `removed_at` and `retired_endpoints`; `RemoveMachine`, `RejoinMachine`; `CreateJob`, joins, forms and level tokens refuse a removed or revoked target | A version 2 database gains the column and keeps its rows; each line of the table in section 3; every refusal, and a stale step row doesn't refuse for good; a token used by a join that was already waiting; a stale level token; no step-up for a joined machine; the second free name; removing twice; a new command expires every earlier token and revokes only a machine that joined | 3, 4, 7 | Done: 7 new behavior tests seen failing on stubs and the upgrade test with the upgrade taken out, then the store 46 of 46, clippy and arch-check clean |
| S2 | Closing live connections: the broadcast, `ProbeServer::with_revocations`, the watch beside each session | `probe_contract`: a connected probe is closed with `0x13` within a second and its exit code is 3; one that stalls a stream too; another machine's isn't; missed messages lead to a look; a revocation between connecting and serving closes it (a pause only tests can set) | 5 | Done: the 4 new `probe_contract` tests seen failing with the watch disabled; then `probe_contract` and the Registry 22 of 22, clippy and arch-check clean |
| S3 | Joining again: `KEY_RETIRED`, a revoked machine joins as new, the Registry's lock; the SSH test after it (restart, remote mode, rotated keys); `enroll` replaces a retired key once; the Windows installer's order | `join_contract`: a retired key is refused and the token still works; the id stays, `enrolled_at` is new, a managed machine is `pending`; still refused after the next join; a join held at the lock while a removal goes first admits nothing. SSH test: an old pass doesn't count, a revocation during the test stays, through the tunnel with the new key, own keys gone. Probe: the key is replaced after success, kept when the second join fails, mode 0600, one retry only, a leftover new key used again. Pester: the services stop before the copy and start again after a failure | 4, 5 | Done: 11 new or changed hub tests and 2 Pester tests seen failing with the new behavior taken out, then the store, protocol, Registry, SSH, tunnel and join tests, and Pester 7 of 7; clippy and arch-check clean |
| S4 | Registry: `remove_machine`, `new_join_command`, wired into the hub with `unenroll` | `join_contract`: earlier commands refused after a new one; a removed machine's name and hardware added again; all of it after a reload; unenrolled machines take a new command, appliances and removed ones don't | 3, 4 | Done: 3 new `join_contract` tests seen failing with the behavior taken out, then `join_contract`, the Registry and the store 74 of 74; clippy and arch-check clean |
| S5 | Removed machines left out: Actions, Incidents, service checks, MCP, linked hubs, guest binding, Overview, site, Find, window picker, `/metrics` | One test for each row of the "Afterwards" table | 3 | Done: 8 new tests, one for each place, seen failing with the filters taken out; then every `rackhand-hub` test (630 of 632, and the 2 whose own expectations were wrong after correcting them); clippy and arch-check clean |
| S6 | Dashboard: the "Join command" card, its dialog, `POST /machines/{id}/rejoin` | Permission and CSRF tests through the route table; dialog text for joined and never joined; step-up and its return; the page with the command; Pending, then Revoked; refusals; the audit row without the token | 4, 7 | Done: 6 new tests seen failing with the behavior taken out, then every dashboard and Registry test (162); clippy and arch-check clean |
| S7 | Dashboard: remove, its dialog, `POST /machines/{id}/remove`, the page after it, the removed machine's page | As S6, with every refusal shown on the page, the uninstall note per system, and no actions offered on, or accepted for, a removed machine | 3, 7 | Done: 4 new tests seen failing with the behavior taken out, then every dashboard, Incidents and `rackhand` test (274, one of them after its own mistake was corrected); clippy and arch-check clean |
| S8 | Dashboard: the site page's button and `from` | Admin, viewer, a peer's site; Cancel and the result lead back; any other `from` is ignored | 6 | Done: the new test seen failing with `from` and the site check taken out, then every dashboard test (156); clippy and arch-check clean |
| S9 | Documents: `docs/machines.md`, `docs/lab-checklist.md`, `0001-architecture` with D235 to D237 | Read against the built pages; `cargo xtask ci lint` | 7 | Done: read against the built pages, which showed two wrong sentences (below); `cargo xtask ci lint` clean |
| S10 | The whole: run the hub and a probe end to end, look at the pages, open the pull request | `cargo xtask ci lint`, `clippy`, `unit`, `builds`, `win`, `it`; a built hub and probe in containers: join, new command, old one refused, join again, remove, add again; the machine, site and result pages at phone and desktop widths, light and dark; CI green on the pull request, then one run with `-f long=true` (the end of this group of tasks) | 8 | Here done, CI to follow on the pull request: lint, clippy, unit (1142), builds and win clean; every container test (129) passed, with the end-to-end run as a test, `install_it::controls`; every page and dialog measured at 19 widths and the new ones looked at, phone and desktop, light and dark |

## Deviations

Recorded here as they happen, with the date and why.

- 2026-12-31, S2: a probe whose message was missed is closed with `0x11`, not `0x13`. `0x13` stops a probe for good, and the
  look that decides can fail on a read error, which would then stop a healthy one. After `0x11` it connects again, and
  admission answers a revoked one with `0x13`. A probe named in a message it did get is closed with `0x13`, as designed.
- 2026-12-31, S3: `Registry::remove_machine` and `new_join_command` came with this step rather than S4, because the
  tests of joining again and of the lock need them. A `node.key.new` that is damaged, or was cut off as well, is made
  anew, once: otherwise a crash at the wrong moment would leave the machine unable to join.
- 2026-12-31, S4: `unenroll` goes through a store command of its own (`RevokeMachine`), which also keeps the endpoint id
  among the retired ones and ends the machine's unused tokens. A level change's command made before `unenroll` would
  otherwise still let the machine back in, with a new key.
- 2026-12-31, S5: guest binding looks up which hosts were removed each time instead of being told, so a poll that ends
  after the removal is forgotten too.
- 2026-12-31, S6: the Add page's list of recent machines counts only an SSH test from after the join, as the test itself
  does; it would otherwise show an old failure for a machine that is joining again.
- 2026-12-31, S7: the dialog names the `unenroll` runbook only where it applies (managed Linux and Alpine), and says for
  the others what there is to do instead.
- the site page's empty list offers adding too, as before, but leads where the button does and only where the button is;
  it used to offer a viewer a page they can't open.
- the page after a removal and the documents said that a cut-off probe keeps trying to connect. It stops: `0x13` ends it
  with exit code 3, and its unit doesn't start it again. Both now say so. The user permissions table of
  `0001-architecture` 7.7.2 has a row for the two actions.
- the page exporter for `measure.js` has the new pages and dialogs. It found the dialog's button cut off for a long
  machine name on a narrow phone; the button now says "Remove it".
- the container tests that S3 and S4 left for later (install, level, SSH, unenroll, key rotation, remote mode) ran after
  S8 and passed.
