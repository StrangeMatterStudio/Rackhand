#!/usr/bin/env bash
# Fail fast across the run (design 0003, D226): run by the `fail-fast` job alongside the others. It waits until a job
# of this run attempt has finished as failed, then cancels the rest, so the failed job keeps its failed mark and only
# the jobs still running or waiting show as cancelled. It ends by itself once every other job has finished.
# Needs GH_TOKEN with `actions: write`, GITHUB_REPOSITORY and GITHUB_RUN_ID; jq or python3.
set -euo pipefail
api="${GITHUB_API_URL:-https://api.github.com}"
run="$GITHUB_RUN_ID"
attempt="${GITHUB_RUN_ATTEMPT:-1}"
self="${RACKHAND_FAIL_FAST_JOB:-fail-fast}"
interval="${RACKHAND_FAIL_FAST_INTERVAL:-15}"
deadline=$(($(date +%s) + ${RACKHAND_FAIL_FAST_MAX_SECONDS:-3900}))

call() { curl -sS --fail-with-body -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" "$@"; }

# prints "<failed job names>\t<number of other jobs not finished>" for the jobs JSON on stdin
summarize() {
  if command -v jq >/dev/null; then
    jq -r --arg self "$self" '[.jobs[] | select(.name != $self)] as $j
      | ([$j[] | select(.status == "completed" and (.conclusion == "failure" or .conclusion == "timed_out")) | .name]
         | join(", ")) + "\t" + ([$j[] | select(.status != "completed")] | length | tostring)'
  elif command -v python3 >/dev/null; then
    python3 -I -c 'import json, sys
self = sys.argv[1]
jobs = [j for j in json.load(sys.stdin)["jobs"] if j["name"] != self]
failed = [j["name"] for j in jobs if j["status"] == "completed" and j["conclusion"] in ("failure", "timed_out")]
print(", ".join(failed) + "\t" + str(sum(1 for j in jobs if j["status"] != "completed")))' "$self"
  else
    echo "fail-fast needs jq or python3 on the runner" >&2
    return 1
  fi
}

idle=0
while :; do
  if ! summary=$(call "$api/repos/$GITHUB_REPOSITORY/actions/runs/$run/attempts/$attempt/jobs?per_page=100" | summarize)
  then
    # a failed look (a network blip, a rate limit) isn't a failed test: look again
    echo "couldn't read the run's jobs; looking again in $interval s" >&2
    if [ "$(date +%s)" -ge "$deadline" ]; then exit 0; fi
    sleep "$interval"
    continue
  fi
  failed=${summary%%$'\t'*}
  open=${summary##*$'\t'}
  if [ -n "$failed" ]; then
    echo "failed: $failed; cancelling the rest of run $run"
    # a run that has just finished can't be cancelled (409): nothing is left to stop then
    call -X POST "$api/repos/$GITHUB_REPOSITORY/actions/runs/$run/cancel" >/dev/null || true
    exit 0
  fi
  # a job that needs another appears once that one finishes, so an empty list must hold for two looks in a row
  if [ "$open" = 0 ]; then idle=$((idle + 1)); else idle=0; fi
  if [ "$idle" -ge 2 ]; then
    echo "every other job finished, none failed"
    exit 0
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "stopped watching after ${RACKHAND_FAIL_FAST_MAX_SECONDS:-3900} s; $open job(s) still open"
    exit 0
  fi
  sleep "$interval"
done
