#!/usr/bin/env bash
# Fail fast across the run (design 0003): a job that failed cancels the jobs still running or waiting, so the run
# ends as soon as one test fails. Needs GH_TOKEN with `actions: write`, GITHUB_REPOSITORY and GITHUB_RUN_ID.
set -euo pipefail
curl -sS --fail-with-body -X POST \
  -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" \
  "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/cancel" >/dev/null
echo "a job failed: run $GITHUB_RUN_ID cancelled"
